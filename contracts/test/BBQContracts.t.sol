// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestBase} from "./TestBase.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockSTARKVerifier} from "./mocks/MockSTARKVerifier.sol";
import {
    PQMockSignHelper,
    MockMLDSA65Verify,
    MockSLHDSA128sVerify,
    MockSLHDSA192sVerify,
    MockPQHybridVerify,
    MockPQPubkeyRegistry,
    MockAlgorithmRegistry
} from "./mocks/MockBBQPrecompiles.sol";
import {
    BBQPrecompileAddresses,
    BBQAlgIds,
    AlgorithmState,
    IPQPubkeyRegistry,
    IAlgorithmRegistry
} from "../src/l2/IBBQPrecompiles.sol";
import {BBQNativeAccount} from "../src/l2/BBQNativeAccount.sol";
import {IGangLaunchpad} from "../src/l2/IGangLaunchpad.sol";
import {BBQBridgeEscrow} from "../src/l1/BBQBridgeEscrow.sol";

/// @notice Malicious receiver contract attempting reentrancy into `finalizeForcedExit` during BNB transfer.
contract ReentrantExiter {
    BBQBridgeEscrow public immutable bridge;
    uint256 public targetExitId;
    bool public attemptedReentry;
    bool public reentrySucceeded;

    constructor(BBQBridgeEscrow _bridge) {
        bridge = _bridge;
    }

    function request(bytes32 stateRoot, bytes32 bbqAccount32, uint256 amount, uint256 exitNonce, bytes32[] calldata proof)
        external
        returns (uint256)
    {
        targetExitId = bridge.requestForcedExit(stateRoot, address(0), amount, bbqAccount32, exitNonce, proof);
        return targetExitId;
    }

    receive() external payable {
        if (!attemptedReentry) {
            attemptedReentry = true;
            try bridge.finalizeForcedExit(targetExitId) {
                reentrySucceeded = true;
            } catch {
                reentrySucceeded = false;
            }
        }
    }
}

/// @notice Simple target contract to verify BBQNativeAccount execution & value transfer.
contract MockVaultReceiver {
    uint256 public lastValue;
    bytes32 public lastTag;

    function ping(bytes32 tag) external payable returns (bytes32) {
        lastValue = msg.value;
        lastTag = tag;
        return keccak256(abi.encodePacked("PONG", tag));
    }
}

/// @title BBQContractsTest
/// @notice End-to-end Foundry test suite for BBQ BNB Chain L1 Bridge/Escrow & BBQ-L2 PQ-EVM Native AA + Precompiles.
contract BBQContractsTest is TestBase {
    // Actors
    address internal governance = address(0xA001);
    address internal sequencer = address(0xA002);
    address internal alice = address(0xA003);
    address internal bob = address(0xA004);
    address internal attacker = address(0xA005);
    address internal guardian1 = address(0xB001);
    address internal guardian2 = address(0xB002);
    address internal guardian3 = address(0xB003);
    address internal guardian4 = address(0xB004);

    // Canonical 32-byte BBQ-L2 PQ addresses
    bytes32 internal alicePQ32 = keccak256("bbq0x-alice-pq-account-v1");
    bytes32 internal bobPQ32 = keccak256("bbq0x-bob-pq-account-v1");
    bytes32 internal whitehatPayout32 = keccak256("bbq0x-whitehat-breaker-payout");
    bytes32 internal genesisRoot = keccak256("BBQ-L2-GENESIS-STATE-ROOT-V1");

    // L1 Contracts
    MockSTARKVerifier internal starkVerifier;
    BBQBridgeEscrow internal bridge;
    MockERC20 internal gangToken;

    // L2 Contracts & Keys
    BBQNativeAccount internal account;
    MockVaultReceiver internal receiver;

    bytes internal mldsaPk1;
    bytes32 internal mldsaPkId1;
    bytes internal hybridPk1;
    bytes32 internal hybridPkId1;
    bytes internal slh128Pk1;
    bytes32 internal slh128PkId1;
    bytes internal slhRecoveryPk1;
    bytes32 internal slhRecoveryCommit1;
    bytes internal slhRecoveryPk2;
    bytes32 internal slhRecoveryCommit2;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.roll(100);

        // 1. Etch unified BBQ-L2 PQ-EVM Precompiles at canonical addresses 0x0100 - 0x010F
        vm.etch(BBQPrecompileAddresses.ML_DSA_65_VERIFY, address(new MockMLDSA65Verify()).code);
        vm.etch(BBQPrecompileAddresses.SLH_DSA_128S_VERIFY, address(new MockSLHDSA128sVerify()).code);
        vm.etch(BBQPrecompileAddresses.SLH_DSA_192S_VERIFY, address(new MockSLHDSA192sVerify()).code);
        vm.etch(BBQPrecompileAddresses.PQ_HYBRID_VERIFY, address(new MockPQHybridVerify()).code);
        vm.etch(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY, address(new MockPQPubkeyRegistry()).code);
        vm.etch(BBQPrecompileAddresses.ALGORITHM_REGISTRY, address(new MockAlgorithmRegistry()).code);

        MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).initGenesis();

        // 2. Register PQ pubkeys in 0x010E PQ_PUBKEY_REGISTRY
        IPQPubkeyRegistry pkReg = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY);

        mldsaPk1 = PQMockSignHelper.makePubkey(BBQAlgIds.ML_DSA_65_PK_LEN, keccak256("ALICE-MLDSA65-1"));
        mldsaPkId1 = pkReg.registerPK(BBQAlgIds.ML_DSA_65, mldsaPk1);

        hybridPk1 = PQMockSignHelper.makePubkey(BBQAlgIds.HYBRID_MLDSA65_SLH128S_PK_LEN, keccak256("ALICE-HYBRID-1"));
        hybridPkId1 = pkReg.registerPK(BBQAlgIds.HYBRID_MLDSA65_SLH128S, hybridPk1);

        slh128Pk1 = PQMockSignHelper.makePubkey(BBQAlgIds.SLH_DSA_128S_PK_LEN, keccak256("ALICE-SLH128S-PRIMARY"));
        slh128PkId1 = pkReg.registerPK(BBQAlgIds.SLH_DSA_SHA2_128S, slh128Pk1);

        // Cold SLH-DSA recovery keys (commit-only, never registered on-chain until emergency reveal)
        slhRecoveryPk1 = PQMockSignHelper.makePubkey(BBQAlgIds.SLH_DSA_128S_PK_LEN, keccak256("ALICE-SLH-RECOVERY-1"));
        slhRecoveryCommit1 = keccak256(abi.encodePacked("BBQ-RECOVERY-V1", BBQAlgIds.SLH_DSA_SHA2_128S, slhRecoveryPk1));

        slhRecoveryPk2 = PQMockSignHelper.makePubkey(BBQAlgIds.SLH_DSA_128S_PK_LEN, keccak256("ALICE-SLH-RECOVERY-2"));
        slhRecoveryCommit2 = keccak256(abi.encodePacked("BBQ-RECOVERY-V1", BBQAlgIds.SLH_DSA_SHA2_128S, slhRecoveryPk2));

        // 3. Deploy L2 BBQNativeAccount (2-of-3 guardians, 5 ether vault threshold, 48h recovery delay)
        address[] memory guardians = new address[](3);
        guardians[0] = guardian1;
        guardians[1] = guardian2;
        guardians[2] = guardian3;

        account = new BBQNativeAccount(
            alicePQ32,
            BBQAlgIds.ML_DSA_65,
            mldsaPkId1,
            BBQAlgIds.SLH_DSA_SHA2_128S,
            slhRecoveryCommit1,
            5 ether,
            48 hours,
            guardians,
            2
        );
        vm.deal(address(account), 20 ether);
        receiver = new MockVaultReceiver();

        // 4. Deploy L1 BBQBridgeEscrow (7-day mainnet exit window) + Mock BEP-20 + Pluggable BBQ-STARK Verifier
        starkVerifier = new MockSTARKVerifier();
        bridge = new BBQBridgeEscrow(
            governance,
            sequencer,
            address(starkVerifier),
            genesisRoot,
            7 days
        );
        gangToken = new MockERC20("Gang Agent Token", "GANG");

        // Fund L1 users & Native AA account
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
        vm.deal(attacker, 10 ether);
        gangToken.mint(alice, 1_000_000 ether);
        gangToken.mint(bob, 1_000_000 ether);
        gangToken.mint(address(account), 10_000 ether);
    }

    // =========================================================================
    // 1. L1 Bridge Deposits: BNB & BEP-20 to 32-byte PQ Addresses
    // =========================================================================

    function testDepositBNBToPQAddress() public {
        vm.expectEmit(true, true, true, true, address(bridge));
        emit BBQBridgeEscrow.DepositBNB(1, alice, alicePQ32, 3 ether, block.timestamp);

        vm.prank(alice);
        uint256 depositId = bridge.depositBNB{value: 3 ether}(alicePQ32);

        assertEq(depositId, 1, "depositId should be 1");
        assertEq(bridge.totalEscrowed(address(0)), 3 ether, "escrowed BNB mismatch");
        assertEq(address(bridge).balance, 3 ether, "contract BNB balance mismatch");
    }

    function testDepositBEP20ToPQAddress() public {
        vm.startPrank(alice);
        gangToken.approve(address(bridge), 2500 ether);

        vm.expectEmit(true, true, true, true, address(bridge));
        emit BBQBridgeEscrow.DepositToken(1, address(gangToken), alice, alicePQ32, 2500 ether, block.timestamp);

        uint256 depositId = bridge.depositToken(address(gangToken), 2500 ether, alicePQ32);
        vm.stopPrank();

        assertEq(depositId, 1, "token depositId should be 1");
        assertEq(bridge.totalEscrowed(address(gangToken)), 2500 ether, "escrowed token mismatch");
        assertEq(gangToken.balanceOf(address(bridge)), 2500 ether, "bridge token balance mismatch");
    }

    function testDepositRejectsInvalidInputsAndDirectBNBTransfer() public {
        vm.prank(alice);
        vm.expectRevert(BBQBridgeEscrow.InvalidRecipient.selector);
        bridge.depositBNB{value: 1 ether}(bytes32(0));

        vm.prank(alice);
        vm.expectRevert(BBQBridgeEscrow.ZeroAmount.selector);
        bridge.depositBNB{value: 0}(alicePQ32);

        vm.prank(alice);
        vm.expectRevert(BBQBridgeEscrow.InvalidToken.selector);
        bridge.depositToken(address(0), 100 ether, alicePQ32);

        // Bare ETH/BNB transfer without depositBNB must revert
        vm.prank(alice);
        (bool ok,) = address(bridge).call{value: 1 ether}("");
        assertFalse(ok, "direct BNB transfer must fail");
    }

    // =========================================================================
    // 2. BBQ-STARK Batch State Root Progression & Continuity Checks
    // =========================================================================

    function testCommitStarkBatchSequentialProgression() public {
        bytes32 root1 = keccak256("STATE-ROOT-BATCH-1");
        bytes memory meta1 = abi.encodePacked("bbq-stark-meta-1");
        bytes32 proofHash1 = starkVerifier.computeValidBatchProofHash(1, genesisRoot, root1, meta1);

        vm.prank(sequencer);
        bridge.commitStarkBatch(1, genesisRoot, root1, proofHash1, meta1);

        assertEq(bridge.latestBatchId(), 1, "batchId should advance to 1");
        assertEq(bridge.latestStateRoot(), root1, "latestStateRoot should be root1");
        assertTrue(bridge.knownStateRoots(root1), "root1 should be known");
        assertEq(bridge.stateRootBatchId(root1), 1, "stateRootBatchId(root1) should be 1");

        bytes32 root2 = keccak256("STATE-ROOT-BATCH-2");
        bytes memory meta2 = abi.encodePacked("bbq-stark-meta-2");
        bytes32 proofHash2 = starkVerifier.computeValidBatchProofHash(2, root1, root2, meta2);

        vm.prank(sequencer);
        bridge.commitStarkBatch(2, root1, root2, proofHash2, meta2);

        assertEq(bridge.latestBatchId(), 2, "batchId should advance to 2");
        assertEq(bridge.latestStateRoot(), root2, "latestStateRoot should be root2");
        assertEq(bridge.stateRootBatchId(root2), 2, "stateRootBatchId(root2) should be 2");
    }

    function testCommitStarkBatchRevertsOnInvalidPrevRoot() public {
        bytes32 wrongPrev = keccak256("WRONG-PREV-ROOT");
        bytes32 root1 = keccak256("STATE-ROOT-1");
        bytes memory meta = abi.encodePacked("bbq-stark-meta");
        bytes32 proofHash = starkVerifier.computeValidBatchProofHash(1, wrongPrev, root1, meta);

        vm.prank(sequencer);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.InvalidPrevStateRoot.selector, genesisRoot, wrongPrev));
        bridge.commitStarkBatch(1, wrongPrev, root1, proofHash, meta);
    }

    function testCommitStarkBatchRevertsOnSkippedBatchIdInvalidProofOrUnauthorized() public {
        bytes32 root1 = keccak256("STATE-ROOT-1");
        bytes memory meta = abi.encodePacked("bbq-stark-meta");
        bytes32 proofHash = starkVerifier.computeValidBatchProofHash(2, genesisRoot, root1, meta);

        // Skipped batchId (2 instead of 1)
        vm.prank(sequencer);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.InvalidBatchId.selector, 1, 2));
        bridge.commitStarkBatch(2, genesisRoot, root1, proofHash, meta);

        // Unauthorized caller
        bytes32 validHash1 = starkVerifier.computeValidBatchProofHash(1, genesisRoot, root1, meta);
        vm.prank(attacker);
        vm.expectRevert(BBQBridgeEscrow.Unauthorized.selector);
        bridge.commitStarkBatch(1, genesisRoot, root1, validHash1, meta);

        // Tampered proofHash
        vm.prank(sequencer);
        vm.expectRevert(BBQBridgeEscrow.InvalidStarkProof.selector);
        bridge.commitStarkBatch(1, genesisRoot, root1, keccak256("FAKE-PROOF"), meta);
    }

    // =========================================================================
    // 3. L1 Forced Withdrawal Channel (S5.1, S5.2, S5.3 + Security)
    // =========================================================================

    function _commitTwoLeafRoot(uint256 batchId, bytes32 leafA, bytes32 leafB) internal returns (bytes32 newRoot) {
        bytes32 prevRoot = bridge.latestStateRoot();
        newRoot = bridge.hashMerklePair(leafA, leafB);
        bytes memory meta = abi.encodePacked("batch-meta-", batchId);
        bytes32 proofHash = starkVerifier.computeValidBatchProofHash(batchId, prevRoot, newRoot, meta);

        vm.prank(sequencer);
        bridge.commitStarkBatch(batchId, prevRoot, newRoot, proofHash, meta);
    }

    function testForcedExitBNBHappypath() public {
        vm.prank(alice);
        bridge.depositBNB{value: 10 ether}(alicePQ32);
        vm.prank(bob);
        bridge.depositBNB{value: 5 ether}(bobPQ32);

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 10 ether, 0);
        bytes32 bobLeaf = bridge.computeExitLeaf(bobPQ32, bob, address(0), 5 ether, 0);
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, bobLeaf);

        bytes32[] memory aliceProof = new bytes32[](1);
        aliceProof[0] = bobLeaf;

        uint256 aliceBalBefore = alice.balance;

        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(root1, address(0), 10 ether, alicePQ32, 0, aliceProof);
        assertEq(exitId, 1, "exitId should be 1");
        assertEq(bridge.totalReservedForExits(address(0)), 10 ether, "reserved BNB mismatch");

        vm.warp(block.timestamp + 7 days);

        // Anyone (even Bob) can finalize, and funds go strictly to Alice
        vm.prank(bob);
        bridge.finalizeForcedExit(exitId);

        assertEq(alice.balance, aliceBalBefore + 10 ether, "Alice must receive 10 BNB");
        assertEq(bridge.totalEscrowed(address(0)), 5 ether, "remaining escrowed BNB should be 5");
        assertEq(bridge.totalReservedForExits(address(0)), 0, "reserved BNB should be 0");
        assertEq(bridge.exitNonces(alicePQ32, address(0)), 1, "Alice BNB exitNonce must increment to 1");
    }

    /// @notice N4 regression test: when sequencer halts permanently at `root1` where user holds BOTH BNB and BEP-20
    ///         with `exitNonce == 0` for each, user can force-exit BNB (`exitNonces[acc][0] -> 1`) AND THEN force-exit
    ///         BEP-20 from the EXACT SAME `root1` (`exitNonces[acc][token] == 0 -> 1`).
    function testForcedExitMultipleAssetsFromSameHaltedRootWithPerTokenNonces() public {
        // Alice deposits both BNB and GANG BEP-20
        vm.startPrank(alice);
        bridge.depositBNB{value: 6 ether}(alicePQ32);
        gangToken.approve(address(bridge), 2000 ether);
        bridge.depositToken(address(gangToken), 2000 ether, alicePQ32);
        vm.stopPrank();

        // Sequencer commits batch 1 containing BOTH Alice's BNB leaf (nonce 0) and GANG leaf (nonce 0), then HALTS!
        bytes32 bnbLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 6 ether, 0);
        bytes32 tokenLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(gangToken), 2000 ether, 0);
        bytes32 haltedRoot1 = _commitTwoLeafRoot(1, bnbLeaf, tokenLeaf);

        bytes32[] memory bnbProof = new bytes32[](1);
        bnbProof[0] = tokenLeaf;
        bytes32[] memory tokenProof = new bytes32[](1);
        tokenProof[0] = bnbLeaf;

        uint256 bnbBefore = alice.balance;
        uint256 tokenBefore = gangToken.balanceOf(alice);

        // 1. Alice force-exits BNB first and finalizes -> BNB exitNonce becomes 1, GANG exitNonce stays 0!
        vm.prank(alice);
        uint256 bnbExitId = bridge.requestForcedExit(haltedRoot1, address(0), 6 ether, alicePQ32, 0, bnbProof);
        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(bnbExitId);

        assertEq(alice.balance, bnbBefore + 6 ether, "Alice must receive 6 BNB");
        assertEq(bridge.exitNonces(alicePQ32, address(0)), 1, "BNB exitNonce must be 1");
        assertEq(bridge.exitNonces(alicePQ32, address(gangToken)), 0, "GANG exitNonce must still be 0");

        // 2. Sequencer is STILL halted (no new root!) -> Alice force-exits GANG from the EXACT SAME haltedRoot1!
        vm.prank(alice);
        uint256 tokenExitId =
            bridge.requestForcedExit(haltedRoot1, address(gangToken), 2000 ether, alicePQ32, 0, tokenProof);
        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(tokenExitId);

        assertEq(gangToken.balanceOf(alice), tokenBefore + 2000 ether, "Alice must recover 2000 GANG from same halted root");
        assertEq(bridge.exitNonces(alicePQ32, address(gangToken)), 1, "GANG exitNonce must increment to 1");
    }

    /// @notice S5.1 regression test: forced exit succeeds against a HISTORICAL `knownStateRoot` even after
    ///         a fast-producing sequencer commits newer batches advancing `latestStateRoot`.
    function testForcedExitAgainstHistoricalStateRootAfterNewerBatchesCommitted() public {
        vm.prank(alice);
        bridge.depositBNB{value: 8 ether}(alicePQ32);

        // Batch 1 contains Alice's proof
        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 8 ether, 0);
        bytes32 other1 = keccak256("BATCH-1-OTHER");
        bytes32 historicalRoot1 = _commitTwoLeafRoot(1, aliceLeaf, other1);

        // Sequencer rapidly advances batches 2 and 3 with completely different roots
        _commitTwoLeafRoot(2, keccak256("BATCH-2-A"), keccak256("BATCH-2-B"));
        _commitTwoLeafRoot(3, keccak256("BATCH-3-A"), keccak256("BATCH-3-B"));
        assertEq(bridge.latestBatchId(), 3, "sequencer advanced to batch 3");

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = other1;

        // Unknown/uncommitted root MUST revert
        bytes32 fakeRoot = keccak256("UNCOMMITTED-ROOT");
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.UnknownStateRoot.selector, fakeRoot));
        bridge.requestForcedExit(fakeRoot, address(0), 8 ether, alicePQ32, 0, proof);

        // Historical root1 from batch 1 MUST STILL SUCCEED!
        uint256 balBefore = alice.balance;
        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(historicalRoot1, address(0), 8 ether, alicePQ32, 0, proof);

        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(exitId);

        assertEq(alice.balance, balBefore + 8 ether, "Alice must recover BNB using historical stateRoot");
        assertEq(bridge.exitNonces(alicePQ32, address(0)), 1, "exitNonce should increment to 1");
    }

    /// @notice S5.2 regression test: (1) challenged exit does NOT brick future withdrawals of the same amount;
    ///         (2) legitimate repeat withdrawals of the exact same `(account, recipient, token, amount)` succeed
    ///         using incrementing `exitNonce`.
    function testForcedExitRepeatSameAmountWithExitNonceAndReExitAfterChallenge() public {
        vm.prank(alice);
        bridge.depositBNB{value: 15 ether}(alicePQ32);

        // 1. Batch 1: Alice requests 5 BNB exit with exitNonce=0, sequencer legitimately challenges it
        bytes32 leafNonce0 = bridge.computeExitLeaf(alicePQ32, alice, address(0), 5 ether, 0);
        bytes32 other1 = keccak256("OTHER-1");
        bytes32 root1 = _commitTwoLeafRoot(1, leafNonce0, other1);

        bytes32[] memory proof1 = new bytes32[](1);
        proof1[0] = other1;

        vm.prank(alice);
        uint256 exitId1 = bridge.requestForcedExit(root1, address(0), 5 ether, alicePQ32, 0, proof1);

        bytes memory challengeMeta = abi.encodePacked("settled-on-l2-batch-1");
        bytes32 challengeHash = starkVerifier.computeValidChallengeProofHash(exitId1, leafNonce0, root1, challengeMeta);
        vm.prank(sequencer);
        bridge.challengeForcedExit(exitId1, challengeHash, challengeMeta);

        // Re-submitting exact same challenged (root1, leafNonce0) MUST revert ExitRootLeafChallenged
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.ExitRootLeafChallenged.selector, root1, leafNonce0));
        bridge.requestForcedExit(root1, address(0), 5 ether, alicePQ32, 0, proof1);

        // 2. Batch 2: Alice is NOT bricked — she exits 5 BNB again with exitNonce=0 against newer root2!
        bytes32 other2 = keccak256("OTHER-2");
        bytes32 root2 = _commitTwoLeafRoot(2, leafNonce0, other2);
        bytes32[] memory proof2 = new bytes32[](1);
        proof2[0] = other2;

        uint256 balBefore = alice.balance;
        vm.prank(alice);
        uint256 exitId2 = bridge.requestForcedExit(root2, address(0), 5 ether, alicePQ32, 0, proof2);
        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(exitId2);

        assertEq(alice.balance, balBefore + 5 ether, "first finalized 5 BNB exit must succeed after prior challenge");
        assertEq(bridge.exitNonces(alicePQ32, address(0)), 1, "exitNonce must now be 1");

        // 3. Batch 3: Repeat exit of the EXACT SAME 5 BNB amount using exitNonce=1!
        bytes32 leafNonce1 = bridge.computeExitLeaf(alicePQ32, alice, address(0), 5 ether, 1);
        bytes32 other3 = keccak256("OTHER-3");
        bytes32 root3 = _commitTwoLeafRoot(3, leafNonce1, other3);
        bytes32[] memory proof3 = new bytes32[](1);
        proof3[0] = other3;

        // Wrong exitNonce (0 instead of 1) MUST revert InvalidExitNonce
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.InvalidExitNonce.selector, 1, 0));
        bridge.requestForcedExit(root3, address(0), 5 ether, alicePQ32, 0, proof3);

        // Valid exitNonce=1 SUCCEEDS!
        vm.prank(alice);
        uint256 exitId3 = bridge.requestForcedExit(root3, address(0), 5 ether, alicePQ32, 1, proof3);
        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(exitId3);

        assertEq(alice.balance, balBefore + 10 ether, "repeat 5 BNB exit with exitNonce=1 must succeed");
        assertEq(bridge.exitNonces(alicePQ32, address(0)), 2, "exitNonce must increment to 2");
        assertEq(bridge.totalEscrowed(address(0)), 5 ether, "remaining escrow should be 5 BNB");
    }

    /// @notice S5.3 regression test: `scheduleStarkVerifier` & `scheduleSequencer` enforce `exitWindow + 2 days`
    ///         timelock so governance cannot instantly swap verifier/sequencer to steal escrowed funds.
    function testGovernanceTimelockRequiresExitWindowPlus2Days() public {
        address newVerifier = address(new MockSTARKVerifier());
        address newSequencer = address(0xC001);

        uint64 expectedDelay = bridge.exitWindow() + 2 days;
        assertEq(bridge.governanceTimelockDelay(), expectedDelay, "delay must be exitWindow + 2 days");

        // 1. Schedule verifier & sequencer changes
        uint64 scheduledAt = uint64(block.timestamp);
        uint64 executeAfter = scheduledAt + expectedDelay;

        vm.startPrank(governance);
        bridge.scheduleStarkVerifier(newVerifier);
        bridge.scheduleSequencer(newSequencer);

        // Premature execution right after full 7-day exitWindow (still 2 days short!) MUST REVERT
        vm.warp(scheduledAt + 7 days);
        vm.expectRevert(
            abi.encodeWithSelector(BBQBridgeEscrow.TimelockNotElapsed.selector, executeAfter, scheduledAt + 7 days)
        );
        bridge.executeStarkVerifier();

        vm.expectRevert(
            abi.encodeWithSelector(BBQBridgeEscrow.TimelockNotElapsed.selector, executeAfter, scheduledAt + 7 days)
        );
        bridge.executeSequencer();

        // 1 second before executeAfter -> MUST REVERT
        vm.warp(executeAfter - 1);
        vm.expectRevert(
            abi.encodeWithSelector(BBQBridgeEscrow.TimelockNotElapsed.selector, executeAfter, executeAfter - 1)
        );
        bridge.executeStarkVerifier();

        // At exact executeAfter -> SUCCEEDS
        vm.warp(executeAfter);
        bridge.executeStarkVerifier();
        bridge.executeSequencer();

        assertEq(address(bridge.starkVerifier()), newVerifier, "verifier should update after timelock");
        assertEq(bridge.sequencer(), newSequencer, "sequencer should update after timelock");

        // 2. Schedule & cancel flow
        bridge.scheduleStarkVerifier(address(starkVerifier));
        bridge.cancelStarkVerifier();
        vm.expectRevert(BBQBridgeEscrow.NoPendingChange.selector);
        bridge.executeStarkVerifier();

        bridge.scheduleSequencer(sequencer);
        bridge.cancelSequencer();
        vm.expectRevert(BBQBridgeEscrow.NoPendingChange.selector);
        bridge.executeSequencer();
        vm.stopPrank();
    }

    function testForcedExitBEP20WorksEvenWhenDepositsPaused() public {
        vm.startPrank(alice);
        gangToken.approve(address(bridge), 5000 ether);
        bridge.depositToken(address(gangToken), 5000 ether, alicePQ32);
        vm.stopPrank();

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(gangToken), 5000 ether, 0);
        bytes32 dummyLeaf = keccak256("OTHER-LEAF");
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, dummyLeaf);

        vm.prank(governance);
        bridge.setDepositsPaused(true);

        vm.prank(bob);
        vm.expectRevert(BBQBridgeEscrow.DepositsPausedError.selector);
        bridge.depositBNB{value: 1 ether}(bobPQ32);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = dummyLeaf;

        uint256 balBefore = gangToken.balanceOf(alice);
        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(root1, address(gangToken), 5000 ether, alicePQ32, 0, proof);

        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(exitId);

        assertEq(gangToken.balanceOf(alice), balBefore + 5000 ether, "Alice must recover BEP-20 even while paused");
        assertEq(bridge.totalEscrowed(address(gangToken)), 0, "BEP-20 escrow should be 0");
    }

    function testForcedExitRevertsPrematureFinalization() public {
        vm.prank(alice);
        bridge.depositBNB{value: 4 ether}(alicePQ32);

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 4 ether, 0);
        bytes32 otherLeaf = keccak256("OTHER");
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, otherLeaf);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = otherLeaf;

        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(root1, address(0), 4 ether, alicePQ32, 0, proof);
        uint64 unlockAt = uint64(block.timestamp) + 7 days;

        vm.warp(unlockAt - 1);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.ExitWindowNotElapsed.selector, unlockAt, unlockAt - 1));
        bridge.finalizeForcedExit(exitId);

        vm.warp(unlockAt);
        bridge.finalizeForcedExit(exitId);
        assertEq(bridge.totalEscrowed(address(0)), 0, "escrow should be drained after valid unlock");
    }

    function testForcedExitRevertsDoubleClaimAndLeafReplay() public {
        vm.prank(alice);
        bridge.depositBNB{value: 12 ether}(alicePQ32);

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 4 ether, 0);
        bytes32 otherLeaf = keccak256("OTHER");
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, otherLeaf);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = otherLeaf;

        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(root1, address(0), 4 ether, alicePQ32, 0, proof);

        // Duplicate request while pending -> reverts ActiveExitAlreadyExists
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.ActiveExitAlreadyExists.selector, exitId));
        bridge.requestForcedExit(root1, address(0), 4 ether, alicePQ32, 0, proof);

        // Finalize once
        vm.warp(block.timestamp + 7 days);
        bridge.finalizeForcedExit(exitId);

        // Double-claim same exitId -> MUST REVERT ExitNotPending
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.ExitNotPending.selector, exitId));
        bridge.finalizeForcedExit(exitId);

        // Re-requesting in same batchId -> MUST REVERT StaleBatchForExit
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.StaleBatchForExit.selector, 2, 1));
        bridge.requestForcedExit(root1, address(0), 4 ether, alicePQ32, 1, proof);

        // Replaying old nonce 0 leaf in batch 2 -> MUST REVERT InvalidExitNonce (and usedExitLeaves blocks it too)
        bytes32 root2 = _commitTwoLeafRoot(2, aliceLeaf, otherLeaf);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.InvalidExitNonce.selector, 1, 0));
        bridge.requestForcedExit(root2, address(0), 4 ether, alicePQ32, 0, proof);
    }

    function testForcedExitRevertsWrongRecipientOrInvalidProof() public {
        vm.prank(alice);
        bridge.depositBNB{value: 5 ether}(alicePQ32);

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 5 ether, 0);
        bytes32 otherLeaf = keccak256("OTHER");
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, otherLeaf);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = otherLeaf;

        vm.prank(attacker);
        vm.expectRevert(BBQBridgeEscrow.InvalidMerkleProof.selector);
        bridge.requestForcedExit(root1, address(0), 5 ether, alicePQ32, 0, proof);

        vm.prank(bob);
        bridge.depositBNB{value: 5 ether}(bobPQ32);
        vm.prank(alice);
        vm.expectRevert(BBQBridgeEscrow.InvalidMerkleProof.selector);
        bridge.requestForcedExit(root1, address(0), 6 ether, alicePQ32, 0, proof);
    }

    function testForcedExitReentrancyAttackBlocked() public {
        ReentrantExiter evil = new ReentrantExiter(bridge);
        bytes32 evilPQ32 = keccak256("bbq0x-evil");

        vm.prank(alice);
        bridge.depositBNB{value: 10 ether}(alicePQ32);

        bytes32 evilLeaf = bridge.computeExitLeaf(evilPQ32, address(evil), address(0), 3 ether, 0);
        bytes32 otherLeaf = keccak256("HONEST");
        bytes32 root1 = _commitTwoLeafRoot(1, evilLeaf, otherLeaf);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = otherLeaf;

        uint256 exitId = evil.request(root1, evilPQ32, 3 ether, 0, proof);
        vm.warp(block.timestamp + 7 days);

        bridge.finalizeForcedExit(exitId);

        assertTrue(evil.attemptedReentry(), "reentrancy should have been attempted");
        assertFalse(evil.reentrySucceeded(), "reentrancy MUST be blocked");
        assertEq(address(evil).balance, 3 ether, "attacker must only receive 3 BNB once");
        assertEq(bridge.totalEscrowed(address(0)), 7 ether, "escrow must retain 7 BNB");
    }

    function testForcedExitSequencerChallengeRequiresValidStarkProof() public {
        vm.prank(alice);
        bridge.depositBNB{value: 5 ether}(alicePQ32);

        bytes32 aliceLeaf = bridge.computeExitLeaf(alicePQ32, alice, address(0), 5 ether, 0);
        bytes32 otherLeaf = keccak256("OTHER");
        bytes32 root1 = _commitTwoLeafRoot(1, aliceLeaf, otherLeaf);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = otherLeaf;

        vm.prank(alice);
        uint256 exitId = bridge.requestForcedExit(root1, address(0), 5 ether, alicePQ32, 0, proof);

        vm.prank(sequencer);
        vm.expectRevert(BBQBridgeEscrow.InvalidStarkProof.selector);
        bridge.challengeForcedExit(exitId, keccak256("FAKE"), abi.encodePacked("fake-meta"));

        bytes memory meta = abi.encodePacked("l2-already-settled-proof");
        bytes32 challengeHash = starkVerifier.computeValidChallengeProofHash(exitId, aliceLeaf, root1, meta);

        vm.prank(sequencer);
        bridge.challengeForcedExit(exitId, challengeHash, meta);

        assertEq(bridge.totalReservedForExits(address(0)), 0, "reserved liquidity should be released");
        vm.warp(block.timestamp + 7 days);
        vm.expectRevert(abi.encodeWithSelector(BBQBridgeEscrow.ExitNotPending.selector, exitId));
        bridge.finalizeForcedExit(exitId);
    }

    // =========================================================================
    // 4. BBQ-L2 Native PQ AA: Execution, BEP-20 Vault Threshold, Guardians & Breaker
    // =========================================================================

    function testNativeAAExecuteAndNonceReplayProtection() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory callData = abi.encodeWithSelector(MockVaultReceiver.ping.selector, keccak256("HELLO-BBQ"));

        bytes32 digest = account.computeExecuteDigest(0, address(receiver), 1 ether, callData, deadline);
        bytes memory sig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, digest, "BBQ-AA-TX-V1", mldsaPk1
        );

        bytes memory ret = account.execute(address(receiver), 1 ether, callData, deadline, sig);
        assertEq(
            abi.decode(ret, (bytes32)), keccak256(abi.encodePacked("PONG", keccak256("HELLO-BBQ"))), "return mismatch"
        );
        assertEq(account.nonce(), 1, "nonce should increment to 1");
        assertEq(receiver.lastValue(), 1 ether, "receiver should receive 1 ether");

        vm.expectRevert(BBQNativeAccount.InvalidSignature.selector);
        account.execute(address(receiver), 1 ether, callData, deadline, sig);

        vm.warp(deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.DeadlineExpired.selector, deadline, deadline + 1));
        account.execute(address(receiver), 1 ether, callData, deadline, sig);
    }

    /// @notice M5 regression test (Part A): BEP-20 `transfer`/`approve` calldata exceeding `tokenVaultThresholds`
    ///         requires vault-tier approval, and `revokeGuardianApproval` revokes prior guardian approval.
    function testNativeAABEP20TokenVaultThresholdsAndApprovalRevocation() public {
        uint64 deadline = uint64(block.timestamp + 2 hours);

        // 1. Configure per-token BEP-20 vault threshold = 100 GANG (> 5 ether default -> relaxing requires guardian quorum)
        bytes32 cfgDigest = account.computeConfigDigest(0, 4, address(gangToken), 100 ether, deadline);
        bytes memory cfgSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, cfgDigest, "BBQ-AA-CONFIG-V1", mldsaPk1
        );

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.GuardianQuorumRequired.selector, 2, 0));
        account.setTokenVaultThreshold(address(gangToken), 100 ether, deadline, cfgSig);

        vm.prank(guardian1);
        account.approveVaultTx(cfgDigest);
        vm.prank(guardian2);
        account.approveVaultTx(cfgDigest);

        account.setTokenVaultThreshold(address(gangToken), 100 ether, deadline, cfgSig);
        assertEq(account.tokenVaultThresholds(address(gangToken)), 100 ether, "token vault threshold must be 100");

        // 2. BEP-20 transfer of 150 GANG (> 100 GANG threshold, native value = 0!) MUST require guardian quorum
        bytes memory transferData = abi.encodeWithSelector(MockERC20.transfer.selector, bob, 150 ether);
        bytes32 txDigest = account.computeExecuteDigest(1, address(gangToken), 0, transferData, deadline);
        bytes memory txSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, txDigest, "BBQ-AA-TX-V1", mldsaPk1
        );

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 150 ether, 100 ether));
        account.execute(address(gangToken), 0, transferData, deadline, txSig);

        // 3. Guardian 1 & 2 approve, then Guardian 2 REVOKES approval -> execution MUST STILL REVERT!
        vm.prank(guardian1);
        account.approveVaultTx(txDigest);
        vm.prank(guardian2);
        account.approveVaultTx(txDigest);
        vm.prank(guardian2);
        account.revokeGuardianApproval(txDigest);
        assertEq(account.vaultTxApprovals(txDigest), 1, "approval count should drop to 1 after revocation");

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 150 ether, 100 ether));
        account.execute(address(gangToken), 0, transferData, deadline, txSig);

        // Guardian 3 approves -> reaches 2-of-3 -> BEP-20 transfer SUCCEEDS!
        uint256 bobTokensBefore = gangToken.balanceOf(bob);
        vm.prank(guardian3);
        account.approveVaultTx(txDigest);
        account.execute(address(gangToken), 0, transferData, deadline, txSig);
        assertEq(gangToken.balanceOf(bob), bobTokensBefore + 150 ether, "Bob should receive 150 GANG");

        // 4. BEP-20 approve() > 100 GANG is also protected by tokenVaultThresholds
        bytes memory approveData = abi.encodeWithSelector(MockERC20.approve.selector, attacker, 500 ether);
        bytes32 appDigest = account.computeExecuteDigest(2, address(gangToken), 0, approveData, deadline);
        bytes memory appSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, appDigest, "BBQ-AA-TX-V1", mldsaPk1
        );
        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 500 ether, 100 ether));
        account.execute(address(gangToken), 0, approveData, deadline, appSig);
    }

    /// @notice M5 regression test (Part B): dynamic guardian lifecycle (`addGuardian`, `setGuardianThreshold`,
    ///         `removeGuardian`) requires primary PQ key + guardian quorum and prevents dropping below threshold.
    function testNativeAAGuardianLifecycleAddRemoveThreshold() public {
        uint64 deadline = uint64(block.timestamp + 2 hours);

        // 1. addGuardian(guardian4) without guardian quorum reverts; with 2-of-3 quorum succeeds
        bytes32 addDigest = account.computeConfigDigest(0, 1, guardian4, 0, deadline);
        bytes memory addSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, addDigest, "BBQ-AA-CONFIG-V1", mldsaPk1
        );
        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.GuardianQuorumRequired.selector, 2, 0));
        account.addGuardian(guardian4, deadline, addSig);

        vm.prank(guardian1);
        account.approveVaultTx(addDigest);
        vm.prank(guardian2);
        account.approveVaultTx(addDigest);
        account.addGuardian(guardian4, deadline, addSig);
        assertTrue(account.isGuardian(guardian4), "guardian4 must be added");
        assertEq(account.guardianCount(), 4, "guardianCount must be 4");

        // 2. Raise guardianThreshold from 2 -> 3
        bytes32 thrDigest = account.computeConfigDigest(1, 3, address(0), 3, deadline);
        bytes memory thrSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, thrDigest, "BBQ-AA-CONFIG-V1", mldsaPk1
        );
        vm.prank(guardian1);
        account.approveVaultTx(thrDigest);
        vm.prank(guardian4);
        account.approveVaultTx(thrDigest);
        account.setGuardianThreshold(3, deadline, thrSig);
        assertEq(account.guardianThreshold(), 3, "guardianThreshold must update to 3");

        // 3. Remove guardian1 (requires 3-of-4 approvals)
        bytes32 remDigest = account.computeConfigDigest(2, 2, guardian1, 0, deadline);
        bytes memory remSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, remDigest, "BBQ-AA-CONFIG-V1", mldsaPk1
        );
        vm.prank(guardian2);
        account.approveVaultTx(remDigest);
        vm.prank(guardian3);
        account.approveVaultTx(remDigest);
        vm.prank(guardian4);
        account.approveVaultTx(remDigest);
        account.removeGuardian(guardian1, deadline, remSig);
        assertFalse(account.isGuardian(guardian1), "guardian1 must be removed");
        assertEq(account.guardianCount(), 3, "guardianCount must be 3");

        // 4. Dropping guardianCount below guardianThreshold (3 - 1 < 3) MUST REVERT
        bytes32 remDigest2 = account.computeConfigDigest(3, 2, guardian2, 0, deadline);
        bytes memory remSig2 = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, remDigest2, "BBQ-AA-CONFIG-V1", mldsaPk1
        );
        vm.expectRevert(BBQNativeAccount.InvalidGuardianConfig.selector);
        account.removeGuardian(guardian2, deadline, remSig2);
    }

    function testNativeAAAlgorithmRotationHappyPath() public {
        bytes32 idBefore = account.accountId32();
        uint64 deadline = uint64(block.timestamp + 1 hours);

        bytes32 rotDigest =
            account.computeRotationDigest(account.nonce(), BBQAlgIds.HYBRID_MLDSA65_SLH128S, hybridPkId1, deadline);
        bytes memory sig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, rotDigest, "BBQ-AA-ROTATE-V1", mldsaPk1
        );

        account.rotateAlgorithm(BBQAlgIds.HYBRID_MLDSA65_SLH128S, hybridPkId1, deadline, sig);

        assertEq(account.primaryAlgId(), BBQAlgIds.HYBRID_MLDSA65_SLH128S, "primaryAlgId must update to 0x0003");
        assertEq(account.primaryPkId(), hybridPkId1, "primaryPkId must update");
        assertEq(account.accountId32(), idBefore, "32-byte accountId32 must NEVER change across rotation");

        // N6: Hybrid account WITH guardians (guardianThreshold == 2) MUST STILL require guardian approval above vaultThreshold!
        bytes memory callData = abi.encodeWithSelector(MockVaultReceiver.ping.selector, keccak256("VAULT-HYBRID"));
        bytes32 txDigest = account.computeExecuteDigest(account.nonce(), address(receiver), 10 ether, callData, deadline);
        bytes memory hybSig = PQMockSignHelper.sign(
            BBQAlgIds.HYBRID_MLDSA65_SLH128S,
            BBQAlgIds.HYBRID_MLDSA65_SLH128S_SIG_LEN,
            txDigest,
            "BBQ-HYB-0x03",
            hybridPk1
        );

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 10 ether, 5 ether));
        account.execute(address(receiver), 10 ether, callData, deadline, hybSig);

        vm.prank(guardian1);
        account.approveVaultTx(txDigest);
        vm.prank(guardian2);
        account.approveVaultTx(txDigest);

        account.execute(address(receiver), 10 ether, callData, deadline, hybSig);
        assertEq(receiver.lastValue(), 10 ether, "hybrid vault tx with guardian quorum should succeed");

        // When guardianThreshold == 0, orthogonal Hybrid 0x0003 satisfies Tier-2 on its own
        address[] memory noGuardians = new address[](0);
        BBQNativeAccount soloHybrid = new BBQNativeAccount(
            bobPQ32,
            BBQAlgIds.HYBRID_MLDSA65_SLH128S,
            hybridPkId1,
            BBQAlgIds.SLH_DSA_SHA2_128S,
            slhRecoveryCommit1,
            5 ether,
            48 hours,
            noGuardians,
            0
        );
        vm.deal(address(soloHybrid), 15 ether);
        bytes32 soloDigest = soloHybrid.computeExecuteDigest(0, address(receiver), 9 ether, callData, deadline);
        bytes memory soloSig = PQMockSignHelper.sign(
            BBQAlgIds.HYBRID_MLDSA65_SLH128S,
            BBQAlgIds.HYBRID_MLDSA65_SLH128S_SIG_LEN,
            soloDigest,
            "BBQ-HYB-0x03",
            hybridPk1
        );
        soloHybrid.execute(address(receiver), 9 ether, callData, deadline, soloSig);
        assertEq(receiver.lastValue(), 9 ether, "guardian-less Hybrid account satisfies Tier-2 on its own");
    }

    /// @notice N6 regression test: `increaseAllowance` & `permit` enforce token vault thresholds, and unrecognized
    ///         selectors on a vault-protected token fail closed until guardian quorum approves.
    function testNativeAAIncreaseAllowancePermitAndUnknownSelectorFailClosed() public {
        uint64 deadline = uint64(block.timestamp + 2 hours);

        // Tighten gangToken threshold to 2 ether (tightening <= 5 ether requires only primary PQ sig)
        {
            bytes32 cfgDigest = account.computeConfigDigest(0, 4, address(gangToken), 2 ether, deadline);
            bytes memory cfgSig = PQMockSignHelper.sign(
                BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, cfgDigest, "BBQ-AA-CONFIG-V1", mldsaPk1
            );
            account.setTokenVaultThreshold(address(gangToken), 2 ether, deadline, cfgSig);
        }

        // 1. increaseAllowance(attacker, 5 ether) > 2 ether MUST revert VaultThresholdExceeded
        {
            bytes memory incData = abi.encodeWithSelector(MockERC20.increaseAllowance.selector, attacker, 5 ether);
            bytes32 incDigest = account.computeExecuteDigest(1, address(gangToken), 0, incData, deadline);
            bytes memory incSig = PQMockSignHelper.sign(
                BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, incDigest, "BBQ-AA-TX-V1", mldsaPk1
            );
            vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 5 ether, 2 ether));
            account.execute(address(gangToken), 0, incData, deadline, incSig);
        }

        // 2. permit(account, attacker, 10 ether, ...) > 2 ether MUST revert VaultThresholdExceeded
        {
            bytes memory permitData = abi.encodeWithSelector(
                bytes4(0xd505accf),
                address(account),
                attacker,
                uint256(10 ether),
                uint256(deadline),
                uint8(27),
                bytes32(0),
                bytes32(0)
            );
            bytes32 permitDigest = account.computeExecuteDigest(1, address(gangToken), 0, permitData, deadline);
            bytes memory permitSig = PQMockSignHelper.sign(
                BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, permitDigest, "BBQ-AA-TX-V1", mldsaPk1
            );
            vm.expectRevert(
                abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 10 ether, 2 ether)
            );
            account.execute(address(gangToken), 0, permitData, deadline, permitSig);
        }

        // 3. Unrecognized custom selector `customSweep(bob, 1 ether)` on thresholded token FAILS CLOSED!
        {
            bytes memory customData = abi.encodeWithSelector(MockERC20.customSweep.selector, bob, 1 ether);
            bytes32 customDigest = account.computeExecuteDigest(1, address(gangToken), 0, customData, deadline);
            bytes memory customSig = PQMockSignHelper.sign(
                BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, customDigest, "BBQ-AA-TX-V1", mldsaPk1
            );
            vm.expectRevert(
                abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, type(uint256).max, 2 ether)
            );
            account.execute(address(gangToken), 0, customData, deadline, customSig);

            // With 2-of-3 guardian co-approval -> unrecognized selector succeeds cleanly
            uint256 bobBefore = gangToken.balanceOf(bob);
            vm.prank(guardian1);
            account.approveVaultTx(customDigest);
            vm.prank(guardian2);
            account.approveVaultTx(customDigest);
            account.execute(address(gangToken), 0, customData, deadline, customSig);
            assertEq(gangToken.balanceOf(bob), bobBefore + 1 ether, "guardian-approved custom selector should succeed");
        }
    }

    function testNativeAARejectsReservedFNDSA0x07AndDeprecatedTarget() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory dummySig = new bytes(BBQAlgIds.ML_DSA_65_SIG_LEN);

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.AlgorithmNotActive.selector, BBQAlgIds.FN_DSA_512));
        account.rotateAlgorithm(BBQAlgIds.FN_DSA_512, keccak256("FAKE-FNDSA-PK"), deadline, dummySig);

        MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).setAlgorithmState(
            BBQAlgIds.SLH_DSA_SHA2_128S, AlgorithmState.DEPRECATED_NEW_ONLY
        );

        vm.expectRevert(
            abi.encodeWithSelector(BBQNativeAccount.AlgorithmNotActive.selector, BBQAlgIds.SLH_DSA_SHA2_128S)
        );
        account.rotateAlgorithm(BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, deadline, dummySig);
    }

    function testBreakageProof1BlockCircuitBreakerBlocksExecutionAndRotation() public {
        MockAlgorithmRegistry algReg = MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY);

        bytes memory breakerPk = algReg.getBreakerPubkey(BBQAlgIds.ML_DSA_65);
        bytes32 challenge = algReg.breakerChallengeDigest(BBQAlgIds.ML_DSA_65, whitehatPayout32);
        bytes memory forgedSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, challenge, "BBQ-BREAKER", breakerPk
        );

        vm.prank(attacker);
        vm.expectRevert("INVALID_BREAKAGE_PROOF");
        algReg.submitBreakageProof(BBQAlgIds.ML_DSA_65, keccak256("MEV-BOT"), forgedSig);

        bool triggered = algReg.submitBreakageProof(BBQAlgIds.ML_DSA_65, whitehatPayout32, forgedSig);
        assertTrue(triggered, "Circuit breaker must trigger");
        assertFalse(algReg.isAlgorithmActive(BBQAlgIds.ML_DSA_65), "ML-DSA-65 must no longer be active");
        assertTrue(algReg.isAlgorithmFrozen(BBQAlgIds.ML_DSA_65), "ML-DSA-65 must be FREEZE_DIRECT_SPEND");

        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory callData = abi.encodeWithSelector(MockVaultReceiver.ping.selector, keccak256("AFTER-BREAKER"));
        bytes32 txDigest = account.computeExecuteDigest(0, address(receiver), 1 ether, callData, deadline);
        bytes memory txSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, txDigest, "BBQ-AA-TX-V1", mldsaPk1
        );

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.AlgorithmNotActive.selector, BBQAlgIds.ML_DSA_65));
        account.execute(address(receiver), 1 ether, callData, deadline, txSig);

        bytes32 rotDigest = account.computeRotationDigest(0, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, deadline);
        bytes memory rotSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, rotDigest, "BBQ-AA-ROTATE-V1", mldsaPk1
        );
        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.AlgorithmFrozen.selector, BBQAlgIds.ML_DSA_65));
        account.rotateAlgorithm(BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, deadline, rotSig);
    }

    function testBreakageCommitRevealCircuitBreaker() public {
        MockAlgorithmRegistry algReg = MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY);
        bytes memory breakerPk = algReg.getBreakerPubkey(BBQAlgIds.ML_DSA_65);
        bytes32 fixedChallenge = algReg.fixedBreakerChallengeDigest(BBQAlgIds.ML_DSA_65);
        bytes memory forgedSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, fixedChallenge, "BBQ-BREAKER", breakerPk
        );
        bytes32 salt = keccak256("SECRET-SALT");
        bytes32 commitment = keccak256(abi.encodePacked(BBQAlgIds.ML_DSA_65, whitehatPayout32, salt, forgedSig));

        algReg.commitBreakage(BBQAlgIds.ML_DSA_65, commitment);

        vm.roll(block.number + 1);
        vm.expectRevert("COMMIT_DELAY_NOT_ELAPSED");
        algReg.revealBreakage(BBQAlgIds.ML_DSA_65, whitehatPayout32, salt, forgedSig);

        vm.roll(block.number + 1);
        bool triggered = algReg.revealBreakage(BBQAlgIds.ML_DSA_65, whitehatPayout32, salt, forgedSig);
        assertTrue(triggered, "commit-reveal circuit breaker must trigger");
        assertTrue(algReg.isAlgorithmFrozen(BBQAlgIds.ML_DSA_65), "ML-DSA-65 must be frozen");
    }

    function testSLHDSAEmergencyRecoveryBypassesDelayWhenCircuitBreakerFrozen() public {
        MockAlgorithmRegistry algReg = MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY);
        bytes memory breakerPk = algReg.getBreakerPubkey(BBQAlgIds.ML_DSA_65);
        bytes32 challenge = algReg.breakerChallengeDigest(BBQAlgIds.ML_DSA_65, whitehatPayout32);
        bytes memory forgedSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, challenge, "BBQ-BREAKER", breakerPk
        );
        algReg.submitBreakageProof(BBQAlgIds.ML_DSA_65, whitehatPayout32, forgedSig);

        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 recDigest = account.computeRecoveryDigest(
            0, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );
        bytes memory slhSig = PQMockSignHelper.sign(
            BBQAlgIds.SLH_DSA_SHA2_128S, BBQAlgIds.SLH_DSA_128S_SIG_LEN, recDigest, "BBQ-AA-RECOVERY-V1", slhRecoveryPk1
        );

        account.initiateRecoveryWithSLHDSA(
            slhRecoveryPk1, slhSig, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );

        assertEq(account.primaryAlgId(), BBQAlgIds.SLH_DSA_SHA2_128S, "must immediately migrate to SLH-DSA-128s");
        assertEq(account.primaryPkId(), slh128PkId1, "primaryPkId must update");
        assertEq(account.recoveryCommit(), slhRecoveryCommit2, "recoveryCommit must rotate");
        assertEq(account.recoveryNonce(), 1, "recoveryNonce must increment");
        assertEq(account.accountId32(), alicePQ32, "32-byte accountId32 preserved after emergency recovery");

        bytes memory callData = abi.encodeWithSelector(MockVaultReceiver.ping.selector, keccak256("RECOVERED"));
        bytes32 txDigest = account.computeExecuteDigest(0, address(receiver), 2 ether, callData, deadline);
        bytes memory newTxSig = PQMockSignHelper.sign(
            BBQAlgIds.SLH_DSA_SHA2_128S, BBQAlgIds.SLH_DSA_128S_SIG_LEN, txDigest, "BBQ-AA-TX-V1", slh128Pk1
        );
        account.execute(address(receiver), 2 ether, callData, deadline, newTxSig);
        assertEq(receiver.lastValue(), 2 ether, "recovered account must execute cleanly");
    }

    function testGuardianThresholdVaultExecutionAndTimelockedRecovery() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory callData = abi.encodeWithSelector(MockVaultReceiver.ping.selector, keccak256("HIGH-VAL"));
        bytes32 txDigest = account.computeExecuteDigest(0, address(receiver), 8 ether, callData, deadline);
        bytes memory sig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, txDigest, "BBQ-AA-TX-V1", mldsaPk1
        );

        vm.expectRevert(abi.encodeWithSelector(BBQNativeAccount.VaultThresholdExceeded.selector, 8 ether, 5 ether));
        account.execute(address(receiver), 8 ether, callData, deadline, sig);

        vm.prank(guardian1);
        account.approveVaultTx(txDigest);
        vm.prank(guardian2);
        account.approveVaultTx(txDigest);

        account.execute(address(receiver), 8 ether, callData, deadline, sig);
        assertEq(receiver.lastValue(), 8 ether, "guardian-approved vault tx must succeed");

        vm.prank(guardian1);
        account.approveRecoveryByGuardian(BBQAlgIds.HYBRID_MLDSA65_SLH128S, hybridPkId1, slhRecoveryCommit2);
        vm.prank(guardian2);
        account.approveRecoveryByGuardian(BBQAlgIds.HYBRID_MLDSA65_SLH128S, hybridPkId1, slhRecoveryCommit2);

        uint64 executeAfter = uint64(block.timestamp) + 48 hours;
        vm.warp(executeAfter - 1);
        vm.expectRevert(
            abi.encodeWithSelector(BBQNativeAccount.RecoveryDelayNotElapsed.selector, executeAfter, executeAfter - 1)
        );
        account.finalizeRecovery();

        vm.warp(executeAfter);
        account.finalizeRecovery();
        assertEq(account.primaryAlgId(), BBQAlgIds.HYBRID_MLDSA65_SLH128S, "guardian recovery must finalize");
        assertEq(account.primaryPkId(), hybridPkId1, "primaryPkId must update after guardian recovery");
    }

    function testPrimaryCanCancelRecoveryWhenActiveButLosesVetoWhenCircuitBreakerFrozen() public {
        uint64 deadline = uint64(block.timestamp + 2 hours);

        bytes32 recDigest = account.computeRecoveryDigest(
            0, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );
        bytes memory slhSig = PQMockSignHelper.sign(
            BBQAlgIds.SLH_DSA_SHA2_128S, BBQAlgIds.SLH_DSA_128S_SIG_LEN, recDigest, "BBQ-AA-RECOVERY-V1", slhRecoveryPk1
        );
        account.initiateRecoveryWithSLHDSA(
            slhRecoveryPk1, slhSig, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );

        bytes32 cancelDigest = account.computeCancelRecoveryDigest(account.nonce(), account.recoveryNonce(), deadline);
        bytes memory cancelSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, cancelDigest, "BBQ-AA-CANCEL-V1", mldsaPk1
        );
        account.cancelRecovery(deadline, cancelSig);
        assertEq(account.primaryAlgId(), BBQAlgIds.ML_DSA_65, "primary must remain ML-DSA-65 after cancel");

        bytes32 recDigest2 = account.computeRecoveryDigest(
            1, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );
        bytes memory slhSig2 = PQMockSignHelper.sign(
            BBQAlgIds.SLH_DSA_SHA2_128S, BBQAlgIds.SLH_DSA_128S_SIG_LEN, recDigest2, "BBQ-AA-RECOVERY-V1", slhRecoveryPk1
        );
        account.initiateRecoveryWithSLHDSA(
            slhRecoveryPk1, slhSig2, BBQAlgIds.SLH_DSA_SHA2_128S, slh128PkId1, slhRecoveryCommit2, deadline
        );

        MockAlgorithmRegistry algReg = MockAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY);
        bytes memory breakerPk = algReg.getBreakerPubkey(BBQAlgIds.ML_DSA_65);
        bytes32 challenge = algReg.breakerChallengeDigest(BBQAlgIds.ML_DSA_65, whitehatPayout32);
        bytes memory forgedSig = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, challenge, "BBQ-BREAKER", breakerPk
        );
        algReg.submitBreakageProof(BBQAlgIds.ML_DSA_65, whitehatPayout32, forgedSig);

        bytes32 cancelDigest2 = account.computeCancelRecoveryDigest(account.nonce(), account.recoveryNonce(), deadline);
        bytes memory cancelSig2 = PQMockSignHelper.sign(
            BBQAlgIds.ML_DSA_65, BBQAlgIds.ML_DSA_65_SIG_LEN, cancelDigest2, "BBQ-AA-CANCEL-V1", mldsaPk1
        );
        vm.expectRevert(BBQNativeAccount.CannotCancelWhenPrimaryFrozen.selector);
        account.cancelRecovery(deadline, cancelSig2);

        account.finalizeRecovery();
        assertEq(account.primaryAlgId(), BBQAlgIds.SLH_DSA_SHA2_128S, "recovery must finalize immediately once frozen");
    }

    function testInterfaceSelectorSanityForGangLaunchpad() public pure {
        assertTrue(IGangLaunchpad.createLaunch.selector != bytes4(0), "createLaunch selector");
        assertTrue(IGangLaunchpad.buy.selector != bytes4(0), "buy selector");
        assertTrue(IGangLaunchpad.sell.selector != bytes4(0), "sell selector");
        assertTrue(IGangLaunchpad.graduate.selector != bytes4(0), "graduate selector");
        assertTrue(IGangLaunchpad.bridgeLaunchFromL1.selector != bytes4(0), "bridgeLaunchFromL1 selector");
    }

    function testUnifiedBBQPrecompileAndAlgIdConstants() public pure {
        assertEq(BBQPrecompileAddresses.ML_DSA_65_VERIFY, address(0x0100), "ML-DSA-65 precompile");
        assertEq(BBQPrecompileAddresses.ML_DSA_44_87_VERIFY, address(0x0101), "ML-DSA-44/87 precompile");
        assertEq(BBQPrecompileAddresses.SLH_DSA_128S_VERIFY, address(0x0102), "SLH-DSA-128s precompile");
        assertEq(BBQPrecompileAddresses.SLH_DSA_192S_VERIFY, address(0x0103), "SLH-DSA-192s precompile");
        assertEq(BBQPrecompileAddresses.FN_DSA_512_VERIFY, address(0x0104), "FN-DSA-512 precompile");
        assertEq(BBQPrecompileAddresses.STARK_VERIFY, address(0x0106), "BBQ-STARK verifier precompile");
        assertEq(BBQPrecompileAddresses.PQ_HYBRID_VERIFY, address(0x0107), "Hybrid precompile");
        assertEq(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY, address(0x010E), "PubkeyRegistry");
        assertEq(BBQPrecompileAddresses.ALGORITHM_REGISTRY, address(0x010F), "AlgorithmRegistry");

        assertEq(BBQAlgIds.ML_DSA_65, 0x0001, "ML-DSA-65 AlgID");
        assertEq(BBQAlgIds.SLH_DSA_SHA2_128S, 0x0002, "SLH-DSA-128s AlgID");
        assertEq(BBQAlgIds.HYBRID_MLDSA65_SLH128S, 0x0003, "Hybrid AlgID");
        assertEq(BBQAlgIds.SLH_DSA_SHA2_192S, 0x0004, "SLH-DSA-192s AlgID");
        assertEq(BBQAlgIds.FN_DSA_512, 0x0007, "FN-DSA-512 AlgID");
    }
}
