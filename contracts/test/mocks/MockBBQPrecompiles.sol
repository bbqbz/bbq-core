// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    BBQPrecompileAddresses,
    BBQAlgIds,
    AlgorithmState,
    IMLDSA65Verify,
    ISLHDSA128sVerify,
    ISLHDSA192sVerify,
    IPQHybridVerify,
    IPQPubkeyRegistry,
    IAlgorithmRegistry
} from "../../src/l2/IBBQPrecompiles.sol";

/// @title PQMockSignHelper
/// @notice Deterministic signature/key test helper for Foundry unit tests simulating BBQ PQ-EVM precompiles.
///         Enforces exact FIPS 204/205 byte lengths and domain-bound verification tags so tampered signatures fail.
library PQMockSignHelper {
    function makePubkey(uint32 pkLen, bytes32 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(pkLen);
        bytes32 h = keccak256(abi.encodePacked("BBQ-MOCK-PK", pkLen, seed));
        for (uint256 i = 0; i < pkLen && i < 32; ++i) {
            pk[i] = h[i];
        }
        if (pkLen > 32) {
            pk[pkLen - 1] = h[31];
        }
    }

    function sign(uint16 algId, uint32 sigLen, bytes32 msgHash, bytes memory ctx, bytes memory pk)
        internal
        pure
        returns (bytes memory sig)
    {
        sig = new bytes(sigLen);
        bytes32 tag = keccak256(abi.encodePacked("BBQ-MOCK-SIG", algId, msgHash, keccak256(ctx), keccak256(pk)));
        for (uint256 i = 0; i < 32; ++i) {
            sig[i] = tag[i];
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        sig[sigLen - 1] = bytes1(uint8(algId & 0xFF));
    }

    function verifyTag(
        uint16 algId,
        uint32 expectedPkLen,
        uint32 expectedSigLen,
        bytes32 msgHash,
        bytes memory ctx,
        bytes memory pk,
        bytes memory sig
    ) internal pure returns (bool) {
        if (pk.length != expectedPkLen || sig.length != expectedSigLen) return false;
        bytes32 expectedTag = keccak256(abi.encodePacked("BBQ-MOCK-SIG", algId, msgHash, keccak256(ctx), keccak256(pk)));
        bytes32 actualTag;
        assembly {
            actualTag := mload(add(sig, 32))
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return actualTag == expectedTag && sig[expectedSigLen - 1] == bytes1(uint8(algId & 0xFF));
    }
}

contract MockMLDSA65Verify is IMLDSA65Verify {
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        return PQMockSignHelper.verifyTag(
            BBQAlgIds.ML_DSA_65,
            BBQAlgIds.ML_DSA_65_PK_LEN,
            BBQAlgIds.ML_DSA_65_SIG_LEN,
            msgHash,
            ctx,
            pk,
            sig
        );
    }
}

contract MockSLHDSA128sVerify is ISLHDSA128sVerify {
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        return PQMockSignHelper.verifyTag(
            BBQAlgIds.SLH_DSA_SHA2_128S,
            BBQAlgIds.SLH_DSA_128S_PK_LEN,
            BBQAlgIds.SLH_DSA_128S_SIG_LEN,
            msgHash,
            ctx,
            pk,
            sig
        );
    }
}

contract MockSLHDSA192sVerify is ISLHDSA192sVerify {
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        return PQMockSignHelper.verifyTag(
            BBQAlgIds.SLH_DSA_SHA2_192S,
            BBQAlgIds.SLH_DSA_192S_PK_LEN,
            BBQAlgIds.SLH_DSA_192S_SIG_LEN,
            msgHash,
            ctx,
            pk,
            sig
        );
    }
}

contract MockPQHybridVerify is IPQHybridVerify {
    function verifyHybrid(uint16 algId, bytes32 msgHash, bytes calldata pkBundle, bytes calldata sigBundle)
        external
        pure
        override
        returns (bool)
    {
        if (algId == BBQAlgIds.HYBRID_MLDSA65_SLH128S) {
            return PQMockSignHelper.verifyTag(
                algId,
                BBQAlgIds.HYBRID_MLDSA65_SLH128S_PK_LEN,
                BBQAlgIds.HYBRID_MLDSA65_SLH128S_SIG_LEN,
                msgHash,
                "BBQ-HYB-0x03",
                pkBundle,
                sigBundle
            );
        }
        return false;
    }
}

contract MockPQPubkeyRegistry is IPQPubkeyRegistry {
    struct Entry {
        uint16 algId;
        bytes pk;
        bool exists;
    }

    mapping(bytes32 => Entry) internal entries;

    function registerPK(uint16 algId, bytes calldata pk) external payable override returns (bytes32 pkId) {
        IAlgorithmRegistry reg = IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY);
        require(reg.isAlgorithmActive(algId), "ALG_NOT_ACTIVE");
        (, uint32 expectedPkLen,) = reg.getAlgState(algId);
        require(pk.length == expectedPkLen, "INVALID_PK_LEN");

        pkId = keccak256(abi.encodePacked("BBQ-PK-V1", algId, pk));
        if (!entries[pkId].exists) {
            entries[pkId] = Entry({algId: algId, pk: pk, exists: true});
            emit PubkeyRegistered(pkId, algId, uint32(pk.length), msg.sender);
        }
    }

    function getPK(bytes32 pkId) external view override returns (uint16 algId, bytes memory pk) {
        Entry storage e = entries[pkId];
        require(e.exists, "PK_NOT_FOUND");
        return (e.algId, e.pk);
    }

    function isRegistered(bytes32 pkId) external view override returns (bool) {
        return entries[pkId].exists;
    }
}

contract MockAlgorithmRegistry is IAlgorithmRegistry {
    uint256 public constant COMMIT_REVEAL_DELAY_BLOCKS = 2;

    struct AlgMeta {
        AlgorithmState state;
        uint32 pkLen;
        uint32 sigLen;
        bytes breakerPk;
        bool configured;
    }

    mapping(uint16 => AlgMeta) public algorithms;
    mapping(bytes32 => uint256) public breakageCommitBlock;

    function initGenesis() external {
        _setAlg(
            BBQAlgIds.ML_DSA_65,
            AlgorithmState.ACTIVE,
            BBQAlgIds.ML_DSA_65_PK_LEN,
            BBQAlgIds.ML_DSA_65_SIG_LEN,
            PQMockSignHelper.makePubkey(BBQAlgIds.ML_DSA_65_PK_LEN, keccak256("BREAKER-MLDSA65"))
        );
        _setAlg(
            BBQAlgIds.SLH_DSA_SHA2_128S,
            AlgorithmState.ACTIVE,
            BBQAlgIds.SLH_DSA_128S_PK_LEN,
            BBQAlgIds.SLH_DSA_128S_SIG_LEN,
            PQMockSignHelper.makePubkey(BBQAlgIds.SLH_DSA_128S_PK_LEN, keccak256("BREAKER-SLH128S"))
        );
        _setAlg(
            BBQAlgIds.HYBRID_MLDSA65_SLH128S,
            AlgorithmState.ACTIVE,
            BBQAlgIds.HYBRID_MLDSA65_SLH128S_PK_LEN,
            BBQAlgIds.HYBRID_MLDSA65_SLH128S_SIG_LEN,
            PQMockSignHelper.makePubkey(BBQAlgIds.HYBRID_MLDSA65_SLH128S_PK_LEN, keccak256("BREAKER-HYBRID03"))
        );
        _setAlg(
            BBQAlgIds.SLH_DSA_SHA2_192S,
            AlgorithmState.ACTIVE,
            BBQAlgIds.SLH_DSA_192S_PK_LEN,
            BBQAlgIds.SLH_DSA_192S_SIG_LEN,
            PQMockSignHelper.makePubkey(BBQAlgIds.SLH_DSA_192S_PK_LEN, keccak256("BREAKER-SLH192S"))
        );
        // FN-DSA-512 (0x0007) strictly PROPOSED / isolated at genesis
        _setAlg(
            BBQAlgIds.FN_DSA_512,
            AlgorithmState.PROPOSED,
            BBQAlgIds.FN_DSA_512_PK_LEN,
            BBQAlgIds.FN_DSA_512_SIG_LEN,
            PQMockSignHelper.makePubkey(BBQAlgIds.FN_DSA_512_PK_LEN, keccak256("BREAKER-FNDSA"))
        );
    }

    function _setAlg(uint16 algId, AlgorithmState st, uint32 pkLen, uint32 sigLen, bytes memory breakerPk) internal {
        algorithms[algId] = AlgMeta({state: st, pkLen: pkLen, sigLen: sigLen, breakerPk: breakerPk, configured: true});
    }

    function setAlgorithmState(uint16 algId, AlgorithmState newState) external {
        require(algorithms[algId].configured, "UNKNOWN_ALG");
        AlgorithmState prev = algorithms[algId].state;
        algorithms[algId].state = newState;
        emit AlgorithmStateChanged(algId, prev, newState);
    }

    function getBreakerPubkey(uint16 algId) external view returns (bytes memory) {
        return algorithms[algId].breakerPk;
    }

    function isAlgorithmActive(uint16 algId) external view override returns (bool) {
        return algorithms[algId].configured && algorithms[algId].state == AlgorithmState.ACTIVE;
    }

    function isAlgorithmFrozen(uint16 algId) external view override returns (bool) {
        if (!algorithms[algId].configured) return false;
        AlgorithmState st = algorithms[algId].state;
        return st == AlgorithmState.FREEZE_DIRECT_SPEND || st == AlgorithmState.REVOKED;
    }

    function getAlgState(uint16 algId)
        external
        view
        override
        returns (AlgorithmState state, uint32 pkLen, uint32 sigLen)
    {
        AlgMeta storage m = algorithms[algId];
        return (m.state, m.pkLen, m.sigLen);
    }

    function breakerChallengeDigest(uint16 algId, bytes32 payoutAddr) public view override returns (bytes32) {
        return keccak256(abi.encodePacked("BBQ-BREAKER-V1", uint64(block.chainid), algId, payoutAddr));
    }

    function fixedBreakerChallengeDigest(uint16 algId) public view returns (bytes32) {
        return keccak256(abi.encodePacked("BBQ-BREAKER-FIXED-V1", uint64(block.chainid), algId));
    }

    function submitBreakageProof(uint16 algId, bytes32 payoutAddr, bytes calldata forgedSig)
        external
        override
        returns (bool triggered)
    {
        AlgMeta storage m = algorithms[algId];
        require(m.configured && m.state == AlgorithmState.ACTIVE, "ALG_NOT_ACTIVE");
        require(payoutAddr != bytes32(0), "INVALID_PAYOUT");

        bytes32 digest = breakerChallengeDigest(algId, payoutAddr);
        bool valid = _verifyBreaker(algId, digest, m.breakerPk, forgedSig);
        require(valid, "INVALID_BREAKAGE_PROOF");

        AlgorithmState prev = m.state;
        m.state = AlgorithmState.FREEZE_DIRECT_SPEND;
        emit AlgorithmStateChanged(algId, prev, AlgorithmState.FREEZE_DIRECT_SPEND);
        emit BreakageProofAccepted(algId, payoutAddr, 0, block.number);
        return true;
    }

    function commitBreakage(uint16 algId, bytes32 commitment) external override {
        require(algorithms[algId].configured, "UNKNOWN_ALG");
        require(commitment != bytes32(0), "EMPTY_COMMIT");
        require(breakageCommitBlock[commitment] == 0, "ALREADY_COMMITTED");
        breakageCommitBlock[commitment] = block.number;
        emit BreakageCommitted(algId, commitment, msg.sender, block.number);
    }

    function revealBreakage(uint16 algId, bytes32 payoutAddr, bytes32 salt, bytes calldata forgedSig)
        external
        override
        returns (bool triggered)
    {
        AlgMeta storage m = algorithms[algId];
        require(m.configured && m.state == AlgorithmState.ACTIVE, "ALG_NOT_ACTIVE");

        bytes32 commitment = keccak256(abi.encodePacked(algId, payoutAddr, salt, forgedSig));
        uint256 committedAt = breakageCommitBlock[commitment];
        require(committedAt != 0, "NOT_COMMITTED");
        require(block.number >= committedAt + COMMIT_REVEAL_DELAY_BLOCKS, "COMMIT_DELAY_NOT_ELAPSED");

        bytes32 digest = fixedBreakerChallengeDigest(algId);
        bool valid = _verifyBreaker(algId, digest, m.breakerPk, forgedSig);
        require(valid, "INVALID_BREAKAGE_PROOF");

        AlgorithmState prev = m.state;
        m.state = AlgorithmState.FREEZE_DIRECT_SPEND;
        emit AlgorithmStateChanged(algId, prev, AlgorithmState.FREEZE_DIRECT_SPEND);
        emit BreakageProofAccepted(algId, payoutAddr, 0, block.number);
        return true;
    }

    function _verifyBreaker(uint16 algId, bytes32 digest, bytes memory pk, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        if (algId == BBQAlgIds.ML_DSA_65) {
            return IMLDSA65Verify(BBQPrecompileAddresses.ML_DSA_65_VERIFY).verify(digest, "BBQ-BREAKER", pk, sig);
        }
        if (algId == BBQAlgIds.SLH_DSA_SHA2_128S) {
            return ISLHDSA128sVerify(BBQPrecompileAddresses.SLH_DSA_128S_VERIFY).verify(digest, "BBQ-BREAKER", pk, sig);
        }
        if (algId == BBQAlgIds.SLH_DSA_SHA2_192S) {
            return ISLHDSA192sVerify(BBQPrecompileAddresses.SLH_DSA_192S_VERIFY).verify(digest, "BBQ-BREAKER", pk, sig);
        }
        if (algId == BBQAlgIds.HYBRID_MLDSA65_SLH128S) {
            return IPQHybridVerify(BBQPrecompileAddresses.PQ_HYBRID_VERIFY).verifyHybrid(algId, digest, pk, sig);
        }
        return false;
    }
}
