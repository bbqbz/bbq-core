// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ISTARKVerifier
/// @notice Pluggable pure-hash BBQ-STARK verifier hook for BNB Chain L1 batch settlement and exit challenges.
/// @dev Zero elliptic-curve pairings (no Groth16, BN254, or KZG dependencies).
///      Stage 2 contract specification: the production EVM BBQ-STARK verifier lands in Stage 2;
///      `test/mocks/MockSTARKVerifier.sol` is for unit testing only.
interface ISTARKVerifier {
    /// @notice Verifies a STARK state transition proof from `prevStateRoot` to `newStateRoot` for `batchId`.
    function verifyBatchProof(
        uint256 batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 proofHash,
        bytes calldata proofMetadata
    ) external view returns (bool valid);

    /// @notice Verifies a STARK proof that a forced-exit leaf was already consumed/settled on BBQ-L2.
    function verifyExitChallenge(
        uint256 exitId,
        bytes32 exitLeaf,
        bytes32 stateRoot,
        bytes32 proofHash,
        bytes calldata proofMetadata
    ) external view returns (bool valid);
}

/// @title IERC20Minimal
/// @notice Minimal BEP-20 / ERC-20 interface without external library dependencies.
interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title BBQBridgeEscrow
/// @notice BNB Chain L1 Escrow Bridge & Censorship-Resistant Forced Withdrawal Channel for BBQ-L2 (Stage 2 spec).
/// @dev Prepares Stage 2 (BNB Chain L1 -> BBQ-L2 bridge for BBQ tokens, BNB & BEP-20 assets) with:
///      1) Canonical deposits (`depositBNB`, `depositToken`) targeting 32-byte BBQ-L2 PQ Native AA addresses.
///      2) Strict sequential BBQ-STARK batch state-root progression (`commitStarkBatch`) verified by `ISTARKVerifier`.
///      3) Trustless L1 Forced Withdrawal Channel (`requestForcedExit` + `finalizeForcedExit`) that remains
///         permanently open even if the L2 sequencer halts, censors, or deposits are paused.
///      Security properties:
///      - Historical `knownStateRoots` support (`stateRootBatchId`): a fast-producing sequencer cannot invalidate
///        user forced-exit proofs by advancing `latestStateRoot`.
///      - Account-level `exitNonce` bound into Merkle leaves, incremented ONLY on finalization: supports repeat
///        withdrawals of the same amount while preventing challenged exits from permanently bricking an amount.
///      - Two-step governance timelock (`exitWindow + 2 days`) on verifier and sequencer updates so users always
///        have more than one full `exitWindow` to withdraw before any critical parameter change takes effect.
///      - ReentrancyGuard + strict Checks-Effects-Interactions (CEI) on all value transfers.
///      - Domain-separated Merkle leaves (`0x00`) and sorted internal nodes (`0x01`) preventing second-preimage attacks.
contract BBQBridgeEscrow {
    // =========================================================================
    // Constants
    // =========================================================================

    uint64 public constant MAINNET_EXIT_WINDOW = 7 days;
    uint64 public constant MIN_EXIT_WINDOW = 1 hours;
    uint64 public constant MAX_EXIT_WINDOW = 30 days;
    uint64 public constant GOVERNANCE_TIMELOCK_BUFFER = 2 days;

    uint8 private constant LEAF_DOMAIN = 0x00;
    uint8 private constant NODE_DOMAIN = 0x01;

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    // =========================================================================
    // Types
    // =========================================================================

    enum ExitStatus {
        None,
        Pending,
        Finalized,
        Challenged
    }

    struct BatchCommitment {
        bytes32 prevStateRoot;
        bytes32 newStateRoot;
        bytes32 proofHash;
        uint64 committedAt;
        address sequencer;
    }

    struct ForcedExitRequest {
        address recipient;
        address token; // address(0) = native BNB
        uint256 amount;
        bytes32 bbqAccount32;
        bytes32 stateRoot;
        uint256 batchId;
        uint256 exitNonce;
        bytes32 leaf;
        uint64 requestedAt;
        uint64 unlockAt;
        ExitStatus status;
    }

    struct PendingAddressChange {
        address candidate;
        uint64 executeAfter;
        bool pending;
    }

    // =========================================================================
    // Storage
    // =========================================================================

    address public governance;
    address public sequencer;
    ISTARKVerifier public starkVerifier;

    /// @notice Configurable L1 forced-exit waiting window (7 days on mainnet; configurable within [1h, 30d] for testnet).
    uint64 public immutable exitWindow;

    /// @notice Pending timelocked updates (`delay = exitWindow + 2 days`) for verifier & sequencer.
    PendingAddressChange public pendingStarkVerifier;
    PendingAddressChange public pendingSequencer;

    /// @notice Emergency circuit breaker pausing NEW deposits & batch commits; NEVER blocks forced exits!
    bool public depositsPaused;

    /// @notice Monotonic deposit sequence counter.
    uint256 public nextDepositId;

    /// @notice Latest committed STARK batch ID (0 = genesis).
    uint256 public latestBatchId;

    /// @notice Latest verified BBQ-L2 state root.
    bytes32 public latestStateRoot;

    /// @notice Historical batch metadata by batchId.
    mapping(uint256 => BatchCommitment) public batches;

    /// @notice Tracks all committed state roots (genesis + all verified batches).
    mapping(bytes32 => bool) public knownStateRoots;

    /// @notice Maps each committed state root to its batch ID (`genesisRoot -> 0`, `newStateRoot -> batchId`).
    mapping(bytes32 => uint256) public stateRootBatchId;

    /// @notice Total escrowed liquidity per asset (`address(0)` for BNB).
    mapping(address => uint256) public totalEscrowed;

    /// @notice Liquidity currently earmarked for pending forced exits per asset (prevents over-subscription).
    mapping(address => uint256) public totalReservedForExits;

    /// @notice Monotonic forced exit sequence counter.
    uint256 public nextExitId;

    /// @notice Forced exit requests by exitId.
    mapping(uint256 => ForcedExitRequest) public forcedExits;

    /// @notice Per-(account, token) monotonic forced-exit nonce (incremented ONLY upon finalization).
    mapping(bytes32 => mapping(address => uint256)) public exitNonces;

    /// @notice Finalized exit leaf nullifiers (marked ONLY upon finalization; challenged exits do not brick leaves).
    mapping(bytes32 => bool) public usedExitLeaves;

    /// @notice Blocks re-submitting the exact same `(stateRoot, leaf)` pair once challenged by a valid STARK proof.
    mapping(bytes32 => bool) public challengedRootLeaves;

    /// @notice Active pending exitId per `(bbqAccount32, token)` (enforces 1 pending exit per token while allowing
    ///         parallel or sequential multi-asset forced exits from the same halted state root).
    mapping(bytes32 => mapping(address => uint256)) public activeExitId;

    /// @notice Minimum batchId required for the next forced exit of `(bbqAccount32, token)` after a finalized exit.
    mapping(bytes32 => mapping(address => uint256)) public nextMinExitBatchId;

    uint256 private _reentrancyStatus;

    // =========================================================================
    // Events
    // =========================================================================

    event DepositBNB(
        uint256 indexed depositId,
        address indexed sender,
        bytes32 indexed bbqRecipient32,
        uint256 amount,
        uint256 timestamp
    );

    event DepositToken(
        uint256 indexed depositId,
        address indexed token,
        address indexed sender,
        bytes32 bbqRecipient32,
        uint256 amount,
        uint256 timestamp
    );

    event DepositInitiated(
        uint256 indexed depositId,
        address indexed token,
        address indexed sender,
        bytes32 bbqRecipient32,
        uint256 amount
    );

    event StarkBatchCommitted(
        uint256 indexed batchId,
        bytes32 indexed prevStateRoot,
        bytes32 indexed newStateRoot,
        bytes32 proofHash,
        address sequencer
    );

    event ForcedExitRequested(
        uint256 indexed exitId,
        address indexed recipient,
        address indexed token,
        uint256 amount,
        bytes32 bbqAccount32,
        uint256 batchId,
        uint256 exitNonce,
        uint64 unlockAt
    );

    event ForcedExitFinalized(
        uint256 indexed exitId,
        address indexed recipient,
        address indexed token,
        uint256 amount,
        bytes32 bbqAccount32,
        uint256 exitNonce
    );

    event ForcedExitChallenged(uint256 indexed exitId, bytes32 indexed proofHash, address indexed sequencer);

    event SequencerScheduled(address indexed candidate, uint64 executeAfter);
    event SequencerChangeCancelled(address indexed candidate);
    event SequencerUpdated(address indexed oldSequencer, address indexed newSequencer);

    event StarkVerifierScheduled(address indexed candidate, uint64 executeAfter);
    event StarkVerifierChangeCancelled(address indexed candidate);
    event StarkVerifierUpdated(address indexed oldVerifier, address indexed newVerifier);

    event DepositsPauseToggled(bool paused);
    event GovernanceTransferred(address indexed oldGovernance, address indexed newGovernance);

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error Reentrancy();
    error Unauthorized();
    error DepositsPausedError();
    error ZeroAddress();
    error InvalidRecipient();
    error InvalidToken();
    error ZeroAmount();
    error InvalidStateRoot();
    error UnknownStateRoot(bytes32 stateRoot);
    error InvalidProofHash();
    error InvalidExitWindow(uint64 window);
    error InvalidBatchId(uint256 expected, uint256 actual);
    error InvalidPrevStateRoot(bytes32 expected, bytes32 actual);
    error InvalidStarkProof();
    error InvalidMerkleProof();
    error InvalidExitNonce(uint256 expected, uint256 actual);
    error ExitLeafAlreadyUsed(bytes32 leaf);
    error ExitRootLeafChallenged(bytes32 stateRoot, bytes32 leaf);
    error ActiveExitAlreadyExists(uint256 existingExitId);
    error StaleBatchForExit(uint256 minRequiredBatchId, uint256 providedBatchId);
    error InsufficientEscrowLiquidity(uint256 available, uint256 requested);
    error ExitNotPending(uint256 exitId);
    error ExitWindowNotElapsed(uint64 unlockAt, uint256 currentTimestamp);
    error ChallengeWindowClosed(uint64 unlockAt, uint256 currentTimestamp);
    error NoPendingChange();
    error TimelockNotElapsed(uint64 executeAfter, uint256 currentTimestamp);
    error BNBTransferFailed();
    error ERC20TransferFailed();
    error DirectBNBTransferNotAllowed();

    // =========================================================================
    // Modifiers
    // =========================================================================

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert Reentrancy();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier onlySequencer() {
        if (msg.sender != sequencer) revert Unauthorized();
        _;
    }

    modifier whenDepositsNotPaused() {
        if (depositsPaused) revert DepositsPausedError();
        _;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    /// @param _governance Protocol governance / timelock address.
    /// @param _sequencer Authorized BBQ-L2 STARK batch submitter.
    /// @param _starkVerifier Initial pluggable ISTARKVerifier implementation.
    /// @param _genesisStateRoot Initial non-zero L2 genesis state root.
    /// @param _exitWindow Forced-exit challenge window (e.g., 7 days mainnet; >= 1 hour testnet).
    constructor(
        address _governance,
        address _sequencer,
        address _starkVerifier,
        bytes32 _genesisStateRoot,
        uint64 _exitWindow
    ) {
        if (_governance == address(0) || _sequencer == address(0) || _starkVerifier == address(0)) {
            revert ZeroAddress();
        }
        if (_genesisStateRoot == bytes32(0)) revert InvalidStateRoot();
        if (_exitWindow < MIN_EXIT_WINDOW || _exitWindow > MAX_EXIT_WINDOW) {
            revert InvalidExitWindow(_exitWindow);
        }

        governance = _governance;
        sequencer = _sequencer;
        starkVerifier = ISTARKVerifier(_starkVerifier);
        latestStateRoot = _genesisStateRoot;
        knownStateRoots[_genesisStateRoot] = true;
        stateRootBatchId[_genesisStateRoot] = 0;
        exitWindow = _exitWindow;
        _reentrancyStatus = _NOT_ENTERED;
    }

    /// @dev Reject accidental bare BNB transfers lacking a canonical 32-byte BBQ recipient.
    receive() external payable {
        revert DirectBNBTransferNotAllowed();
    }

    /// @notice Returns the mandatory governance timelock delay (`exitWindow + 2 days`).
    function governanceTimelockDelay() public view returns (uint64) {
        return exitWindow + GOVERNANCE_TIMELOCK_BUFFER;
    }

    // =========================================================================
    // Canonical L1 -> BBQ-L2 Deposits
    // =========================================================================

    /// @notice Escrows native BNB on BNB Chain L1 and emits canonical deposit events for BBQ-L2 sequencer ingestion.
    /// @param bbqRecipient32 Canonical 32-byte PQ Native AA address on BBQ-L2.
    function depositBNB(bytes32 bbqRecipient32)
        external
        payable
        nonReentrant
        whenDepositsNotPaused
        returns (uint256 depositId)
    {
        if (bbqRecipient32 == bytes32(0)) revert InvalidRecipient();
        if (msg.value == 0) revert ZeroAmount();

        depositId = ++nextDepositId;
        totalEscrowed[address(0)] += msg.value;

        emit DepositBNB(depositId, msg.sender, bbqRecipient32, msg.value, block.timestamp);
        emit DepositInitiated(depositId, address(0), msg.sender, bbqRecipient32, msg.value);
    }

    /// @notice Escrows BEP-20 tokens on BNB Chain L1 for minting/crediting on BBQ-L2.
    /// @dev Uses balance-delta accounting to stay solvent with fee-on-transfer tokens and supports non-standard returns.
    /// @param token BEP-20 token contract address.
    /// @param amount Nominal amount requested for transfer.
    /// @param bbqRecipient32 Canonical 32-byte PQ Native AA address on BBQ-L2.
    function depositToken(address token, uint256 amount, bytes32 bbqRecipient32)
        external
        nonReentrant
        whenDepositsNotPaused
        returns (uint256 depositId)
    {
        if (token == address(0)) revert InvalidToken();
        if (amount == 0) revert ZeroAmount();
        if (bbqRecipient32 == bytes32(0)) revert InvalidRecipient();

        uint256 balBefore = IERC20Minimal(token).balanceOf(address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = IERC20Minimal(token).balanceOf(address(this));

        uint256 received = balAfter - balBefore;
        if (received == 0) revert ZeroAmount();

        depositId = ++nextDepositId;
        totalEscrowed[token] += received;

        emit DepositToken(depositId, token, msg.sender, bbqRecipient32, received, block.timestamp);
        emit DepositInitiated(depositId, token, msg.sender, bbqRecipient32, received);
    }

    // =========================================================================
    // BBQ-STARK Batch Settlement (State Root Progression)
    // =========================================================================

    /// @notice Commits the next sequential BBQ-L2 STARK batch state root after verifier approval.
    /// @dev Enforces strict `batchId == latestBatchId + 1` and `prevStateRoot == latestStateRoot` continuity.
    function commitStarkBatch(
        uint256 batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 proofHash,
        bytes calldata proofMetadata
    ) external nonReentrant onlySequencer whenDepositsNotPaused {
        uint256 expectedBatchId = latestBatchId + 1;
        if (batchId != expectedBatchId) revert InvalidBatchId(expectedBatchId, batchId);
        if (prevStateRoot != latestStateRoot) revert InvalidPrevStateRoot(latestStateRoot, prevStateRoot);
        if (newStateRoot == bytes32(0)) revert InvalidStateRoot();
        if (proofHash == bytes32(0)) revert InvalidProofHash();

        bool valid = starkVerifier.verifyBatchProof(batchId, prevStateRoot, newStateRoot, proofHash, proofMetadata);
        if (!valid) revert InvalidStarkProof();

        latestBatchId = batchId;
        latestStateRoot = newStateRoot;
        knownStateRoots[newStateRoot] = true;
        stateRootBatchId[newStateRoot] = batchId;
        batches[batchId] = BatchCommitment({
            prevStateRoot: prevStateRoot,
            newStateRoot: newStateRoot,
            proofHash: proofHash,
            committedAt: uint64(block.timestamp),
            sequencer: msg.sender
        });

        emit StarkBatchCommitted(batchId, prevStateRoot, newStateRoot, proofHash, msg.sender);
    }

    // =========================================================================
    // L1 Forced Withdrawal Channel (Always Open — Censorship-Resistant)
    // =========================================================================

    /// @notice Computes the domain-separated Merkle leaf binding the exit to chain, bridge, account,
    ///         recipient, token, amount, and account-level `exitNonce`.
    function computeExitLeaf(
        bytes32 bbqAccount32,
        address recipient,
        address token,
        uint256 amount,
        uint256 exitNonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                LEAF_DOMAIN,
                "BBQ-FORCED-EXIT-V1",
                block.chainid,
                address(this),
                bbqAccount32,
                recipient,
                token,
                amount,
                exitNonce
            )
        );
    }

    /// @notice Computes a domain-separated sorted-pair internal Merkle node hash.
    function hashMerklePair(bytes32 a, bytes32 b) public pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(NODE_DOMAIN, a, b))
            : keccak256(abi.encodePacked(NODE_DOMAIN, b, a));
    }

    /// @notice Verifies a sorted-pair domain-separated Merkle inclusion proof against `root`.
    function verifyMerkleProof(bytes32 root, bytes32 leaf, bytes32[] calldata merkleProof)
        public
        pure
        returns (bool)
    {
        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < merkleProof.length; ++i) {
            computedHash = hashMerklePair(computedHash, merkleProof[i]);
        }
        return computedHash == root;
    }

    /// @notice Requests a trustless L1 forced withdrawal against ANY valid historical or latest `knownStateRoots[stateRoot]`.
    /// @dev Intentionally NOT gated by `whenDepositsNotPaused`: users can ALWAYS exit even if sequencer halts,
    ///      rapidly advances `latestStateRoot`, or governance pauses deposits.
    ///      `usedExitLeaves` and `exitNonces` are updated ONLY upon finalization so a challenged exit never bricks
    ///      future withdrawals of the same amount.
    /// @param stateRoot Any committed BBQ-L2 state root (`knownStateRoots[stateRoot] == true`) with batchId >= nextMinExitBatchId.
    /// @param token Asset address (`address(0)` for native BNB, or BEP-20 address).
    /// @param amount Exact balance proven in the committed L2 state leaf.
    /// @param bbqAccount32 Canonical 32-byte PQ account ID on BBQ-L2.
    /// @param exitNonce Must equal current `exitNonces[bbqAccount32][token]`.
    /// @param merkleProof Inclusion proof of `computeExitLeaf(...)` in `stateRoot`.
    function requestForcedExit(
        bytes32 stateRoot,
        address token,
        uint256 amount,
        bytes32 bbqAccount32,
        uint256 exitNonce,
        bytes32[] calldata merkleProof
    ) external nonReentrant returns (uint256 exitId) {
        if (amount == 0) revert ZeroAmount();
        if (bbqAccount32 == bytes32(0)) revert InvalidRecipient();
        if (!knownStateRoots[stateRoot]) revert UnknownStateRoot(stateRoot);

        uint256 rootBatchId = stateRootBatchId[stateRoot];
        if (rootBatchId < nextMinExitBatchId[bbqAccount32][token]) {
            revert StaleBatchForExit(nextMinExitBatchId[bbqAccount32][token], rootBatchId);
        }
        if (exitNonce != exitNonces[bbqAccount32][token]) {
            revert InvalidExitNonce(exitNonces[bbqAccount32][token], exitNonce);
        }
        if (activeExitId[bbqAccount32][token] != 0) {
            revert ActiveExitAlreadyExists(activeExitId[bbqAccount32][token]);
        }
        if (amount > totalEscrowed[token] - totalReservedForExits[token]) {
            revert InsufficientEscrowLiquidity(totalEscrowed[token] - totalReservedForExits[token], amount);
        }

        bytes32 leaf = computeExitLeaf(bbqAccount32, msg.sender, token, amount, exitNonce);
        if (usedExitLeaves[leaf]) revert ExitLeafAlreadyUsed(leaf);
        if (challengedRootLeaves[keccak256(abi.encodePacked(stateRoot, leaf))]) {
            revert ExitRootLeafChallenged(stateRoot, leaf);
        }
        if (!verifyMerkleProof(stateRoot, leaf, merkleProof)) revert InvalidMerkleProof();

        // Effects (usedExitLeaves & exitNonces are finalized ONLY in finalizeForcedExit)
        exitId = ++nextExitId;
        activeExitId[bbqAccount32][token] = exitId;
        totalReservedForExits[token] += amount;

        uint64 unlockAt = uint64(block.timestamp) + exitWindow;
        forcedExits[exitId] = ForcedExitRequest({
            recipient: msg.sender,
            token: token,
            amount: amount,
            bbqAccount32: bbqAccount32,
            stateRoot: stateRoot,
            batchId: rootBatchId,
            exitNonce: exitNonce,
            leaf: leaf,
            requestedAt: uint64(block.timestamp),
            unlockAt: unlockAt,
            status: ExitStatus.Pending
        });

        emit ForcedExitRequested(exitId, msg.sender, token, amount, bbqAccount32, rootBatchId, exitNonce, unlockAt);
    }

    /// @notice Finalizes a pending forced exit once `exitWindow` has elapsed and releases escrowed funds on L1.
    /// @dev Strictly follows CEI + ReentrancyGuard. Anyone may trigger finalization; funds ALWAYS go to `req.recipient`.
    function finalizeForcedExit(uint256 exitId) external nonReentrant {
        ForcedExitRequest storage req = forcedExits[exitId];
        if (req.status != ExitStatus.Pending) revert ExitNotPending(exitId);
        if (block.timestamp < req.unlockAt) revert ExitWindowNotElapsed(req.unlockAt, block.timestamp);
        if (req.exitNonce != exitNonces[req.bbqAccount32][req.token]) {
            revert InvalidExitNonce(exitNonces[req.bbqAccount32][req.token], req.exitNonce);
        }
        if (usedExitLeaves[req.leaf]) revert ExitLeafAlreadyUsed(req.leaf);

        // Cache fields before state mutation
        address recipient = req.recipient;
        address token = req.token;
        uint256 amount = req.amount;
        bytes32 bbqAccount32 = req.bbqAccount32;
        uint256 batchId = req.batchId;
        uint256 exitNonce = req.exitNonce;

        // Effects BEFORE external interactions (CEI)
        req.status = ExitStatus.Finalized;
        usedExitLeaves[req.leaf] = true;
        exitNonces[bbqAccount32][token] = exitNonce + 1;
        activeExitId[bbqAccount32][token] = 0;
        nextMinExitBatchId[bbqAccount32][token] = batchId + 1;
        totalReservedForExits[token] -= amount;
        totalEscrowed[token] -= amount;

        emit ForcedExitFinalized(exitId, recipient, token, amount, bbqAccount32, exitNonce);

        // Interactions LAST
        if (token == address(0)) {
            (bool ok,) = recipient.call{value: amount}("");
            if (!ok) revert BNBTransferFailed();
        } else {
            _safeTransfer(token, recipient, amount);
        }
    }

    /// @notice Sequencer challenge path during `exitWindow`: cancels a pending forced exit ONLY with a valid STARK
    ///         proof verifying the exit leaf was already settled on BBQ-L2.
    /// @dev Blocks replay of the exact challenged `(stateRoot, leaf)` pair while keeping `usedExitLeaves[leaf]` unset
    ///      and `exitNonces[bbqAccount32]` unchanged so future legitimate withdrawals of the same amount remain usable.
    function challengeForcedExit(uint256 exitId, bytes32 proofHash, bytes calldata proofMetadata)
        external
        nonReentrant
        onlySequencer
    {
        ForcedExitRequest storage req = forcedExits[exitId];
        if (req.status != ExitStatus.Pending) revert ExitNotPending(exitId);
        if (block.timestamp >= req.unlockAt) revert ChallengeWindowClosed(req.unlockAt, block.timestamp);
        if (proofHash == bytes32(0)) revert InvalidProofHash();

        bool valid = starkVerifier.verifyExitChallenge(exitId, req.leaf, req.stateRoot, proofHash, proofMetadata);
        if (!valid) revert InvalidStarkProof();

        req.status = ExitStatus.Challenged;
        challengedRootLeaves[keccak256(abi.encodePacked(req.stateRoot, req.leaf))] = true;
        activeExitId[req.bbqAccount32][req.token] = 0;
        totalReservedForExits[req.token] -= req.amount;

        emit ForcedExitChallenged(exitId, proofHash, msg.sender);
    }

    // =========================================================================
    // Timelocked Governance Administration (`delay = exitWindow + 2 days`)
    // =========================================================================

    /// @notice Schedules a sequencer update that becomes executable only after `exitWindow + 2 days`.
    function scheduleSequencer(address newSequencer) external onlyGovernance {
        if (newSequencer == address(0)) revert ZeroAddress();
        uint64 executeAfter = uint64(block.timestamp) + governanceTimelockDelay();
        pendingSequencer = PendingAddressChange({candidate: newSequencer, executeAfter: executeAfter, pending: true});
        emit SequencerScheduled(newSequencer, executeAfter);
    }

    /// @notice Executes a scheduled sequencer update after `exitWindow + 2 days` has elapsed.
    function executeSequencer() external onlyGovernance {
        PendingAddressChange memory change = pendingSequencer;
        if (!change.pending) revert NoPendingChange();
        if (block.timestamp < change.executeAfter) revert TimelockNotElapsed(change.executeAfter, block.timestamp);

        address old = sequencer;
        delete pendingSequencer;
        sequencer = change.candidate;
        emit SequencerUpdated(old, change.candidate);
    }

    /// @notice Cancels a pending sequencer update prior to execution.
    function cancelSequencer() external onlyGovernance {
        PendingAddressChange memory change = pendingSequencer;
        if (!change.pending) revert NoPendingChange();
        delete pendingSequencer;
        emit SequencerChangeCancelled(change.candidate);
    }

    /// @notice Schedules an `ISTARKVerifier` upgrade executable only after `exitWindow + 2 days`.
    function scheduleStarkVerifier(address newVerifier) external onlyGovernance {
        if (newVerifier == address(0)) revert ZeroAddress();
        uint64 executeAfter = uint64(block.timestamp) + governanceTimelockDelay();
        pendingStarkVerifier =
            PendingAddressChange({candidate: newVerifier, executeAfter: executeAfter, pending: true});
        emit StarkVerifierScheduled(newVerifier, executeAfter);
    }

    /// @notice Executes a scheduled `ISTARKVerifier` upgrade after `exitWindow + 2 days` has elapsed.
    function executeStarkVerifier() external onlyGovernance {
        PendingAddressChange memory change = pendingStarkVerifier;
        if (!change.pending) revert NoPendingChange();
        if (block.timestamp < change.executeAfter) revert TimelockNotElapsed(change.executeAfter, block.timestamp);

        address old = address(starkVerifier);
        delete pendingStarkVerifier;
        starkVerifier = ISTARKVerifier(change.candidate);
        emit StarkVerifierUpdated(old, change.candidate);
    }

    /// @notice Cancels a pending `ISTARKVerifier` upgrade prior to execution.
    function cancelStarkVerifier() external onlyGovernance {
        PendingAddressChange memory change = pendingStarkVerifier;
        if (!change.pending) revert NoPendingChange();
        delete pendingStarkVerifier;
        emit StarkVerifierChangeCancelled(change.candidate);
    }

    /// @notice Pauses or resumes NEW deposits & batch commitments only; forced withdrawals remain permanently enabled.
    function setDepositsPaused(bool paused) external onlyGovernance {
        depositsPaused = paused;
        emit DepositsPauseToggled(paused);
    }

    function transferGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address old = governance;
        governance = newGovernance;
        emit GovernanceTransferred(old, newGovernance);
    }

    // =========================================================================
    // Internal SafeERC20 Helpers (Zero External Dependencies)
    // =========================================================================

    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ERC20TransferFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) =
            token.call(abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ERC20TransferFailed();
        }
    }
}
