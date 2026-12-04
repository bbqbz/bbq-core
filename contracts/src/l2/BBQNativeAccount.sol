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
} from "./IBBQPrecompiles.sol";

/// @title BBQNativeAccount
/// @notice Post-Quantum Native Account Abstraction (Native AA) smart account for BBQ-L2 PQ-EVM (Stage 2 spec).
/// @dev Enforces:
///      - Immutable 32-byte canonical PQ account ID (`accountId32`) decoupled from underlying signature algorithms.
///      - Crypto-Agility (`rotateAlgorithm`) backed by `0x010F ALGORITHM_REGISTRY` and `0x010E PQ_PUBKEY_REGISTRY`.
///      - Immediate rejection of circuit-breaker-frozen / deprecated algorithms during execution and rotation.
///      - Tier-2 vault thresholds enforced on BOTH native `value` AND BEP-20 `transfer`/`approve`/`transferFrom`
///        calldata payloads (`tokenVaultThresholds[token]` with fallback to `vaultThreshold`).
///      - Dynamic guardian lifecycle management (`addGuardian`, `removeGuardian`, `setGuardianThreshold`) guarded by
///        primary PQ key + guardian quorum co-approval, plus `revokeGuardianApproval(bytes32 opHash)`.
///      - Commit-only SLH-DSA cold recovery key (`recoveryCommit`) + M-of-N guardian threshold recovery.
///      - Zero primary-key veto when the primary algorithm is in `FREEZE_DIRECT_SPEND` / `REVOKED` (immediate migration).
///      - Replay-protected monotonic `nonce` & `recoveryNonce`, domain-separated digests, and reentrancy guard.
contract BBQNativeAccount {
    // =========================================================================
    // Constants
    // =========================================================================

    bytes internal constant CTX_TX = "BBQ-AA-TX-V1";
    bytes internal constant CTX_ROTATE = "BBQ-AA-ROTATE-V1";
    bytes internal constant CTX_RECOVERY = "BBQ-AA-RECOVERY-V1";
    bytes internal constant CTX_CANCEL = "BBQ-AA-CANCEL-V1";
    bytes internal constant CTX_CONFIG = "BBQ-AA-CONFIG-V1";

    bytes4 internal constant ERC20_TRANSFER_SELECTOR = 0xa9059cbb; // transfer(address,uint256)
    bytes4 internal constant ERC20_APPROVE_SELECTOR = 0x095ea7b3; // approve(address,uint256)
    bytes4 internal constant ERC20_TRANSFER_FROM_SELECTOR = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 internal constant ERC20_INCREASE_ALLOWANCE_SELECTOR = 0x39509351; // increaseAllowance(address,uint256)
    bytes4 internal constant ERC20_PERMIT_SELECTOR = 0xd505accf; // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)

    uint8 internal constant CONFIG_ADD_GUARDIAN = 1;
    uint8 internal constant CONFIG_REMOVE_GUARDIAN = 2;
    uint8 internal constant CONFIG_SET_THRESHOLD = 3;
    uint8 internal constant CONFIG_SET_TOKEN_VAULT_THRESHOLD = 4;

    uint64 public constant MIN_RECOVERY_DELAY = 1 hours;
    uint64 public constant DEFAULT_RECOVERY_DELAY = 48 hours;

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    // =========================================================================
    // Types
    // =========================================================================

    struct PendingRecovery {
        uint64 initiatedNonce;
        uint16 newAlgId;
        bytes32 newPkId;
        bytes32 newRecoveryCommit;
        uint64 executeAfter;
        bool active;
    }

    // =========================================================================
    // Storage
    // =========================================================================

    /// @notice Immutable 32-byte canonical post-quantum account identifier (never changes across algorithm rotation).
    bytes32 public immutable accountId32;

    /// @notice Active primary signature algorithm ID (e.g., 0x0001 ML-DSA-65, 0x0003 Hybrid).
    uint16 public primaryAlgId;

    /// @notice Canonical 32-byte PQ public key ID registered in 0x010E PQ_PUBKEY_REGISTRY.
    bytes32 public primaryPkId;

    /// @notice Strictly monotonic execution, rotation, and config nonce.
    uint64 public nonce;

    /// @notice Native value threshold (and default BEP-20 spend threshold) requiring Hybrid 0x0003 or guardian quorum.
    uint256 public vaultThreshold;

    /// @notice Optional per-token BEP-20 spend thresholds overriding `vaultThreshold` for `transfer`/`approve`/`transferFrom`.
    mapping(address => uint256) public tokenVaultThresholds;
    mapping(address => bool) public hasTokenVaultThreshold;

    /// @notice Hash-based recovery algorithm ID (0x0002 SLH-DSA-SHA2-128s or 0x0004 SLH-DSA-SHA2-192s).
    uint16 public recoveryAlgId;

    /// @notice Commit-only 32-byte hash of the cold SLH-DSA recovery public key (zero exposure until revealed).
    bytes32 public recoveryCommit;

    /// @notice Strictly monotonic recovery nonce preventing cross-epoch / old-signature recovery replay.
    uint64 public recoveryNonce;

    /// @notice Challenge window before normal (non-emergency) recovery finalizes.
    uint64 public recoveryDelay;

    /// @notice Active pending recovery state (if any).
    PendingRecovery public pendingRecovery;

    /// @notice Guardian set for M-of-N vault recovery, high-value co-signing, and guardian config co-approval.
    mapping(address => bool) public isGuardian;
    uint256 public guardianCount;
    uint256 public guardianThreshold;

    /// @notice Tracks guardian approvals for a given recovery proposal hash.
    mapping(bytes32 => uint256) public guardianProposalApprovals;
    mapping(bytes32 => mapping(address => bool)) public guardianApprovedProposal;

    /// @notice Tracks guardian co-approvals for high-value tx digests and guardian/vault config opHashes.
    mapping(bytes32 => uint256) public vaultTxApprovals;
    mapping(bytes32 => mapping(address => bool)) public guardianApprovedVaultTx;

    uint256 private _reentrancyStatus;

    // =========================================================================
    // Events
    // =========================================================================

    event AccountInitialized(
        bytes32 indexed accountId32,
        uint16 indexed primaryAlgId,
        bytes32 indexed primaryPkId,
        uint16 recoveryAlgId,
        bytes32 recoveryCommit,
        uint256 vaultThreshold,
        uint256 guardianThreshold
    );
    event Executed(uint64 indexed nonce, address indexed target, uint256 value, bytes32 dataHash, uint16 algId);
    event AlgorithmRotated(
        uint64 indexed nonce,
        uint16 indexed oldAlgId,
        uint16 indexed newAlgId,
        bytes32 oldPkId,
        bytes32 newPkId
    );
    event RecoveryInitiated(
        uint64 indexed recoveryNonce,
        uint16 indexed newAlgId,
        bytes32 indexed newPkId,
        uint64 executeAfter,
        bool viaGuardianThreshold
    );
    event RecoveryFinalized(
        uint64 indexed recoveryNonce,
        uint16 indexed newAlgId,
        bytes32 indexed newPkId,
        bytes32 newRecoveryCommit,
        bool emergencyImmediate
    );
    event RecoveryCancelled(uint64 indexed nonce, uint64 indexed recoveryNonce);
    event GuardianRecoveryApproved(bytes32 indexed proposalHash, address indexed guardian, uint256 approvalCount);
    event GuardianVaultTxApproved(bytes32 indexed txDigest, address indexed guardian, uint256 approvalCount);
    event GuardianApprovalRevoked(bytes32 indexed opHash, address indexed guardian, uint256 remainingApprovals);
    event GuardianAdded(address indexed guardian, uint256 newGuardianCount);
    event GuardianRemoved(address indexed guardian, uint256 newGuardianCount);
    event GuardianThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);
    event TokenVaultThresholdUpdated(address indexed token, uint256 newThreshold);

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error Reentrancy();
    error InvalidAccountId();
    error InvalidPubkeyId();
    error InvalidToken();
    error InvalidRecoveryCommit();
    error InvalidRecoveryAlg(uint16 algId);
    error InvalidRecoveryDelay();
    error InvalidGuardianConfig();
    error AlgorithmNotActive(uint16 algId);
    error AlgorithmFrozen(uint16 algId);
    error UnsupportedAlgorithm(uint16 algId);
    error PubkeyNotRegistered(bytes32 pkId);
    error PubkeyAlgorithmMismatch(uint16 expected, uint16 actual);
    error DeadlineExpired(uint64 deadline, uint256 currentTimestamp);
    error InvalidSignature();
    error ExecutionFailed(bytes revertData);
    error VaultThresholdExceeded(uint256 amount, uint256 threshold);
    error GuardianQuorumRequired(uint256 required, uint256 actual);
    error RecoveryInProgress();
    error NoPendingRecovery();
    error RecoveryDelayNotElapsed(uint64 executeAfter, uint256 currentTimestamp);
    error RecoveryCommitMismatch();
    error NotGuardian();
    error AlreadyApproved();
    error NotApproved();
    error CannotCancelWhenPrimaryFrozen();

    // =========================================================================
    // Modifiers
    // =========================================================================

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert Reentrancy();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    /// @param _accountId32 Canonical 32-byte PQ account address commitment.
    /// @param _primaryAlgId Initial active primary algorithm ID (e.g., 0x0001 ML-DSA-65).
    /// @param _primaryPkId 32-byte pubkey ID pre-registered in 0x010E PQ_PUBKEY_REGISTRY.
    /// @param _recoveryAlgId Hash-based recovery algorithm (0x0002 SLH-DSA-128s or 0x0004 SLH-DSA-192s).
    /// @param _recoveryCommit Commit-only hash `computeRecoveryCommit(_recoveryAlgId, slhPubkey)`.
    /// @param _vaultThreshold Value threshold requiring Tier-2 hybrid dual-sig or guardian co-approval.
    /// @param _recoveryDelay Challenge delay for non-emergency recovery (0 defaults to 48 hours).
    /// @param _guardians Initial guardian addresses (optional; can be empty if using pure SLH-DSA recovery).
    /// @param _guardianThreshold Required guardian approvals (must be <= _guardians.length).
    constructor(
        bytes32 _accountId32,
        uint16 _primaryAlgId,
        bytes32 _primaryPkId,
        uint16 _recoveryAlgId,
        bytes32 _recoveryCommit,
        uint256 _vaultThreshold,
        uint64 _recoveryDelay,
        address[] memory _guardians,
        uint256 _guardianThreshold
    ) {
        if (_accountId32 == bytes32(0)) revert InvalidAccountId();
        if (_primaryPkId == bytes32(0)) revert InvalidPubkeyId();
        if (_recoveryCommit == bytes32(0)) revert InvalidRecoveryCommit();
        if (_recoveryAlgId != BBQAlgIds.SLH_DSA_SHA2_128S && _recoveryAlgId != BBQAlgIds.SLH_DSA_SHA2_192S) {
            revert InvalidRecoveryAlg(_recoveryAlgId);
        }

        _requireAlgorithmActive(_primaryAlgId);
        _requireAlgorithmActive(_recoveryAlgId);
        _requireRegisteredPubkey(_primaryPkId, _primaryAlgId);

        uint64 delay = _recoveryDelay == 0 ? DEFAULT_RECOVERY_DELAY : _recoveryDelay;
        if (delay < MIN_RECOVERY_DELAY) revert InvalidRecoveryDelay();

        uint256 count = 0;
        for (uint256 i = 0; i < _guardians.length; ++i) {
            address g = _guardians[i];
            if (g == address(0) || isGuardian[g]) revert InvalidGuardianConfig();
            isGuardian[g] = true;
            ++count;
        }
        if (_guardianThreshold > count || (count > 0 && _guardianThreshold == 0)) {
            revert InvalidGuardianConfig();
        }

        accountId32 = _accountId32;
        primaryAlgId = _primaryAlgId;
        primaryPkId = _primaryPkId;
        recoveryAlgId = _recoveryAlgId;
        recoveryCommit = _recoveryCommit;
        vaultThreshold = _vaultThreshold;
        recoveryDelay = delay;
        guardianCount = count;
        guardianThreshold = _guardianThreshold;
        _reentrancyStatus = _NOT_ENTERED;

        emit AccountInitialized(
            _accountId32,
            _primaryAlgId,
            _primaryPkId,
            _recoveryAlgId,
            _recoveryCommit,
            _vaultThreshold,
            _guardianThreshold
        );
    }

    receive() external payable {}

    // =========================================================================
    // Digest & Commitment Helpers
    // =========================================================================

    /// @notice Computes the commit-only 32-byte recovery commitment hiding the SLH-DSA recovery public key.
    function computeRecoveryCommit(uint16 _recoveryAlgId, bytes memory slhPubkey) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("BBQ-RECOVERY-V1", _recoveryAlgId, slhPubkey));
    }

    /// @notice Computes the replay-protected domain-separated execution digest.
    function computeExecuteDigest(
        uint64 _nonce,
        address target,
        uint256 value,
        bytes calldata data,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-TX-V1",
                uint64(block.chainid),
                primaryAlgId,
                accountId32,
                address(this),
                _nonce,
                target,
                value,
                keccak256(data),
                deadline
            )
        );
    }

    /// @notice Computes the replay-protected domain-separated algorithm rotation digest.
    function computeRotationDigest(uint64 _nonce, uint16 newAlgId, bytes32 newPkId, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-ROTATE-V1",
                uint64(block.chainid),
                primaryAlgId,
                accountId32,
                address(this),
                _nonce,
                newAlgId,
                newPkId,
                deadline
            )
        );
    }

    /// @notice Computes the replay-protected digest for guardian & token vault threshold management operations.
    function computeConfigDigest(uint64 _nonce, uint8 opCode, address targetAddr, uint256 param, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-CONFIG-V1",
                uint64(block.chainid),
                primaryAlgId,
                accountId32,
                address(this),
                _nonce,
                opCode,
                targetAddr,
                param,
                deadline
            )
        );
    }

    /// @notice Computes the replay-protected domain-separated recovery digest.
    function computeRecoveryDigest(
        uint64 _recoveryNonce,
        uint16 newAlgId,
        bytes32 newPkId,
        bytes32 newRecoveryCommit,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-RECOVERY-INIT-V1",
                uint64(block.chainid),
                accountId32,
                address(this),
                _recoveryNonce,
                newAlgId,
                newPkId,
                newRecoveryCommit,
                deadline
            )
        );
    }

    /// @notice Computes the replay-protected digest to cancel a pending non-emergency recovery.
    function computeCancelRecoveryDigest(uint64 _nonce, uint64 _recoveryNonce, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-RECOVERY-CANCEL-V1",
                uint64(block.chainid),
                primaryAlgId,
                accountId32,
                address(this),
                _nonce,
                _recoveryNonce,
                deadline
            )
        );
    }

    /// @notice Computes the proposal hash for guardian threshold recovery approvals.
    function computeGuardianRecoveryProposal(
        uint64 _recoveryNonce,
        uint16 newAlgId,
        bytes32 newPkId,
        bytes32 newRecoveryCommit
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "BBQ-PQ-GUARDIAN-RECOVERY-V1",
                uint64(block.chainid),
                accountId32,
                address(this),
                _recoveryNonce,
                newAlgId,
                newPkId,
                newRecoveryCommit
            )
        );
    }

    // =========================================================================
    // Native AA Execution & Guardian Approval / Revocation
    // =========================================================================

    /// @notice Guardian co-approval for a high-value transaction digest or guardian/vault configuration opHash.
    function approveVaultTx(bytes32 opHash) external {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        if (guardianApprovedVaultTx[opHash][msg.sender]) revert AlreadyApproved();

        guardianApprovedVaultTx[opHash][msg.sender] = true;
        uint256 approvals = ++vaultTxApprovals[opHash];
        emit GuardianVaultTxApproved(opHash, msg.sender, approvals);
    }

    /// @notice Revokes a guardian's prior approval for either a vault/config `opHash` or a recovery `proposalHash`.
    function revokeGuardianApproval(bytes32 opHash) external {
        if (!isGuardian[msg.sender]) revert NotGuardian();

        if (guardianApprovedVaultTx[opHash][msg.sender]) {
            guardianApprovedVaultTx[opHash][msg.sender] = false;
            uint256 remaining = --vaultTxApprovals[opHash];
            emit GuardianApprovalRevoked(opHash, msg.sender, remaining);
        } else if (guardianApprovedProposal[opHash][msg.sender]) {
            guardianApprovedProposal[opHash][msg.sender] = false;
            uint256 remaining = --guardianProposalApprovals[opHash];
            emit GuardianApprovalRevoked(opHash, msg.sender, remaining);
        } else {
            revert NotApproved();
        }
    }

    /// @notice Validates and executes a replay-protected PQ-signed transaction.
    /// @dev Enforces Tier-2 vault protection on BOTH native `value` (> `vaultThreshold`) AND BEP-20
    ///      `transfer(address,uint256)` / `approve(address,uint256)` / `transferFrom(address,address,uint256)`
    ///      calldata amounts (> `tokenVaultThresholds[target]` or default `vaultThreshold`).
    ///      Rejects execution if `primaryAlgId` is no longer `ACTIVE` or if a recovery window is active.
    function execute(address target, uint256 value, bytes calldata data, uint64 deadline, bytes calldata primarySig)
        external
        nonReentrant
        returns (bytes memory result)
    {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (pendingRecovery.active) revert RecoveryInProgress();

        uint16 algId = primaryAlgId;
        _requireAlgorithmActive(algId);

        uint64 currentNonce = nonce;
        bytes32 digest = computeExecuteDigest(currentNonce, target, value, data, deadline);

        // Enforce Tier-2 Vault threshold on native value AND BEP-20 token spend calldata
        _enforceVaultPolicy(algId, digest, target, value, data);

        // Verify PQ signature via precompile using registered pubkey from 0x010E
        (, bytes memory pk) = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY).getPK(primaryPkId);
        if (!_verifyPQSignature(algId, digest, CTX_TX, pk, primarySig)) {
            revert InvalidSignature();
        }

        // CEI: increment nonce before external call
        nonce = currentNonce + 1;

        emit Executed(currentNonce, target, value, keccak256(data), algId);

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert ExecutionFailed(result);
    }

    // =========================================================================
    // Guardian Lifecycle & Per-Token Vault Threshold Management
    // =========================================================================

    /// @notice Adds a new guardian. Requires active primary PQ signature AND guardian quorum co-approval
    ///         (when `guardianThreshold > 0`) so a single compromised primary key cannot replace guardians.
    function addGuardian(address guardian, uint64 deadline, bytes calldata primarySig) external nonReentrant {
        if (guardian == address(0) || isGuardian[guardian]) revert InvalidGuardianConfig();
        _verifyConfigAuth(CONFIG_ADD_GUARDIAN, guardian, 0, deadline, primarySig, true);

        isGuardian[guardian] = true;
        uint256 newCount = ++guardianCount;
        emit GuardianAdded(guardian, newCount);
    }

    /// @notice Removes an existing guardian while ensuring `guardianCount - 1 >= guardianThreshold`.
    ///         Requires active primary PQ signature AND guardian quorum co-approval.
    function removeGuardian(address guardian, uint64 deadline, bytes calldata primarySig) external nonReentrant {
        if (!isGuardian[guardian]) revert NotGuardian();
        if (guardianCount - 1 < guardianThreshold) revert InvalidGuardianConfig();
        _verifyConfigAuth(CONFIG_REMOVE_GUARDIAN, guardian, 0, deadline, primarySig, true);

        isGuardian[guardian] = false;
        uint256 newCount = --guardianCount;
        emit GuardianRemoved(guardian, newCount);
    }

    /// @notice Updates the required M-of-N guardian approval threshold.
    ///         Requires active primary PQ signature AND current guardian quorum co-approval (when > 0).
    function setGuardianThreshold(uint256 newThreshold, uint64 deadline, bytes calldata primarySig)
        external
        nonReentrant
    {
        if (newThreshold > guardianCount || (guardianCount > 0 && newThreshold == 0)) {
            revert InvalidGuardianConfig();
        }
        _verifyConfigAuth(CONFIG_SET_THRESHOLD, address(0), newThreshold, deadline, primarySig, true);

        uint256 old = guardianThreshold;
        guardianThreshold = newThreshold;
        emit GuardianThresholdUpdated(old, newThreshold);
    }

    /// @notice Configures a per-token BEP-20 spend threshold for `transfer`/`approve`/`transferFrom`.
    /// @dev Tightening a threshold (or setting one <= `vaultThreshold` for the first time) requires primary PQ sig;
    ///      raising/relaxing a threshold requires guardian quorum co-approval (when `guardianThreshold > 0`).
    function setTokenVaultThreshold(address token, uint256 newThreshold, uint64 deadline, bytes calldata primarySig)
        external
        nonReentrant
    {
        if (token == address(0)) revert InvalidToken();
        uint256 currentThreshold = hasTokenVaultThreshold[token] ? tokenVaultThresholds[token] : vaultThreshold;
        bool relaxing = newThreshold > currentThreshold;
        _verifyConfigAuth(CONFIG_SET_TOKEN_VAULT_THRESHOLD, token, newThreshold, deadline, primarySig, relaxing);

        tokenVaultThresholds[token] = newThreshold;
        hasTokenVaultThreshold[token] = true;
        emit TokenVaultThresholdUpdated(token, newThreshold);
    }

    // =========================================================================
    // Crypto-Agility: Algorithm & Key Rotation
    // =========================================================================

    /// @notice Rotates the account's active signing algorithm and/or 32-byte PQ public key without changing `accountId32`.
    /// @dev Allowed while current `primaryAlgId` is `ACTIVE` or `DEPRECATED_NEW_ONLY` (soft migration window).
    ///      If `primaryAlgId` is frozen by circuit breaker (`FREEZE_DIRECT_SPEND` / `REVOKED`), rotation via primary
    ///      signature is REJECTED and the holder must migrate via SLH-DSA or Guardian recovery.
    ///      The target `newAlgId` MUST be `ACTIVE` in `0x010F ALGORITHM_REGISTRY`.
    function rotateAlgorithm(uint16 newAlgId, bytes32 newPkId, uint64 deadline, bytes calldata primarySig)
        external
        nonReentrant
    {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (pendingRecovery.active) revert RecoveryInProgress();
        if (newPkId == bytes32(0)) revert InvalidPubkeyId();

        // New target algorithm MUST be strictly ACTIVE (rejects PROPOSED/FN-DSA, DEPRECATED, FROZEN, REVOKED)
        _requireAlgorithmActive(newAlgId);
        _requireRegisteredPubkey(newPkId, newAlgId);

        // Current algorithm must NOT be frozen/revoked (allows ACTIVE or DEPRECATED_NEW_ONLY for graceful migration)
        uint16 oldAlgId = primaryAlgId;
        (AlgorithmState oldState,,) = IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).getAlgState(oldAlgId);
        if (oldState == AlgorithmState.FREEZE_DIRECT_SPEND || oldState == AlgorithmState.REVOKED) {
            revert AlgorithmFrozen(oldAlgId);
        }
        if (oldState != AlgorithmState.ACTIVE && oldState != AlgorithmState.DEPRECATED_NEW_ONLY) {
            revert AlgorithmNotActive(oldAlgId);
        }

        uint64 currentNonce = nonce;
        bytes32 digest = computeRotationDigest(currentNonce, newAlgId, newPkId, deadline);

        bytes32 oldPkId = primaryPkId;
        (, bytes memory pk) = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY).getPK(oldPkId);
        if (!_verifyPQSignature(oldAlgId, digest, CTX_ROTATE, pk, primarySig)) {
            revert InvalidSignature();
        }

        nonce = currentNonce + 1;
        primaryAlgId = newAlgId;
        primaryPkId = newPkId;

        emit AlgorithmRotated(currentNonce, oldAlgId, newAlgId, oldPkId, newPkId);
    }

    // =========================================================================
    // Tier-3 Recovery: Commit-Only SLH-DSA & M-of-N Guardian Threshold
    // =========================================================================

    /// @notice Initiates (or immediately completes, if primary algorithm is circuit-breaker-frozen) recovery by revealing the
    ///         pre-committed cold SLH-DSA public key and rotating to a new primary key + fresh recovery commitment.
    function initiateRecoveryWithSLHDSA(
        bytes calldata slhPubkey,
        bytes calldata slhSig,
        uint16 newAlgId,
        bytes32 newPkId,
        bytes32 newRecoveryCommit,
        uint64 deadline
    ) external nonReentrant {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (newPkId == bytes32(0)) revert InvalidPubkeyId();
        if (newRecoveryCommit == bytes32(0)) revert InvalidRecoveryCommit();

        _requireAlgorithmActive(recoveryAlgId);
        _requireAlgorithmActive(newAlgId);
        _requireRegisteredPubkey(newPkId, newAlgId);

        if (computeRecoveryCommit(recoveryAlgId, slhPubkey) != recoveryCommit) {
            revert RecoveryCommitMismatch();
        }

        uint64 currentRecNonce = recoveryNonce;
        bytes32 digest = computeRecoveryDigest(currentRecNonce, newAlgId, newPkId, newRecoveryCommit, deadline);
        if (!_verifyPQSignature(recoveryAlgId, digest, CTX_RECOVERY, slhPubkey, slhSig)) {
            revert InvalidSignature();
        }

        _applyOrScheduleRecovery(currentRecNonce, newAlgId, newPkId, newRecoveryCommit, false);
    }

    /// @notice Guardian threshold approval for account recovery. Once `guardianThreshold` distinct guardians approve,
    ///         recovery schedules (or executes immediately if primary algorithm is circuit-breaker-frozen).
    function approveRecoveryByGuardian(uint16 newAlgId, bytes32 newPkId, bytes32 newRecoveryCommit)
        external
        nonReentrant
    {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        if (guardianThreshold == 0) revert InvalidGuardianConfig();
        if (newPkId == bytes32(0)) revert InvalidPubkeyId();
        if (newRecoveryCommit == bytes32(0)) revert InvalidRecoveryCommit();

        _requireAlgorithmActive(newAlgId);
        _requireRegisteredPubkey(newPkId, newAlgId);

        uint64 currentRecNonce = recoveryNonce;
        bytes32 proposalHash = computeGuardianRecoveryProposal(currentRecNonce, newAlgId, newPkId, newRecoveryCommit);
        if (guardianApprovedProposal[proposalHash][msg.sender]) revert AlreadyApproved();

        guardianApprovedProposal[proposalHash][msg.sender] = true;
        uint256 approvals = ++guardianProposalApprovals[proposalHash];

        emit GuardianRecoveryApproved(proposalHash, msg.sender, approvals);

        if (approvals >= guardianThreshold) {
            _applyOrScheduleRecovery(currentRecNonce, newAlgId, newPkId, newRecoveryCommit, true);
        }
    }

    /// @notice Finalizes a scheduled recovery after `recoveryDelay` has elapsed (or immediately if primary became frozen).
    function finalizeRecovery() external nonReentrant {
        PendingRecovery memory rec = pendingRecovery;
        if (!rec.active) revert NoPendingRecovery();

        bool primaryFrozen = IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).isAlgorithmFrozen(primaryAlgId);
        if (!primaryFrozen && block.timestamp < rec.executeAfter) {
            revert RecoveryDelayNotElapsed(rec.executeAfter, block.timestamp);
        }

        // Re-verify target algorithm is still active at finalization time
        _requireAlgorithmActive(rec.newAlgId);

        delete pendingRecovery;
        primaryAlgId = rec.newAlgId;
        primaryPkId = rec.newPkId;
        recoveryCommit = rec.newRecoveryCommit;

        emit RecoveryFinalized(rec.initiatedNonce, rec.newAlgId, rec.newPkId, rec.newRecoveryCommit, primaryFrozen);
    }

    /// @notice Cancels a pending recovery during its challenge window using a valid primary key signature.
    /// @dev Explicitly disabled if `primaryAlgId` is frozen by circuit breaker (`FREEZE_DIRECT_SPEND` / `REVOKED`),
    ///      preventing an attacker with a broken primary algorithm from vetoing legitimate SLH-DSA recovery.
    function cancelRecovery(uint64 deadline, bytes calldata primarySig) external nonReentrant {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (!pendingRecovery.active) revert NoPendingRecovery();

        uint16 algId = primaryAlgId;
        if (IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).isAlgorithmFrozen(algId)) {
            revert CannotCancelWhenPrimaryFrozen();
        }
        _requireAlgorithmActive(algId);

        uint64 currentNonce = nonce;
        uint64 currentRecNonce = recoveryNonce;
        bytes32 digest = computeCancelRecoveryDigest(currentNonce, currentRecNonce, deadline);

        (, bytes memory pk) = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY).getPK(primaryPkId);
        if (!_verifyPQSignature(algId, digest, CTX_CANCEL, pk, primarySig)) {
            revert InvalidSignature();
        }

        nonce = currentNonce + 1;
        delete pendingRecovery;

        emit RecoveryCancelled(currentNonce, currentRecNonce);
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    function _enforceVaultPolicy(uint16 algId, bytes32 digest, address target, uint256 value, bytes calldata data)
        internal
        view
    {
        (bool exceedsThreshold, uint256 checkedAmount, uint256 appliedThreshold) =
            _checkVaultThreshold(target, value, data);
        if (!exceedsThreshold) return;

        if (guardianThreshold > 0) {
            // When guardians are configured, ALL accounts (including Hybrid 0x0003) MUST obtain guardian quorum
            if (vaultTxApprovals[digest] < guardianThreshold) {
                revert VaultThresholdExceeded(checkedAmount, appliedThreshold);
            }
        } else {
            // When no guardians are configured (guardianThreshold == 0), orthogonal Hybrid 0x0003 satisfies Tier-2
            if (algId != BBQAlgIds.HYBRID_MLDSA65_SLH128S) {
                revert VaultThresholdExceeded(checkedAmount, appliedThreshold);
            }
        }
    }

    function _checkVaultThreshold(address target, uint256 value, bytes calldata data)
        internal
        view
        returns (bool exceeded, uint256 amount, uint256 threshold)
    {
        if (value > vaultThreshold) {
            return (true, value, vaultThreshold);
        }

        if (data.length >= 4) {
            bytes4 sel = bytes4(data[:4]);
            uint256 tokenAmount = 0;
            bool isTokenSpend = false;

            if (
                (
                    sel == ERC20_TRANSFER_SELECTOR || sel == ERC20_APPROVE_SELECTOR
                        || sel == ERC20_INCREASE_ALLOWANCE_SELECTOR
                ) && data.length >= 68
            ) {
                tokenAmount = abi.decode(data[36:68], (uint256));
                isTokenSpend = true;
            } else if ((sel == ERC20_TRANSFER_FROM_SELECTOR || sel == ERC20_PERMIT_SELECTOR) && data.length >= 100) {
                tokenAmount = abi.decode(data[68:100], (uint256));
                isTokenSpend = true;
            }

            if (isTokenSpend) {
                uint256 effective = hasTokenVaultThreshold[target] ? tokenVaultThresholds[target] : vaultThreshold;
                if (tokenAmount > effective) {
                    return (true, tokenAmount, effective);
                }
            } else if (hasTokenVaultThreshold[target]) {
                // Fail-closed: unrecognized selector or malformed calldata on a vault-protected token target
                // requires Tier-2 vault approval by default.
                return (true, type(uint256).max, tokenVaultThresholds[target]);
            }
        }

        return (false, 0, vaultThreshold);
    }

    function _verifyConfigAuth(
        uint8 opCode,
        address targetAddr,
        uint256 param,
        uint64 deadline,
        bytes calldata primarySig,
        bool requireGuardianQuorum
    ) internal {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (pendingRecovery.active) revert RecoveryInProgress();

        uint16 algId = primaryAlgId;
        _requireAlgorithmActive(algId);

        uint64 currentNonce = nonce;
        bytes32 digest = computeConfigDigest(currentNonce, opCode, targetAddr, param, deadline);

        if (requireGuardianQuorum && guardianThreshold > 0 && vaultTxApprovals[digest] < guardianThreshold) {
            revert GuardianQuorumRequired(guardianThreshold, vaultTxApprovals[digest]);
        }

        (, bytes memory pk) = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY).getPK(primaryPkId);
        if (!_verifyPQSignature(algId, digest, CTX_CONFIG, pk, primarySig)) {
            revert InvalidSignature();
        }

        nonce = currentNonce + 1;
    }

    function _applyOrScheduleRecovery(
        uint64 currentRecNonce,
        uint16 newAlgId,
        bytes32 newPkId,
        bytes32 newRecoveryCommit,
        bool viaGuardian
    ) internal {
        recoveryNonce = currentRecNonce + 1;

        bool primaryFrozen = IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).isAlgorithmFrozen(primaryAlgId);
        if (primaryFrozen) {
            // Immediate migration: broken primary key loses all veto power
            delete pendingRecovery;
            primaryAlgId = newAlgId;
            primaryPkId = newPkId;
            recoveryCommit = newRecoveryCommit;
            emit RecoveryFinalized(currentRecNonce, newAlgId, newPkId, newRecoveryCommit, true);
        } else {
            uint64 executeAfter = uint64(block.timestamp) + recoveryDelay;
            pendingRecovery = PendingRecovery({
                initiatedNonce: currentRecNonce,
                newAlgId: newAlgId,
                newPkId: newPkId,
                newRecoveryCommit: newRecoveryCommit,
                executeAfter: executeAfter,
                active: true
            });
            emit RecoveryInitiated(currentRecNonce, newAlgId, newPkId, executeAfter, viaGuardian);
        }
    }

    function _requireAlgorithmActive(uint16 algId) internal view {
        if (!IAlgorithmRegistry(BBQPrecompileAddresses.ALGORITHM_REGISTRY).isAlgorithmActive(algId)) {
            revert AlgorithmNotActive(algId);
        }
    }

    function _requireRegisteredPubkey(bytes32 pkId, uint16 expectedAlgId) internal view {
        IPQPubkeyRegistry reg = IPQPubkeyRegistry(BBQPrecompileAddresses.PQ_PUBKEY_REGISTRY);
        if (!reg.isRegistered(pkId)) revert PubkeyNotRegistered(pkId);
        (uint16 actualAlgId,) = reg.getPK(pkId);
        if (actualAlgId != expectedAlgId) revert PubkeyAlgorithmMismatch(expectedAlgId, actualAlgId);
    }

    function _verifyPQSignature(
        uint16 algId,
        bytes32 digest,
        bytes memory ctx,
        bytes memory pk,
        bytes calldata sig
    ) internal view returns (bool) {
        if (algId == BBQAlgIds.ML_DSA_65) {
            return IMLDSA65Verify(BBQPrecompileAddresses.ML_DSA_65_VERIFY).verify(digest, ctx, pk, sig);
        }
        if (algId == BBQAlgIds.SLH_DSA_SHA2_128S) {
            return ISLHDSA128sVerify(BBQPrecompileAddresses.SLH_DSA_128S_VERIFY).verify(digest, ctx, pk, sig);
        }
        if (algId == BBQAlgIds.SLH_DSA_SHA2_192S) {
            return ISLHDSA192sVerify(BBQPrecompileAddresses.SLH_DSA_192S_VERIFY).verify(digest, ctx, pk, sig);
        }
        if (algId == BBQAlgIds.HYBRID_MLDSA65_SLH128S) {
            return IPQHybridVerify(BBQPrecompileAddresses.PQ_HYBRID_VERIFY).verifyHybrid(algId, digest, pk, sig);
        }
        revert UnsupportedAlgorithm(algId);
    }
}
