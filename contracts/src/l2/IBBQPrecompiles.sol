// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title BBQPrecompileAddresses
/// @notice Canonical BBQ-L2 PQ-EVM precompile & system contract addresses (`0x0100` - `0x010F`).
/// @dev Unified across BBQ-L2 execution, Rust node (`bbq-node`), and Solidity contracts:
///      - `0x0100` `ML_DSA_65_VERIFY`     — FIPS 204 ML-DSA-65 verification
///      - `0x0101` `ML_DSA_44_87_VERIFY`  — FIPS 204 ML-DSA-44 / ML-DSA-87 verification
///      - `0x0102` `SLH_DSA_128S_VERIFY`  — FIPS 205 SLH-DSA-SHA2-128s verification
///      - `0x0103` `SLH_DSA_192S_VERIFY`  — FIPS 205 SLH-DSA-SHA2-192s verification
///      - `0x0104` `FN_DSA_512_VERIFY`    — FN-DSA-512 verification (reserved / isolated at genesis)
///      - `0x0106` `STARK_VERIFY`         — BBQ-STARK transparent FRI-STARK verifier
///      - `0x0107` `PQ_HYBRID_VERIFY`     — Strong-combiner ML-DSA-65 + SLH-DSA-128s dual-sig verifier
///      - `0x010E` `PQ_PUBKEY_REGISTRY`   — Global 32-byte `pk_id` public key registry
///      - `0x010F` `ALGORITHM_REGISTRY`   — Crypto-agility algorithm registry & 1-block circuit breaker
library BBQPrecompileAddresses {
    address internal constant ML_DSA_65_VERIFY = address(0x0100);
    address internal constant ML_DSA_44_87_VERIFY = address(0x0101);
    address internal constant SLH_DSA_128S_VERIFY = address(0x0102);
    address internal constant SLH_DSA_192S_VERIFY = address(0x0103);
    address internal constant FN_DSA_512_VERIFY = address(0x0104); // Reserved / isolated at genesis
    address internal constant STARK_VERIFY = address(0x0106);
    address internal constant PQ_HYBRID_VERIFY = address(0x0107);
    address internal constant PQ_PUBKEY_REGISTRY = address(0x010E);
    address internal constant ALGORITHM_REGISTRY = address(0x010F);
}

/// @title BBQAlgIds
/// @notice Canonical BBQ-PQ v1 algorithm identifiers (`uint16`) and exact NIST FIPS 204/205 byte lengths.
library BBQAlgIds {
    // ---- Unified BBQ-PQ v1 Algorithm Identifiers (uint16) ----
    uint16 internal constant ML_DSA_65 = 0x0001; // FIPS 204 Category 3 (Default primary)
    uint16 internal constant SLH_DSA_SHA2_128S = 0x0002; // FIPS 205 Category 1 (Vault / Recovery)
    uint16 internal constant HYBRID_MLDSA65_SLH128S = 0x0003; // Orthogonal high-value vault dual-sig
    uint16 internal constant SLH_DSA_SHA2_192S = 0x0004; // FIPS 205 Category 3 (Treasury / Council)
    uint16 internal constant FN_DSA_512 = 0x0007; // Reserved / isolated at genesis

    // ---- Exact Byte Sizes (FIPS 204 / FIPS 205) ----
    uint32 internal constant ML_DSA_65_PK_LEN = 1952;
    uint32 internal constant ML_DSA_65_SIG_LEN = 3309;

    uint32 internal constant SLH_DSA_128S_PK_LEN = 32;
    uint32 internal constant SLH_DSA_128S_SIG_LEN = 7856;

    uint32 internal constant HYBRID_MLDSA65_SLH128S_PK_LEN = 1984; // 1952 + 32
    uint32 internal constant HYBRID_MLDSA65_SLH128S_SIG_LEN = 11165; // 3309 + 7856

    uint32 internal constant SLH_DSA_192S_PK_LEN = 48;
    uint32 internal constant SLH_DSA_192S_SIG_LEN = 16224;

    uint32 internal constant FN_DSA_512_PK_LEN = 897;
    uint32 internal constant FN_DSA_512_SIG_LEN = 666;
}

/// @title AlgorithmState
/// @notice Five-state lifecycle for crypto-agile PQ algorithms in `0x010F ALGORITHM_REGISTRY`.
enum AlgorithmState {
    PROPOSED, // 0x00: Registered/isolated; cannot be used for live transactions
    ACTIVE, // 0x01: Normal active operation
    DEPRECATED_NEW_ONLY, // 0x02: Soft deprecation; new bindings forbidden, existing accounts may migrate
    FREEZE_DIRECT_SPEND, // 0x03: Emergency circuit breaker triggered; direct spend disabled, recovery unlocked
    REVOKED // 0x04: Permanently decommissioned
}

/// @title IMLDSA65Verify
/// @notice Interface for precompile `0x0100`: NIST FIPS 204 ML-DSA-65 signature verification.
interface IMLDSA65Verify {
    /// @notice Verifies a FIPS 204 ML-DSA-65 signature with domain-separation context `ctx`.
    /// @param msgHash 32-byte message digest.
    /// @param ctx Domain-separation context string (<= 255 bytes per FIPS 204).
    /// @param pk 1,952-byte ML-DSA-65 public key.
    /// @param sig 3,309-byte ML-DSA-65 signature.
    /// @return valid True iff the signature is cryptographically valid.
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        view
        returns (bool valid);
}

/// @title ISLHDSA128sVerify
/// @notice Interface for precompile `0x0102`: NIST FIPS 205 SLH-DSA-SHA2-128s stateless hash-based verification.
interface ISLHDSA128sVerify {
    /// @notice Verifies a FIPS 205 SLH-DSA-SHA2-128s signature.
    /// @param msgHash 32-byte message digest.
    /// @param ctx Domain-separation context string (<= 255 bytes per FIPS 205).
    /// @param pk 32-byte SLH-DSA-SHA2-128s public key.
    /// @param sig 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return valid True iff the signature is cryptographically valid.
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        view
        returns (bool valid);
}

/// @title ISLHDSA192sVerify
/// @notice Interface for precompile `0x0103`: NIST FIPS 205 SLH-DSA-SHA2-192s treasury/council verification.
interface ISLHDSA192sVerify {
    /// @notice Verifies a FIPS 205 SLH-DSA-SHA2-192s signature.
    /// @param msgHash 32-byte message digest.
    /// @param ctx Domain-separation context string (<= 255 bytes per FIPS 205).
    /// @param pk 48-byte SLH-DSA-SHA2-192s public key.
    /// @param sig 16,224-byte SLH-DSA-SHA2-192s signature.
    /// @return valid True iff the signature is cryptographically valid.
    function verify(bytes32 msgHash, bytes calldata ctx, bytes calldata pk, bytes calldata sig)
        external
        view
        returns (bool valid);
}

/// @title ISTARKVerify
/// @notice Interface for precompile `0x0106`: BBQ-STARK transparent FRI-STARK verifier
///         (Track 1 batch aggregation, cross-chain settlement, and dormant seed recovery).
interface ISTARKVerify {
    function verify(bytes32 airVkId, bytes calldata publicInputs, bytes calldata starkProof)
        external
        view
        returns (bool valid);
}

/// @title IPQHybridVerify
/// @notice Interface for precompile `0x0107`: Strong-combiner hybrid dual-signature verification
///         (`AlgID 0x0003`: ML-DSA-65 + SLH-DSA-SHA2-128s).
interface IPQHybridVerify {
    /// @notice Atomically verifies both component signatures under strong domain separation.
    /// @param algId Hybrid algorithm identifier (`0x0003`).
    /// @param msgHash 32-byte message digest bound to `algId` and `chainId`.
    /// @param pkBundle Concatenated public key bundle (1,984 bytes).
    /// @param sigBundle Concatenated signature bundle (11,165 bytes).
    /// @return valid True iff BOTH component signatures verify atomically.
    function verifyHybrid(uint16 algId, bytes32 msgHash, bytes calldata pkBundle, bytes calldata sigBundle)
        external
        view
        returns (bool valid);
}

/// @title IPQPubkeyRegistry
/// @notice Interface for system contract `0x010E`: Global PQ public key registry eliminating repeated 1,952 B PK transmission.
interface IPQPubkeyRegistry {
    event PubkeyRegistered(bytes32 indexed pkId, uint16 indexed algId, uint32 pkLen, address indexed registrant);

    /// @notice Registers a PQ public key and returns its canonical 32-byte commitment `pkId = H(algId || pk)`.
    /// @param algId Algorithm identifier (must be ACTIVE in `0x010F`).
    /// @param pk Full public key bytes matching the expected byte length for `algId`.
    /// @return pkId Canonical 32-byte public key identifier.
    function registerPK(uint16 algId, bytes calldata pk) external payable returns (bytes32 pkId);

    /// @notice Looks up the algorithm ID and raw public key bytes for a registered 32-byte `pkId`.
    /// @param pkId Canonical 32-byte public key identifier.
    /// @return algId Registered algorithm identifier.
    /// @return pk Full raw public key bytes.
    function getPK(bytes32 pkId) external view returns (uint16 algId, bytes memory pk);

    /// @notice Returns true if `pkId` has been registered in the global registry.
    function isRegistered(bytes32 pkId) external view returns (bool);
}

/// @title IAlgorithmRegistry
/// @notice Interface for system contract `0x010F`: Crypto-agility algorithm registry & 1-block automatic circuit breaker.
/// @dev Implements dual anti-MEV breakage proof submission:
///      1) Chosen-message breakage (`submitBreakageProof`): binds `payoutAddr` into `"BBQ-BREAKER-V1"`, 1-block auto-freeze.
///      2) Existential breakage commit-reveal (`commitBreakage` -> `revealBreakage`): prevents mempool front-running.
interface IAlgorithmRegistry {
    event AlgorithmStateChanged(uint16 indexed algId, AlgorithmState prevState, AlgorithmState newState);
    event BreakageCommitted(uint16 indexed algId, bytes32 indexed commitment, address indexed committer, uint256 blockNumber);
    event BreakageProofAccepted(
        uint16 indexed algId, bytes32 indexed payoutAddr, uint256 bountyPaid, uint256 blockNumber
    );

    /// @notice Returns true iff `algId` is currently in `AlgorithmState.ACTIVE`.
    function isAlgorithmActive(uint16 algId) external view returns (bool);

    /// @notice Returns true iff `algId` is in `FREEZE_DIRECT_SPEND` or `REVOKED` (emergency recovery unlocked).
    function isAlgorithmFrozen(uint16 algId) external view returns (bool);

    /// @notice Returns the full lifecycle state and exact key/signature byte sizes for `algId`.
    function getAlgState(uint16 algId) external view returns (AlgorithmState state, uint32 pkLen, uint32 sigLen);

    /// @notice Computes the anti-MEV chosen-message circuit-breaker challenge digest bound to `payoutAddr`.
    function breakerChallengeDigest(uint16 algId, bytes32 payoutAddr) external view returns (bytes32);

    /// @notice Submits a chosen-message breakage proof against `algId`'s genesis challenge public key.
    ///         Immediately transitions `algId` to `FREEZE_DIRECT_SPEND` within 1 block and pays out BBQ Security Bounty.
    function submitBreakageProof(uint16 algId, bytes32 payoutAddr, bytes calldata forgedSig)
        external
        returns (bool triggered);

    /// @notice Commit phase of commit-reveal circuit breaker for fixed-message existential breakage proofs.
    /// @param algId Target algorithm ID.
    /// @param commitment `keccak256(abi.encodePacked(algId, payoutAddr, salt, forgedSig))`.
    function commitBreakage(uint16 algId, bytes32 commitment) external;

    /// @notice Reveal phase after commit delay; freezes `algId` into `FREEZE_DIRECT_SPEND` and awards BBQ Security Bounty.
    function revealBreakage(uint16 algId, bytes32 payoutAddr, bytes32 salt, bytes calldata forgedSig)
        external
        returns (bool triggered);
}
