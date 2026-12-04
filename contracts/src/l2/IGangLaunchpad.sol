// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IGangLaunchpad
/// @notice Stage 3 interface specification defining how gang.fun bonding-curve launches plug natively into BBQ-L2.
/// @dev Designed for post-quantum high-value BNB Chain Agent asset launches:
///      - All creator & trader identities use canonical 32-byte PQ Native AA addresses (`bytes32`).
///      - Supports both native BBQ-L2 bonding-curve launches (`createLaunch`) and STARK-verified L1 gang.fun
///        migrations (`bridgeLaunchFromL1`).
interface IGangLaunchpad {
    // =========================================================================
    // Types
    // =========================================================================

    struct LaunchConfig {
        /// @notice Canonical 32-byte PQ Native AA account ID of the launching agent/creator.
        bytes32 creatorAccount32;
        /// @notice Token name (e.g., "BBQ Agent Alpha").
        string name;
        /// @notice Token ticker symbol (e.g., "ALPHA").
        string symbol;
        /// @notice Initial virtual BNB reserve anchoring bonding-curve starting price.
        uint256 virtualReserveBNB;
        /// @notice Initial virtual token reserve anchoring bonding-curve supply depth.
        uint256 virtualReserveToken;
        /// @notice Cumulative BNB raised threshold that triggers graduation to PQ AMM / DEX pool.
        uint256 graduationThresholdBNB;
        /// @notice Creator fee in basis points (e.g., 50 = 0.50%).
        uint16 creatorFeeBps;
        /// @notice When true, creator liquidity & treasury claims require Tier-2 PQ vault signatures.
        bool pqVaultProtected;
        /// @notice Content hash of agent metadata / manifest (IPFS/Arweave/SHA3-256).
        bytes32 agentMetadataHash;
    }

    struct CurveState {
        address token;
        bytes32 creatorAccount32;
        uint256 reserveBNB;
        uint256 reserveToken;
        uint256 totalRaisedBNB;
        uint256 graduationThresholdBNB;
        bool graduated;
        address dexPool;
        uint64 launchedAt;
    }

    // =========================================================================
    // Events
    // =========================================================================

    event LaunchCreated(
        bytes32 indexed launchId,
        address indexed token,
        bytes32 indexed creatorAccount32,
        string name,
        string symbol,
        uint256 graduationThresholdBNB
    );

    event CurveBuy(
        bytes32 indexed launchId,
        bytes32 indexed bbqRecipient32,
        uint256 bnbIn,
        uint256 tokensOut,
        uint256 feeBnb,
        uint256 newReserveBNB
    );

    event CurveSell(
        bytes32 indexed launchId,
        bytes32 indexed bbqRecipient32,
        uint256 tokensIn,
        uint256 bnbOut,
        uint256 feeBnb,
        uint256 newReserveBNB
    );

    event LaunchGraduated(
        bytes32 indexed launchId,
        address indexed token,
        address indexed dexPool,
        uint256 liquidityBNB,
        uint256 liquidityTokens
    );

    event L1LaunchBridged(bytes32 indexed l1LaunchRef, bytes32 indexed launchId, address indexed token);

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error InvalidLaunchConfig();
    error LaunchNotFound(bytes32 launchId);
    error LaunchAlreadyGraduated(bytes32 launchId);
    error GraduationThresholdNotReached(uint256 raised, uint256 threshold);
    error SlippageExceeded(uint256 expectedMin, uint256 actual);
    error InvalidPQRecipient();
    error InvalidStarkInclusionProof();

    // =========================================================================
    // Core Launchpad Functions (Stage 3)
    // =========================================================================

    /// @notice Creates a new bonding-curve token launch natively on BBQ-L2 with PQ custody binding.
    function createLaunch(LaunchConfig calldata config) external payable returns (bytes32 launchId, address token);

    /// @notice Purchases tokens along the bonding curve, crediting `bbqRecipient32`.
    function buy(bytes32 launchId, uint256 minTokensOut, bytes32 bbqRecipient32)
        external
        payable
        returns (uint256 tokensOut);

    /// @notice Sells tokens back into the bonding curve before graduation, crediting BNB to `bbqRecipient32`.
    function sell(bytes32 launchId, uint256 tokenAmount, uint256 minBnbOut, bytes32 bbqRecipient32)
        external
        returns (uint256 bnbOut);

    /// @notice Graduates a bonding-curve launch to a permanent DEX liquidity pool once `graduationThresholdBNB` is met.
    function graduate(bytes32 launchId) external returns (address dexPool);

    /// @notice Mirrors/migrates a gang.fun BNB Chain L1 launch into BBQ-L2 via a verified STARK state inclusion proof.
    function bridgeLaunchFromL1(
        bytes32 l1LaunchRef,
        LaunchConfig calldata config,
        bytes calldata starkInclusionProof
    ) external returns (bytes32 launchId, address token);

    // =========================================================================
    // Views & Quoting
    // =========================================================================

    function quoteBuy(bytes32 launchId, uint256 bnbIn) external view returns (uint256 tokensOut, uint256 feeBnb);

    function quoteSell(bytes32 launchId, uint256 tokenIn) external view returns (uint256 bnbOut, uint256 feeBnb);

    function getCurveState(bytes32 launchId) external view returns (CurveState memory);
}
