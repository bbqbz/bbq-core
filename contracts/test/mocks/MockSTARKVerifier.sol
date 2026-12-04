// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ISTARKVerifier} from "../../src/l1/BBQBridgeEscrow.sol";

/// @title MockSTARKVerifier
/// @notice Deterministic pure-hash verifier mock for testing BBQBridgeEscrow STARK proof hooks.
///         Verifies that `proofHash == keccak256(abi.encodePacked("BBQ-STARK-BATCH-V1", batchId, prevStateRoot, newStateRoot, proofMetadata))`
///         so invalid or tampered proofs are strictly rejected.
contract MockSTARKVerifier is ISTARKVerifier {
    function computeValidBatchProofHash(
        uint256 batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes calldata proofMetadata
    ) external pure returns (bytes32) {
        return keccak256(abi.encodePacked("BBQ-STARK-BATCH-V1", batchId, prevStateRoot, newStateRoot, proofMetadata));
    }

    function computeValidChallengeProofHash(
        uint256 exitId,
        bytes32 exitLeaf,
        bytes32 stateRoot,
        bytes calldata proofMetadata
    ) external pure returns (bytes32) {
        return keccak256(abi.encodePacked("BBQ-STARK-CHALLENGE-V1", exitId, exitLeaf, stateRoot, proofMetadata));
    }

    function verifyBatchProof(
        uint256 batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 proofHash,
        bytes calldata proofMetadata
    ) external pure override returns (bool) {
        if (proofMetadata.length == 0) return false;
        bytes32 expected =
            keccak256(abi.encodePacked("BBQ-STARK-BATCH-V1", batchId, prevStateRoot, newStateRoot, proofMetadata));
        return proofHash == expected;
    }

    function verifyExitChallenge(
        uint256 exitId,
        bytes32 exitLeaf,
        bytes32 stateRoot,
        bytes32 proofHash,
        bytes calldata proofMetadata
    ) external pure override returns (bool) {
        if (proofMetadata.length == 0) return false;
        bytes32 expected =
            keccak256(abi.encodePacked("BBQ-STARK-CHALLENGE-V1", exitId, exitLeaf, stateRoot, proofMetadata));
        return proofHash == expected;
    }
}
