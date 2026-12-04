# BBQ Smart Contracts (BNB Chain L1 & BBQ-L2)

Foundry Solidity (`^0.8.24`) **Stage 2 contract specifications** for **BBQ** — an independent post-quantum asset launch & custody L2 on BNB Chain. The BBQ token deploys and launches on partner launchpad `gang.fun` on BNB Chain L1, after which holders can migrate BBQ tokens, BNB, and BEP-20 assets into BBQ-L2 with trustless L1 forced withdrawals at any time.

> **Stage 1 vs. Stage 2 Scope & Cross-Layer Alignment Note**:
> - `BBQBridgeEscrow.sol` (BNB Chain L1) and `BBQNativeAccount.sol` (BBQ-L2 PQ-EVM) are the **Stage 2** smart contract specifications and are verified standalone via Foundry unit tests.
> - **Cross-Layer Hash & State Tree Codec**: Stage 1 `bbq-node` computes flat SHA3-256 state snapshots and SHA3-256 recovery commitments, whereas EVM contracts use native Keccak-256 sorted-pair Merkle proofs (`BBQBridgeEscrow`) and Keccak-256 recovery commitments (`BBQNativeAccount`). Stage 2 unifies L1/L2 state tree commitments and hash codecs across Rust and Solidity with shared cross-language test vectors.
> - **Production Verifier**: `test/mocks/MockSTARKVerifier.sol` is strictly a deterministic unit-test harness. The production on-chain EVM `BBQ-STARK` verifier implementing `ISTARKVerifier` lands in Stage 2.

## Unified BBQ-L2 Specification (`BBQ-PQ v1` & `BBQ-STARK`)

All layers of BBQ (Solidity contracts, Rust `bbq-node` / `bbq-types`, and BBQ Whitepaper) share one canonical precompile address map and one canonical `AlgID` table:

### Precompile & System Contract Addresses (`0x0100` – `0x010F`)

| Address | Constant | Interface | Capability |
| :---: | :--- | :--- | :--- |
| `0x0100` | `ML_DSA_65_VERIFY` | `IMLDSA65Verify` | FIPS 204 ML-DSA-65 verification (PK 1,952 B / Sig 3,309 B) |
| `0x0101` | `ML_DSA_44_87_VERIFY` | — | FIPS 204 ML-DSA-44 / ML-DSA-87 verification |
| `0x0102` | `SLH_DSA_128S_VERIFY` | `ISLHDSA128sVerify` | FIPS 205 SLH-DSA-SHA2-128s verification (PK 32 B / Sig 7,856 B) |
| `0x0103` | `SLH_DSA_192S_VERIFY` | `ISLHDSA192sVerify` | FIPS 205 SLH-DSA-SHA2-192s verification (PK 48 B / Sig 16,224 B) |
| `0x0104` | `FN_DSA_512_VERIFY` | — | FN-DSA-512 verification (reserved / isolated at genesis) |
| `0x0106` | `STARK_VERIFY` | `ISTARKVerify` | BBQ-STARK transparent FRI-STARK verifier |
| `0x0107` | `PQ_HYBRID_VERIFY` | `IPQHybridVerify` | Strong-combiner ML-DSA-65 + SLH-DSA-128s dual-sig verifier |
| `0x010E` | `PQ_PUBKEY_REGISTRY` | `IPQPubkeyRegistry` | Global 32-byte `pk_id` public key registry |
| `0x010F` | `ALGORITHM_REGISTRY` | `IAlgorithmRegistry` | Crypto-agility algorithm registry & 1-block automatic circuit breaker |

### Canonical `BBQ-PQ v1` Algorithm Identifiers (`BBQAlgIds`)

| `AlgID` | Constant | Algorithm | Public Key / Signature | Genesis State |
| :---: | :--- | :--- | :---: | :---: |
| `0x0001` | `ML_DSA_65` | NIST FIPS 204 ML-DSA-65 (Category 3) | 1,952 B / 3,309 B | `ACTIVE` |
| `0x0002` | `SLH_DSA_SHA2_128S` | NIST FIPS 205 SLH-DSA-SHA2-128s (Category 1) | 32 B / 7,856 B | `ACTIVE` |
| `0x0003` | `HYBRID_MLDSA65_SLH128S` | Hybrid ML-DSA-65 + SLH-DSA-SHA2-128s | 1,984 B / 11,165 B | `ACTIVE` |
| `0x0004` | `SLH_DSA_SHA2_192S` | NIST FIPS 205 SLH-DSA-SHA2-192s (Category 3) | 48 B / 16,224 B | `ACTIVE` |
| `0x0007` | `FN_DSA_512` | FN-DSA-512 | 897 B / 666 B | `PROPOSED` (Reserved) |

## Architecture & Contracts

### BBQ-L2 (PQ-EVM Execution Layer — Stage 2 Spec)
- [`src/l2/IBBQPrecompiles.sol`](src/l2/IBBQPrecompiles.sol): Unified `BBQPrecompileAddresses` (`0x0100`–`0x010F`), `BBQAlgIds`, five-state `AlgorithmState` lifecycle, `ISTARKVerify`, `IPQPubkeyRegistry`, and `IAlgorithmRegistry` (`submitBreakageProof`, `commitBreakage`, `revealBreakage`, `breakerChallengeDigest` with domain tags `"BBQ-BREAKER-V1"` / `"BBQ-BREAKER-FIXED-V1"`).
- [`src/l2/BBQNativeAccount.sol`](src/l2/BBQNativeAccount.sol): Post-quantum Native AA smart account with:
  - Immutable 32-byte canonical PQ account ID (`accountId32`) preserved across key/algorithm rotations
  - Crypto-Agility (`rotateAlgorithm`) validated against `0x010F` and `0x010E`
  - 1-block automatic circuit-breaker enforcement (immediately blocks direct execution and normal rotation when `FREEZE_DIRECT_SPEND` triggers)
  - Tier-2 vault thresholds enforced on **both** native value (`vaultThreshold`) **and** BEP-20 `transfer`/`approve`/`transferFrom`/`increaseAllowance`/`permit` calldata payloads (`tokenVaultThresholds[token]` with fail-closed enforcement on unrecognized selectors against vault-protected targets; guardian quorum always enforced when `guardianThreshold > 0`, including on Hybrid `0x0003` accounts)
  - Dynamic guardian lifecycle management (`addGuardian`, `removeGuardian`, `setGuardianThreshold`) guarded by primary PQ key + guardian quorum co-approval, plus `revokeGuardianApproval(bytes32 opHash)`
  - Tier-3 commit-only SLH-DSA cold recovery key + M-of-N guardian recovery (bypasses challenge delay & strips primary key veto immediately if primary algorithm is frozen)
  - Monotonic `nonce` & `recoveryNonce` replay protection, deadline checks, CEI + reentrancy guard.
- [`src/l2/IGangLaunchpad.sol`](src/l2/IGangLaunchpad.sol): Stage 3 native bonding-curve launchpad & BBQ-STARK L1-to-L2 migration interface on BBQ-L2.

### BNB Chain L1 (Stage 2 Bridge & Forced Withdrawal Spec)
- [`src/l1/BBQBridgeEscrow.sol`](src/l1/BBQBridgeEscrow.sol):
  - `depositBNB(bytes32 bbqRecipient32)` and `depositToken(address token, uint256 amount, bytes32 bbqRecipient32)` (balance-delta SafeERC20 accounting, rejects bare BNB transfers)
  - `commitStarkBatch(uint256 batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 proofHash, bytes calldata proofMetadata)` with pluggable zero-ECC `ISTARKVerifier` hook and strict sequential `batchId` + `prevStateRoot == latestStateRoot` continuity
  - **Censorship-Resistant L1 Forced Withdrawal Channel**: `requestForcedExit(stateRoot, token, amount, bbqAccount32, exitNonce, merkleProof)` + `finalizeForcedExit(exitId)` after `exitWindow` (`MAINNET_EXIT_WINDOW = 7 days`; configurable `[1h, 30d]` on testnet):
    - Verifies against **any** historical or latest `knownStateRoots[stateRoot]` (`stateRootBatchId[stateRoot] >= nextMinExitBatchId[bbqAccount32][token]`) so a fast-producing sequencer cannot invalidate user proofs
    - Tracks per-`(account, token)` `exitNonces[bbqAccount32][token]` bound into domain-separated Merkle leaves and marks `usedExitLeaves[leaf]` + increments `exitNonces[bbqAccount32][token]` **only on finalization** — enabling multi-asset forced exits from the same halted root, repeat exits of the same amount, and safe post-challenge re-exits
    - Remains permanently open even if sequencer halts or deposits are paused; strict CEI + reentrancy guard
  - **Timelocked Governance (`delay = exitWindow + 2 days`)**: `scheduleStarkVerifier`/`executeStarkVerifier`/`cancelStarkVerifier` and `scheduleSequencer`/`executeSequencer`/`cancelSequencer` guarantee users always have more than one full `exitWindow` to exit before any verifier or sequencer change takes effect.

## Build & Test

Zero external git submodules required (works offline with cached `solc 0.8.24`):

```bash
cd contracts
forge test -vv
```
