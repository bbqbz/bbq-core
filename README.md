# BBQ Core

Open-source post-quantum cryptography primitives, Goldilocks FRI-STARK prover/verifier, and BNB Chain L1/L2 smart contract specifications for **BBQ** — a post-quantum asset custody and launch L2 for the BNB Chain Agent ecosystem.

- Website: https://bbq.bz
- Protocol Whitepaper: https://bbq.bz/whitepaper ([PDF](https://bbq.bz/BBQ_Whitepaper_v1.0.pdf))
- Security Contact: `security@bbq.bz`

## Repository Layout

| Directory | Description |
| :--- | :--- |
| `crates/bbq-types` | Shared protocol types: 32-byte Native AA addresses (`bbq0x...`), `AlgId` registry (`BBQ-PQ v1`), 4D Gas structs, transaction & batch primitives (`Chain ID 20481 / 0x5001`) |
| `crates/bbq-crypto` | Real NIST FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA-SHA2-128s`), strong-combiner Hybrid signatures, 24-word BIP-39 + `KMAC256` PQ-HD derivation, `0x010E` Pubkey Registry, and `0x010F` Algorithm Circuit Breaker |
| `crates/bbq-stark` | Pure-Rust, zero-ECC `BBQ-STARK` batch prover and verifier over the Goldilocks prime field ($p = 2^{64} - 2^{32} + 1$) with quadratic extension ($\mathbb{F}_{p^2}$) Fiat-Shamir/OOD/FRI challenges, base-4 algebraic range constraints, and a strict 96-bit verifier security floor |
| `contracts/` | Foundry Solidity specifications for Stage 2 BNB Chain L1 bridge & non-pausable historical-root forced withdrawal (`BBQBridgeEscrow.sol`), Native PQ Account Abstraction (`BBQNativeAccount.sol`), canonical precompile interfaces (`0x0100`–`0x010F`, `IBBQPrecompiles.sol`), and Stage 3 launchpad interface (`IGangLaunchpad.sol`) |

## Verify Locally

### 1. Rust Cryptography & FRI-STARK Suite (`rustc >= 1.77`)

```bash
RUSTFLAGS="-D warnings" cargo test --release --workspace
```

Expected: **33 passed, 0 failed, 0 warnings** (`bbq-types` 3, `bbq-crypto` 7, `bbq-stark` 23), including:
- Real FIPS 204 `ML-DSA-65`, FIPS 205 `SLH-DSA-SHA2-128s`, and Hybrid keygen/sign/verify + bit-flip tamper rejection
- Reserved `FN-DSA-512` (`0x07`) genesis rejection
- $\mathbb{F}_{p^2}$ extension-field FRI-STARK proving & verification + white-box modulo-$p$ wraparound minting rejection + weak-parameter (`< 96`-bit) rejection

### 2. Smart Contracts Suite (Foundry `forge`)

```bash
cd contracts && forge test -vv
```

Expected: **30 passed, 0 failed**, covering:
- BNB & BEP-20 bridge deposits to 32-byte PQ addresses
- Sequential STARK batch root commitments & historical `knownStateRoots` forced withdrawal
- Per-`(account, token)` `exitNonce` multi-asset forced exits during sequencer halts
- Timelocked governance (`exitWindow + 2 days`) for verifier/sequencer rotation
- Native AA algorithm rotation, circuit-breaker freeze/emergency recovery, fail-closed BEP-20 vault thresholds, and guardian lifecycle management

## Scope & Security Notice

- **Stage 1 (`BBQ-PQ v1` & `BBQ-STARK`)**: Real post-quantum signatures, PQ-HD derivation, `0x010E`/`0x010F` registries, and range-checked $\mathbb{F}_{p^2}$ FRI-STARK batch arithmetic proofs are implemented and tested in Rust.
- **Stage 2 Targets**: In-circuit Merkle state-root verification, production on-chain EVM `ISTARKVerifier`, and unified L1/L2 state tree & hash alignment (Keccak-256 / SHA3-256) are specified in `contracts/` and scheduled for Stage 2 prior to mainnet value custody.
- This repository has not yet undergone an independent third-party cryptographic audit. Do not deploy with mainnet funds before audit completion. Report vulnerabilities to `security@bbq.bz`.

## License

MIT — see [LICENSE](./LICENSE).
