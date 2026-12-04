//! Protocol System Registries:
//! - `0x010E PQ_PUBKEY_REGISTRY` (`PubkeyRegistry`): deduplicates large PQ public keys (1,952 B -> 32 B `pk_id` or 0 B `REF_BY_ACCOUNT`).
//! - `0x010F AlgorithmRegistry` (`AlgorithmRegistry`): 5-state crypto-agility lifecycle + 1-block cryptographic Proof-of-Breakage circuit breaker.

use crate::error::CryptoError;
use crate::hash::{compute_canary_challenge_msg, compute_pk_id, sha3_256_parts};
use crate::pq_sig::{ensure_genesis_active, verify_signature, PqKeypair};
use bbq_types::constants::{CHAIN_ID, DA_GAS_PER_BYTE, ONE_BBQ};
use bbq_types::{
    Address32, AlgId, AlgLifecycleState, CanaryStatus, Hash32, PqPublicKey, PqSignature,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Result of registering a PQ public key in `0x010E PQ_PUBKEY_REGISTRY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubkeyRegistration {
    pub pk_id: Hash32,
    pub alg_id: AlgId,
    pub pk_bytes: usize,
    pub already_registered: bool,
    /// Bytes saved per tx using `REF_BY_ACCOUNT` (full pubkey omitted).
    pub bytes_saved_ref_by_account: usize,
    /// Bytes saved per tx using `REF_BY_HASH32` (32-byte `pk_id` instead of full pubkey).
    pub bytes_saved_ref_by_hash32: usize,
    /// DA Gas saved per Track 2 tx using `REF_BY_ACCOUNT`.
    pub da_gas_saved_per_tx: u64,
}

/// In-memory state of `0x010E PQ_PUBKEY_REGISTRY`.
#[derive(Debug, Default, Clone)]
pub struct PubkeyRegistry {
    entries: HashMap<Hash32, PqPublicKey>,
}

impl PubkeyRegistry {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Validate and register a PQ public key, returning its 32-byte `pk_id` and savings stats.
    pub fn register(&mut self, pk: PqPublicKey) -> Result<PubkeyRegistration, CryptoError> {
        ensure_genesis_active(pk.alg_id)?;
        let expected = pk.alg_id.pk_len();
        if pk.bytes.len() != expected {
            return Err(CryptoError::InvalidPublicKeyLength {
                alg_id: pk.alg_id,
                expected,
                actual: pk.bytes.len(),
            });
        }
        let pk_id = compute_pk_id(pk.alg_id, &pk.bytes);
        let pk_bytes = pk.bytes.len();
        let already_registered = self.entries.contains_key(&pk_id);
        if !already_registered {
            self.entries.insert(pk_id, pk);
        }
        let bytes_saved_ref_by_account = pk_bytes;
        let bytes_saved_ref_by_hash32 = pk_bytes.saturating_sub(32);
        let da_gas_saved_per_tx = (bytes_saved_ref_by_account as u64) * DA_GAS_PER_BYTE;

        Ok(PubkeyRegistration {
            pk_id,
            alg_id: self.entries.get(&pk_id).unwrap().alg_id,
            pk_bytes,
            already_registered,
            bytes_saved_ref_by_account,
            bytes_saved_ref_by_hash32,
            da_gas_saved_per_tx,
        })
    }

    pub fn get(&self, pk_id: &Hash32) -> Option<&PqPublicKey> {
        self.entries.get(pk_id)
    }

    pub fn contains(&self, pk_id: &Hash32) -> bool {
        self.entries.contains_key(pk_id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone)]
struct RegistryEntry {
    status: CanaryStatus,
    canary_pk: Option<PqPublicKey>,
}

/// In-memory state of `0x010F AlgorithmRegistry` with genesis circuit-breaker challenge keys.
#[derive(Debug, Clone)]
pub struct AlgorithmRegistry {
    chain_id: u64,
    entries: HashMap<AlgId, RegistryEntry>,
}

impl AlgorithmRegistry {
    /// Initialize genesis `0x010F AlgorithmRegistry` with deterministic circuit-breaker public keys
    /// (secret keys are discarded immediately after derivation in production; here we derive
    /// deterministic genesis challenge pubkeys so every node shares identical `canary_pk_id`).
    pub fn genesis(chain_id: u64) -> Self {
        let mut entries = HashMap::new();

        for alg_id in AlgId::all_genesis() {
            let (canary_pk, canary_pk_id, bounty_pool_bbq, notes) = match alg_id {
                AlgId::MlDsa65 => {
                    let seed = sha3_256_parts(&[b"BBQ-GENESIS-BREAKER-MLDSA65", &chain_id.to_be_bytes()]).0;
                    let mut seed64 = [0u8; 64];
                    seed64[..32].copy_from_slice(&seed);
                    let kp = PqKeypair::from_seed(alg_id, &seed64).expect("ML-DSA-65 breaker keygen");
                    (
                        Some(kp.public_key),
                        kp.pk_id,
                        5_000_000 * ONE_BBQ, // 5M BBQ Security Bounty
                        "Active default daily signer (NIST FIPS 204 Category 3). 1-block cryptographic circuit-breaker armed.".to_string(),
                    )
                }
                AlgId::SlhDsaSha2_128s => {
                    let seed = sha3_256_parts(&[b"BBQ-GENESIS-BREAKER-SLHDSA128S", &chain_id.to_be_bytes()]).0;
                    let mut seed64 = [0u8; 64];
                    seed64[..32].copy_from_slice(&seed);
                    let kp = PqKeypair::from_seed(alg_id, &seed64).expect("SLH-DSA breaker keygen");
                    (
                        Some(kp.public_key),
                        kp.pk_id,
                        10_000_000 * ONE_BBQ, // 10M BBQ Security Bounty
                        "Active pure-hash vault & ultimate recovery fallback (NIST FIPS 205). Zero algebraic assumptions.".to_string(),
                    )
                }
                AlgId::HybridMlDsa65SlhDsa128s => {
                    let seed = sha3_256_parts(&[b"BBQ-GENESIS-BREAKER-HYBRID", &chain_id.to_be_bytes()]).0;
                    let mut seed64 = [0u8; 64];
                    seed64[..32].copy_from_slice(&seed);
                    let kp = PqKeypair::from_seed(alg_id, &seed64).expect("Hybrid breaker keygen");
                    (
                        Some(kp.public_key),
                        kp.pk_id,
                        15_000_000 * ONE_BBQ, // 15M BBQ Security Bounty
                        "Active orthogonal dual-assumption vault signer (ML-DSA-65 + SLH-DSA-SHA2-128s).".to_string(),
                    )
                }
                AlgId::FnDsa512Reserved => {
                    let reserved_id = sha3_256_parts(&[b"BBQ-RESERVED-FNDSA512-SLOT"]);
                    (
                        None,
                        reserved_id,
                        0,
                        "PROPOSED / ISOLATED at genesis: pending FIPS 206 finalization & constant-time non-float implementations.".to_string(),
                    )
                }
            };

            let status = CanaryStatus {
                alg_id,
                alg_id_hex: alg_id.hex_id().to_string(),
                state: alg_id.default_genesis_state(),
                canary_pk_id,
                bounty_pool_bbq,
                circuit_breaker_triggered: false,
                triggered_at_block: None,
                fallback_recovery_alg: AlgId::SlhDsaSha2_128s,
                notes,
            };

            entries.insert(alg_id, RegistryEntry { status, canary_pk });
        }

        Self { chain_id, entries }
    }

    pub fn is_active(&self, alg_id: AlgId) -> bool {
        self.state(alg_id).allows_direct_spend()
    }

    pub fn state(&self, alg_id: AlgId) -> AlgLifecycleState {
        self.entries
            .get(&alg_id)
            .map(|e| e.status.state)
            .unwrap_or(AlgLifecycleState::Revoked)
    }

    pub fn ensure_spendable(&self, alg_id: AlgId) -> Result<(), CryptoError> {
        ensure_genesis_active(alg_id)?;
        let st = self.state(alg_id);
        if st.allows_direct_spend() {
            Ok(())
        } else {
            Err(CryptoError::AlgorithmFrozenOrInactive { alg_id, state: st })
        }
    }

    pub fn status(&self, alg_id: AlgId) -> Option<CanaryStatus> {
        self.entries.get(&alg_id).map(|e| e.status.clone())
    }

    pub fn canary_public_key(&self, alg_id: AlgId) -> Option<&PqPublicKey> {
        self.entries.get(&alg_id).and_then(|e| e.canary_pk.as_ref())
    }

    pub fn list_statuses(&self) -> Vec<CanaryStatus> {
        AlgId::all_genesis()
            .iter()
            .filter_map(|alg| self.status(*alg))
            .collect()
    }

    /// Cryptographic Proof-of-Breakage (`submitBreakageProof`):
    ///
    /// Verifies `forged_sig` against the genesis circuit-breaker public key on
    /// `M_breaker = SHA3-256("BBQ-BREAKER-V1" || chain_id || alg_id || payout_addr)`.
    /// If cryptographically valid, IMMEDIATELY transitions `alg_id` to `FreezeDirectSpend`
    /// in 1 block without waiting for governance (preserving dormant assets for SLH-DSA / BBQ-STARK recovery).
    pub fn submit_canary_forgery(
        &mut self,
        alg_id: AlgId,
        payout_addr: &Address32,
        forged_sig: &PqSignature,
        current_block: u64,
    ) -> Result<bool, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let challenge = compute_canary_challenge_msg(self.chain_id, alg_id, payout_addr);
        let entry = self
            .entries
            .get_mut(&alg_id)
            .ok_or(CryptoError::VerificationFailed { alg_id })?;
        let canary_pk = entry
            .canary_pk
            .as_ref()
            .ok_or(CryptoError::VerificationFailed { alg_id })?;

        match verify_signature(canary_pk, challenge.as_bytes(), forged_sig) {
            Ok(_) => {
                entry.status.state = AlgLifecycleState::FreezeDirectSpend;
                entry.status.circuit_breaker_triggered = true;
                entry.status.triggered_at_block = Some(current_block);
                entry.status.notes = format!(
                    "CIRCUIT BREAKER TRIGGERED at block #{current_block}: valid breakage proof verified; direct spends frozen, SLH-DSA & BBQ-STARK dormant recovery unlocked."
                );
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    /// Testnet drill helper: simulate emergency freeze (`FREEZE_DIRECT_SPEND`) for a crypto-agility drill.
    pub fn simulate_drill_freeze(
        &mut self,
        alg_id: AlgId,
        current_block: u64,
    ) -> Result<CanaryStatus, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let entry = self
            .entries
            .get_mut(&alg_id)
            .ok_or(CryptoError::VerificationFailed { alg_id })?;
        entry.status.state = AlgLifecycleState::FreezeDirectSpend;
        entry.status.circuit_breaker_triggered = true;
        entry.status.triggered_at_block = Some(current_block);
        entry.status.notes = format!(
            "TESTNET DRILL: {} transitioned to FREEZE_DIRECT_SPEND at block #{current_block}; direct spend halted, SLH-DSA-SHA2-128s recovery & STARK seed migration remain open.",
            alg_id.name()
        );
        Ok(entry.status.clone())
    }

    /// Testnet drill helper: restore algorithm back to `ACTIVE` after a drill.
    pub fn restore_drill(&mut self, alg_id: AlgId) -> Result<CanaryStatus, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let entry = self
            .entries
            .get_mut(&alg_id)
            .ok_or(CryptoError::VerificationFailed { alg_id })?;
        entry.status.state = AlgLifecycleState::Active;
        entry.status.circuit_breaker_triggered = false;
        entry.status.triggered_at_block = None;
        entry.status.notes = format!("{} restored to ACTIVE after testnet drill.", alg_id.name());
        Ok(entry.status.clone())
    }
}

impl Default for AlgorithmRegistry {
    fn default() -> Self {
        Self::genesis(CHAIN_ID)
    }
}
