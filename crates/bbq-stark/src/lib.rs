//! `bbq-stark` (**BBQ-STARK**): Pure-Rust, zero-ECC, hash-based FRI-STARK batch prover
//! and verifier for BBQ-L2 Track 1 transaction aggregation over the Goldilocks base field
//! `F_p` (`p = 2^64 - 2^32 + 1`) with 128-bit quadratic extension `F_{p^2} = F_p[u]/(u^2 - 7)`
//! Fiat-Shamir challenges, OOD evaluation, FRI folding, and in-circuit base-4 range constraints.

pub mod air;
pub mod field;
pub mod fri;
pub mod merkle;
pub mod poly;
pub mod transcript;

pub use air::{
    BatchPublicInputs, BatchWitness, TxWitness, MAX_BATCH_TXS, MAX_FEE_VALUE_54,
    MAX_RANGE_VALUE_60, MIN_TRACE_LEN, NUM_COMP_CHUNKS, NUM_CONSTRAINTS, NUM_CORE_COLS,
    NUM_TRACE_COLS, TOTAL_RANGE_LIMBS,
};
pub use field::{
    Goldilocks, GoldilocksExt2, COSET_OFFSET, EXT2_NON_RESIDUE, GENERATOR, MODULUS, TWO_ADICITY,
    TWO_ADIC_ROOT_OF_UNITY,
};
pub use fri::{
    estimate_security_bits, FriLayerOpening, FriQueryOpening, StarkBatchProof, VerifyReport,
    EXT_FIELD_BITS, MIN_BLOWUP_FACTOR, MIN_NUM_QUERIES, MIN_SECURITY_BITS,
};
pub use merkle::{MerkleProof, MerkleTree};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Human-readable description of the BBQ-STARK finite field & extension.
pub const FIELD_NAME: &str = "Goldilocks F_p + F_{p^2} (p = 2^64 - 2^32 + 1, u^2 = 7)";

/// Default FRI low-degree extension blowup factor (`>= 8x` PQ soundness).
pub const DEFAULT_BLOWUP_FACTOR: usize = 8;

/// Default number of FRI Merkle-authenticated query openings (`34 * 3 = 102` query bits,
/// bounded by `min(query_bits, F_{p^2} field_bits)`).
pub const DEFAULT_NUM_QUERIES: usize = 34;

/// Errors returned by `bbq-stark` proving, verifying, and serialization.
#[derive(Debug, Error)]
pub enum StarkError {
    #[error("invalid STARK configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid batch witness: {0}")]
    InvalidWitness(String),

    #[error("prover algebraic invariant violated: {0}")]
    ProverInvariant(String),

    #[error("STARK verification failed: {0}")]
    VerificationFailed(String),

    #[error("insufficient STARK security: {actual} bits < minimum {minimum} bits")]
    InsufficientSecurity { actual: u32, minimum: u32 },

    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Configurable FRI-STARK protocol parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkConfig {
    /// Low-degree extension blowup factor (power of two, `4..=32`; default `8`).
    pub blowup_factor: usize,
    /// Number of FRI query openings (`16..=128`; default `34`).
    pub num_queries: usize,
}

impl Default for StarkConfig {
    fn default() -> Self {
        Self {
            blowup_factor: DEFAULT_BLOWUP_FACTOR,
            num_queries: DEFAULT_NUM_QUERIES,
        }
    }
}

impl StarkConfig {
    pub fn validate(&self) -> Result<(), StarkError> {
        if !self.blowup_factor.is_power_of_two() || self.blowup_factor < 4 || self.blowup_factor > 32
        {
            return Err(StarkError::InvalidConfig(format!(
                "blowup_factor must be a power of two in 4..=32 (got {})",
                self.blowup_factor
            )));
        }
        if self.num_queries < 16 || self.num_queries > 128 {
            return Err(StarkError::InvalidConfig(format!(
                "num_queries must be in 16..=128 (got {})",
                self.num_queries
            )));
        }
        Ok(())
    }
}

/// Transparent, hash-based BBQ-STARK prover for BBQ-L2 transaction batches.
pub struct StarkProver;

impl StarkProver {
    /// Prove a BBQ-L2 transaction batch using default BBQ-STARK FRI parameters (`blowup=8, queries=34`).
    pub fn prove_batch(witness: &BatchWitness) -> Result<StarkBatchProof, StarkError> {
        Self::prove_batch_with_config(witness, StarkConfig::default())
    }

    /// Prove a BBQ-L2 transaction batch using custom BBQ-STARK FRI parameters.
    pub fn prove_batch_with_config(
        witness: &BatchWitness,
        config: StarkConfig,
    ) -> Result<StarkBatchProof, StarkError> {
        fri::prove_batch_internal(witness, config)
    }
}

/// Transparent, hash-based BBQ-STARK verifier for BBQ-L2 transaction batches.
pub struct StarkVerifier;

impl StarkVerifier {
    /// Verify a `StarkBatchProof`, returning `Ok(VerifyReport)` if and only if every `F_{p^2}`
    /// OOD AIR constraint check (including base-4 range constraints), Merkle opening, and
    /// `F_{p^2}` FRI folding consistency check succeeds.
    /// Returns `Err(StarkError::VerificationFailed(_))` on any tampered or malformed proof.
    pub fn verify_batch(proof: &StarkBatchProof) -> Result<VerifyReport, StarkError> {
        fri::verify_batch_internal(proof)
    }

    /// Always returns a structured `VerifyReport` (`valid: true` or `valid: false` with the
    /// exact BBQ-STARK cryptographic rejection reason) for audit and verification endpoints.
    pub fn verify_batch_report(proof: &StarkBatchProof) -> VerifyReport {
        let start = std::time::Instant::now();
        match fri::verify_batch_internal(proof) {
            Ok(report) => report,
            Err(err) => VerifyReport {
                valid: false,
                verifier_ms: start.elapsed().as_secs_f64() * 1000.0,
                fri_rounds_checked: proof.fri_rounds,
                fri_queries_checked: proof.num_queries,
                trace_len: proof.trace_len,
                blowup_factor: proof.blowup_factor,
                security_bits_estimate: proof.security_bits_estimate,
                proof_hash: proof.proof_hash,
                public_inputs: proof.public_inputs.clone(),
                reason: err.to_string(),
            },
        }
    }
}

/// Lowercase hex encoder (zero external crate dependency).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};

    fn hash_tag(tag: &str, idx: u64) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(tag.as_bytes());
        h.update(idx.to_le_bytes());
        h.finalize().into()
    }

    fn sample_batch(num_txs: usize) -> BatchWitness {
        let mut txs = Vec::with_capacity(num_txs);
        for i in 0..num_txs {
            let idx = i as u64;
            let sender = hash_tag("sender", idx);
            let recipient = hash_tag("recipient", idx);
            let tx_hash = hash_tag("tx_hash", idx);
            let pk_id = hash_tag("pk_id", idx);
            let sig_digest = hash_tag("pq_sig_mldsa65", idx);
            let amount = 1_000 + idx * 37;
            let fee = 15 + (idx % 7);
            let sender_bal_before = 100_000 + idx * 1_000;
            let recip_bal_before = 5_000 + idx * 500;
            let nonce_before = idx;

            let tx = TxWitness::from_transfer(
                tx_hash,
                sender,
                recipient,
                0x01,
                amount,
                fee,
                sender_bal_before,
                recip_bal_before,
                nonce_before,
                pk_id,
                sig_digest,
            )
            .expect("valid sample transfer");
            txs.push(tx);
        }

        BatchWitness {
            batch_id: 42,
            block_height: 108,
            prev_state_root: hash_tag("prev_state_root", 107),
            new_state_root: hash_tag("new_state_root", 108),
            txs,
        }
    }

    #[test]
    fn test_security_bits_formula_bounded_by_min_query_and_ext2_field() {
        // Standard config (trace_len=128, blowup=8 => N=1024=2^10, queries=34):
        // query_bits = 34 * 3 = 102, ext_field_bits = 128 - (2*10 + 2) = 106 => min = 102
        assert_eq!(estimate_security_bits(128, 8, 34), 102);

        // Max batch size (trace_len=512, blowup=8 => N=4096=2^12, queries=34):
        // query_bits = 102, ext_field_bits = 128 - (2*12 + 2) = 102 => min = 102
        assert_eq!(estimate_security_bits(512, 8, 34), 102);

        // Excessive queries (queries=128, blowup=16 => query_bits=512) MUST be capped by ext_field_bits!
        // N = 128 * 16 = 2048 = 2^11 => ext_field_bits = 128 - 24 = 104
        assert_eq!(estimate_security_bits(128, 16, 128), 104);

        // Few queries (queries=16, blowup=4 => query_bits=32) bounded by query_bits
        assert_eq!(estimate_security_bits(16, 4, 16), 32);
    }

    #[test]
    fn test_prove_and_verify_empty_genesis_batch() {
        let batch = sample_batch(0);
        let proof = StarkProver::prove_batch(&batch).expect("empty genesis batch proves");
        assert_eq!(proof.public_inputs.tx_count, 0);
        assert_eq!(proof.public_inputs.total_fees, 0);
        assert_eq!(proof.trace_len, MIN_TRACE_LEN);

        let report = StarkVerifier::verify_batch(&proof).expect("genesis batch verifies");
        assert!(report.valid);
        assert_eq!(report.fri_rounds_checked, proof.fri_rounds);
        assert_eq!(report.fri_queries_checked, proof.num_queries);
    }

    #[test]
    fn test_prove_and_verify_single_tx_and_self_transfer() {
        let mut batch = sample_batch(1);
        let addr = hash_tag("self_account", 99);
        let self_tx = TxWitness::from_transfer(
            hash_tag("self_tx", 1),
            addr,
            addr,
            0x03,
            500,
            25,
            10_000,
            10_000,
            3,
            hash_tag("pk_self", 1),
            hash_tag("sig_hybrid", 1),
        )
        .expect("self transfer valid");
        batch.txs.push(self_tx);

        let proof = StarkProver::prove_batch(&batch).expect("prove 2-tx batch");
        let report = StarkVerifier::verify_batch(&proof).expect("verify 2-tx batch");
        assert!(report.valid);
        assert_eq!(report.public_inputs.tx_count, 2);

        let bytes = proof.to_bytes();
        let decoded = StarkBatchProof::from_bytes(&bytes).expect("deserialize proof");
        let report2 = StarkVerifier::verify_batch(&decoded).expect("verify deserialized proof");
        assert!(report2.valid);
        assert!(!proof.to_hex().is_empty());
    }

    #[test]
    fn test_prove_and_verify_64_tx_batch_latency() {
        let batch = sample_batch(64);
        let proof = StarkProver::prove_batch(&batch).expect("prove 64-tx batch");
        assert_eq!(proof.trace_len, 128);
        assert_eq!(proof.blowup_factor, 8);
        assert_eq!(proof.fri_rounds, 7);
        assert_eq!(proof.security_bits_estimate, 102);

        let report = StarkVerifier::verify_batch(&proof).expect("verify 64-tx batch");
        assert!(report.valid);
        println!(
            "[64-tx F_{{p^2}} + range-AIR batch] cols={}, constraints={}, trace_len={}, blowup={}x, fri_rounds={}, queries={}, proof_wire_bytes={}, prover_ms={:.2}ms, verifier_ms={:.2}ms, security_bits={}",
            NUM_TRACE_COLS,
            NUM_CONSTRAINTS,
            proof.trace_len,
            proof.blowup_factor,
            proof.fri_rounds,
            proof.num_queries,
            proof.proof_bytes_len,
            proof.prover_ms,
            report.verifier_ms,
            proof.security_bits_estimate
        );
    }

    // =========================================================================
    // ADVERSARIAL NEGATIVE TESTS: tampering & wraparound minting MUST FAIL!
    // =========================================================================

    #[test]
    fn test_reject_tampered_new_state_root_even_with_recomputed_proof_hash() {
        let batch = sample_batch(8);
        let proof = StarkProver::prove_batch(&batch).unwrap();
        assert!(StarkVerifier::verify_batch(&proof).is_ok());

        let mut tampered = proof.clone();
        tampered.public_inputs.new_state_root[0] ^= 0x01;
        assert!(StarkVerifier::verify_batch(&tampered).is_err());

        let mut forged = proof.clone();
        forged.public_inputs.new_state_root[7] ^= 0x80;
        forged.public_inputs.initial_state_acc = air::derive_initial_state_acc(
            &forged.public_inputs.prev_state_root,
            &forged.public_inputs.new_state_root,
        )
        .as_u64();
        forged.proof_hash = forged.compute_proof_hash();
        let report = StarkVerifier::verify_batch_report(&forged);
        assert!(
            !report.valid,
            "tampered new_state_root with recomputed hash MUST fail FRI/OOD verification"
        );
    }

    #[test]
    fn test_reject_tampered_prev_state_root() {
        let batch = sample_batch(5);
        let mut tampered = StarkProver::prove_batch(&batch).unwrap();
        tampered.public_inputs.prev_state_root[31] ^= 0x40;
        tampered.public_inputs.initial_state_acc = air::derive_initial_state_acc(
            &tampered.public_inputs.prev_state_root,
            &tampered.public_inputs.new_state_root,
        )
        .as_u64();
        tampered.proof_hash = tampered.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&tampered).is_err());
    }

    #[test]
    fn test_reject_tampered_pq_witness_root() {
        let batch = sample_batch(6);
        let mut tampered = StarkProver::prove_batch(&batch).unwrap();
        tampered.public_inputs.pq_witness_root[15] ^= 0x04;
        tampered.proof_hash = tampered.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&tampered).is_err());
    }

    #[test]
    fn test_reject_tampered_total_fees_or_tx_count() {
        let batch = sample_batch(6);
        let proof = StarkProver::prove_batch(&batch).unwrap();

        let mut bad_fees = proof.clone();
        bad_fees.public_inputs.total_fees += 1;
        bad_fees.proof_hash = bad_fees.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_fees).is_err());

        let mut bad_cnt = proof.clone();
        bad_cnt.public_inputs.tx_count += 1;
        bad_cnt.proof_hash = bad_cnt.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_cnt).is_err());
    }

    #[test]
    fn test_reject_tampered_balance_conservation_at_prover() {
        let mut batch = sample_batch(4);
        batch.txs[2].recipient_balance_after += 1;
        assert!(StarkProver::prove_batch(&batch).is_err());

        let mut batch2 = sample_batch(4);
        batch2.txs[1].sender_balance_after += 1;
        assert!(StarkProver::prove_batch(&batch2).is_err());
    }

    #[test]
    fn test_reject_tampered_nonce_progression_at_prover() {
        let mut batch = sample_batch(4);
        batch.txs[0].sender_nonce_after += 1;
        assert!(StarkProver::prove_batch(&batch).is_err());

        let mut batch2 = sample_batch(4);
        batch2.txs[0].sender_nonce_after = batch2.txs[0].sender_nonce_before;
        assert!(StarkProver::prove_batch(&batch2).is_err());
    }

    #[test]
    fn test_reject_tampered_trace_opening_and_merkle_path() {
        let batch = sample_batch(8);
        let proof = StarkProver::prove_batch(&batch).unwrap();

        let mut bad_trace = proof.clone();
        bad_trace.query_openings[0].trace_pos[air::COL_AMOUNT] =
            (bad_trace.query_openings[0].trace_pos[air::COL_AMOUNT] + 1) % MODULUS;
        bad_trace.proof_hash = bad_trace.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_trace).is_err());

        let mut bad_merkle = proof.clone();
        bad_merkle.query_openings[0].trace_pos_proof.siblings[0][0] ^= 0xFF;
        bad_merkle.proof_hash = bad_merkle.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_merkle).is_err());

        let mut bad_fri_val = proof.clone();
        bad_fri_val.query_openings[0].fri_layers[0].left[0] =
            (bad_fri_val.query_openings[0].fri_layers[0].left[0] + 1) % MODULUS;
        bad_fri_val.proof_hash = bad_fri_val.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_fri_val).is_err());

        let mut bad_fri_path = proof.clone();
        bad_fri_path.query_openings[0].fri_layers[0]
            .merkle_proof
            .siblings[0][3] ^= 0x20;
        bad_fri_path.proof_hash = bad_fri_path.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_fri_path).is_err());

        let mut bad_const = proof.clone();
        bad_const.fri_final_constant[1] = (bad_const.fri_final_constant[1] + 1) % MODULUS;
        bad_const.proof_hash = bad_const.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_const).is_err());

        let mut bad_ood = proof.clone();
        bad_ood.ood_trace_curr[air::COL_STATE_ACC][0] =
            (bad_ood.ood_trace_curr[air::COL_STATE_ACC][0] + 1) % MODULUS;
        bad_ood.proof_hash = bad_ood.compute_proof_hash();
        assert!(StarkVerifier::verify_batch(&bad_ood).is_err());

        let tampered_helper = proof.with_tampered_state_root();
        assert!(StarkVerifier::verify_batch(&tampered_helper).is_err());
    }

    #[test]
    fn test_cheating_prover_forged_balance_caught_by_ood_and_fri_verifier() {
        let batch = sample_batch(8);
        let mut built = air::build_trace(&batch).unwrap();
        built.columns[air::COL_RECIP_BAL_AFTER][3] += Goldilocks::new(1000);

        let forged_a = fri::prove_forged_trace_for_test(
            &built.columns,
            built.public_inputs.clone(),
            StarkConfig::default(),
            false,
        );
        let err_a = StarkVerifier::verify_batch(&forged_a)
            .expect_err("OOD identity MUST catch forged balance trace");
        assert!(
            err_a.to_string().contains("OOD AIR constraint identity failed"),
            "unexpected error: {err_a}"
        );

        let forged_b = fri::prove_forged_trace_for_test(
            &built.columns,
            built.public_inputs,
            StarkConfig::default(),
            true,
        );
        let err_b = StarkVerifier::verify_batch(&forged_b)
            .expect_err("FRI verifier MUST catch lied OOD evaluation on forged balance trace");
        assert!(
            err_b.to_string().contains("FRI final constant mismatch"),
            "unexpected error: {err_b}"
        );
    }

    #[test]
    fn test_cheating_prover_forged_nonce_caught_by_fri_verifier() {
        let batch = sample_batch(8);
        let mut built = air::build_trace(&batch).unwrap();
        built.columns[air::COL_NONCE_AFTER][2] = built.columns[air::COL_NONCE_BEFORE][2];

        let forged = fri::prove_forged_trace_for_test(
            &built.columns,
            built.public_inputs,
            StarkConfig::default(),
            true,
        );
        let err = StarkVerifier::verify_batch(&forged)
            .expect_err("FRI verifier MUST catch forged nonce trace");
        assert!(
            err.to_string().contains("FRI final constant mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_cheating_prover_modulo_p_wraparound_balance_minting_rejected() {
        // S2.1 ADVERSARIAL REGRESSION TEST:
        // Malicious prover bypasses build_trace integer checks and injects a modulo-p wraparound
        // transfer on row 1: sender_bal_before = 100, amount = 500, fee = 10,
        // sender_bal_after = (100 - 510) mod p = p - 410 (minting ~1.84e19!).
        // Notice: `sb - sa == amount + fee (mod p)` HOLDS identically!
        // Only the in-circuit base-4 algebraic range constraints can defeat this attack.
        let batch = sample_batch(8);
        let mut built = air::build_trace(&batch).unwrap();
        let row = 1usize;

        let sb = Goldilocks::new(100);
        let amount = Goldilocks::new(500);
        let fee = Goldilocks::new(10);
        let sa_wrapped = sb - (amount + fee); // p - 410!
        assert!(sa_wrapped.as_u64() >= MAX_RANGE_VALUE_60);
        assert_eq!(sb - sa_wrapped, amount + fee); // modular conservation holds!

        // Also update recipient_bal_after consistently with amount = 500
        let rb = built.columns[air::COL_RECIP_BAL_BEFORE][row];
        let ra = rb + amount;

        built.columns[air::COL_SENDER_BAL_BEFORE][row] = sb;
        built.columns[air::COL_AMOUNT][row] = amount;
        built.columns[air::COL_FEE][row] = fee;
        built.columns[air::COL_SENDER_BAL_AFTER][row] = sa_wrapped;
        built.columns[air::COL_RECIP_BAL_AFTER][row] = ra;

        // Recompute valid base-4 limbs for amount (500) and fee (10), and recompute running
        // cum_fee + state_acc so EVERY non-range constraint passes 100%!
        let mut v_amt = 500u64;
        for k in 0..air::LIMBS_AMOUNT {
            built.columns[air::LIMB_START_AMOUNT + k][row] = Goldilocks::new(v_amt & 3);
            v_amt >>= 2;
        }
        let mut v_fee = 10u64;
        for k in 0..air::LIMBS_FEE {
            built.columns[air::LIMB_START_FEE + k][row] = Goldilocks::new(v_fee & 3);
            v_fee >>= 2;
        }

        // Recompute cum_fee & state_acc from row 0..trace_len and update public inputs
        let mut cum_fee = Goldilocks::ZERO;
        let mut state_acc = air::derive_initial_state_acc(
            &built.public_inputs.prev_state_root,
            &built.public_inputs.new_state_root,
        );
        for r in 0..built.trace_len {
            built.columns[air::COL_CUM_FEE][r] = cum_fee;
            built.columns[air::COL_STATE_ACC][r] = state_acc;
            if built.columns[air::COL_IS_ACTIVE][r] == Goldilocks::ONE {
                cum_fee += built.columns[air::COL_FEE][r];
                state_acc = air::step_state_acc(
                    state_acc,
                    built.columns[air::COL_TX_COMMIT][r],
                    built.columns[air::COL_SENDER_BAL_AFTER][r],
                    built.columns[air::COL_RECIP_BAL_AFTER][r],
                    built.columns[air::COL_NONCE_AFTER][r],
                    built.columns[air::COL_PQ_WITNESS][r],
                );
            }
        }
        built.public_inputs.total_fees = cum_fee.as_u64();
        built.public_inputs.final_state_acc = state_acc.as_u64();

        // Sub-attack A: Attacker decomposes sa_wrapped mod 2^60 into valid {0..3} limbs
        // (so all quartic limb checks pass, but limb-sum reconstruction fails!).
        let mut cols_a = built.columns.clone();
        let mut rem = sa_wrapped.as_u64();
        for k in 0..air::LIMBS_SENDER_AFTER {
            cols_a[air::LIMB_START_SENDER_AFTER + k][row] = Goldilocks::new(rem & 3);
            rem >>= 2;
        }
        assert_ne!(rem, 0, "sa_wrapped exceeds 60 bits");
        let forged_a = fri::prove_forged_trace_for_test(
            &cols_a,
            built.public_inputs.clone(),
            StarkConfig::default(),
            false,
        );
        assert!(
            StarkVerifier::verify_batch(&forged_a).is_err(),
            "wraparound attack A (truncated 60-bit limbs) MUST be rejected"
        );
        let forged_a_lied = fri::prove_forged_trace_for_test(
            &cols_a,
            built.public_inputs.clone(),
            StarkConfig::default(),
            true,
        );
        assert!(
            StarkVerifier::verify_batch(&forged_a_lied).is_err(),
            "wraparound attack A with lied OOD MUST be rejected by FRI"
        );

        // Sub-attack B: Attacker stuffs `sa_wrapped` into limb[0] (and 0 into limbs[1..])
        // so limb-sum reconstruction PASSES, but quartic limb constraint `l(l-1)(l-2)(l-3)=0` FAILS!
        let mut cols_b = built.columns.clone();
        cols_b[air::LIMB_START_SENDER_AFTER][row] = sa_wrapped;
        for k in 1..air::LIMBS_SENDER_AFTER {
            cols_b[air::LIMB_START_SENDER_AFTER + k][row] = Goldilocks::ZERO;
        }
        let forged_b = fri::prove_forged_trace_for_test(
            &cols_b,
            built.public_inputs.clone(),
            StarkConfig::default(),
            false,
        );
        assert!(
            StarkVerifier::verify_batch(&forged_b).is_err(),
            "wraparound attack B (out-of-range limb) MUST be rejected"
        );
        let forged_b_lied = fri::prove_forged_trace_for_test(
            &cols_b,
            built.public_inputs,
            StarkConfig::default(),
            true,
        );
        assert!(
            StarkVerifier::verify_batch(&forged_b_lied).is_err(),
            "wraparound attack B with lied OOD MUST be rejected by FRI"
        );
    }

    #[test]
    fn test_reject_weak_prover_parameters_insufficient_security() {
        // N1 ADVERSARIAL REGRESSION TEST:
        // Mathematically valid proof generated with weak prover-chosen parameters
        // (blowup=4, queries=16 => 32-bit security) MUST be rejected by StarkVerifier!
        let batch = sample_batch(4);
        let weak_cfg = StarkConfig {
            blowup_factor: 4,
            num_queries: 16,
        };
        let mut weak_proof = StarkProver::prove_batch_with_config(&batch, weak_cfg)
            .expect("weak config still constructs a structurally valid proof");
        assert_eq!(weak_proof.security_bits_estimate, 32);

        match StarkVerifier::verify_batch(&weak_proof) {
            Err(StarkError::InsufficientSecurity { actual, minimum }) => {
                assert_eq!(actual, 32);
                assert_eq!(minimum, MIN_SECURITY_BITS);
            }
            other => panic!("expected InsufficientSecurity(32 < 96), got {other:?}"),
        }

        // Spoofing proof.security_bits_estimate MUST NOT bypass the verifier's recomputed floor
        weak_proof.security_bits_estimate = 128;
        assert!(matches!(
            StarkVerifier::verify_batch(&weak_proof),
            Err(StarkError::InsufficientSecurity {
                actual: 32,
                minimum: MIN_SECURITY_BITS
            })
        ));

        // Low blowup (blowup=4 < 8 even with queries=48 => 96 query bits) MUST be rejected
        let low_blowup = StarkProver::prove_batch_with_config(
            &batch,
            StarkConfig {
                blowup_factor: 4,
                num_queries: 48,
            },
        )
        .unwrap();
        assert!(matches!(
            StarkVerifier::verify_batch(&low_blowup),
            Err(StarkError::InsufficientSecurity { .. })
        ));

        // Low query count (queries=24 < 32 even with blowup=16 => 96 query bits) MUST be rejected
        let low_queries = StarkProver::prove_batch_with_config(
            &batch,
            StarkConfig {
                blowup_factor: 16,
                num_queries: 24,
            },
        )
        .unwrap();
        assert!(matches!(
            StarkVerifier::verify_batch(&low_queries),
            Err(StarkError::InsufficientSecurity { .. })
        ));

        // Minimum compliant config (blowup=8, queries=32 => 96 bits) and default (102 bits) PASS
        let min_ok = StarkProver::prove_batch_with_config(
            &batch,
            StarkConfig {
                blowup_factor: MIN_BLOWUP_FACTOR,
                num_queries: MIN_NUM_QUERIES,
            },
        )
        .unwrap();
        let report = StarkVerifier::verify_batch(&min_ok).expect("96-bit floor proof verifies");
        assert!(report.valid);
        assert_eq!(report.security_bits_estimate, 96);
    }
}
