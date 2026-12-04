//! BBQ-STARK DEEP-ALI + FRI (Fast Reed-Solomon Interactive Oracle Proof of Proximity)
//! prover and verifier over Goldilocks `F_p` traces with 128-bit quadratic extension
//! `F_{p^2} = F_p[u] / (u^2 - 7)` Fiat-Shamir challenges, OOD evaluation, and FRI folding.

use crate::air::{
    build_trace, derive_initial_pq_acc, derive_initial_state_acc,
    eval_composition_quotient_base_point, eval_composition_quotient_ext2, BatchPublicInputs,
    BatchWitness, MAX_BATCH_TXS, MIN_TRACE_LEN, NUM_COMP_CHUNKS, NUM_CONSTRAINTS, NUM_TRACE_COLS,
};
use crate::field::{Goldilocks, GoldilocksExt2, COSET_OFFSET, MODULUS};
use crate::merkle::{MerkleProof, MerkleTree};
use crate::poly::{
    coset_domain_points, coset_lde, eval_base_poly_at_ext2, eval_ext2_poly,
    evaluate_ext2_on_coset, interpolate_ext2_from_coset,
};
use crate::transcript::Transcript;
use crate::{StarkConfig, StarkError, FIELD_NAME};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::time::Instant;

/// Bit-length of the quadratic extension field `|F_{p^2}| = (2^64 - 2^32 + 1)^2 ≈ 2^128`.
pub const EXT_FIELD_BITS: u32 = 128;

/// Verifier-enforced minimum conjectured security level in bits (prevents weak-parameter downgrade).
pub const MIN_SECURITY_BITS: u32 = 96;

/// Verifier-enforced minimum FRI low-degree extension blowup factor.
pub const MIN_BLOWUP_FACTOR: usize = 8;

/// Verifier-enforced minimum number of Merkle-authenticated FRI query openings.
pub const MIN_NUM_QUERIES: usize = 32;

/// Single FRI layer `F_{p^2}` sibling-pair opening and SHA3-256 Merkle proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriLayerOpening {
    pub left: [u64; 2],
    pub right: [u64; 2],
    pub merkle_proof: MerkleProof,
}

/// Complete query opening across base-field trace LDE, `F_{p^2}` composition LDE,
/// and all intermediate `F_{p^2}` FRI layers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriQueryOpening {
    pub query_index: usize,
    pub trace_pos: Vec<u64>,
    pub trace_pos_proof: MerkleProof,
    pub trace_neg: Vec<u64>,
    pub trace_neg_proof: MerkleProof,
    pub comp_pos: Vec<[u64; 2]>,
    pub comp_pos_proof: MerkleProof,
    pub comp_neg: Vec<[u64; 2]>,
    pub comp_neg_proof: MerkleProof,
    pub fri_layers: Vec<FriLayerOpening>,
}

/// Complete, self-contained, serializable BBQ-STARK batch proof.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StarkBatchProof {
    pub field_name: String,
    pub public_inputs: BatchPublicInputs,
    pub trace_len: usize,
    pub blowup_factor: usize,
    pub num_queries: usize,
    pub fri_rounds: usize,
    pub trace_merkle_root: [u8; 32],
    pub comp_merkle_root: [u8; 32],
    pub fri_layer_roots: Vec<[u8; 32]>,
    pub ood_trace_curr: Vec<[u64; 2]>,
    pub ood_trace_next: Vec<[u64; 2]>,
    pub ood_comp: Vec<[u64; 2]>,
    pub fri_final_constant: [u64; 2],
    pub query_openings: Vec<FriQueryOpening>,
    pub prover_ms: f64,
    pub proof_bytes_len: usize,
    pub proof_hash: [u8; 32],
    pub security_bits_estimate: u32,
}

impl StarkBatchProof {
    /// Compute canonical SHA3-256 digest over all cryptographically binding proof fields.
    pub fn compute_proof_hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"BBQ_STARK_PROOF_HASH_EXT2_V2");
        h.update(self.public_inputs.batch_id.to_le_bytes());
        h.update(self.public_inputs.block_height.to_le_bytes());
        h.update(self.public_inputs.tx_count.to_le_bytes());
        h.update(self.public_inputs.prev_state_root);
        h.update(self.public_inputs.new_state_root);
        h.update(self.public_inputs.pq_witness_root);
        h.update(self.public_inputs.total_fees.to_le_bytes());
        h.update(self.public_inputs.initial_state_acc.to_le_bytes());
        h.update(self.public_inputs.final_state_acc.to_le_bytes());
        h.update(self.public_inputs.final_pq_acc.to_le_bytes());
        h.update((self.trace_len as u64).to_le_bytes());
        h.update((self.blowup_factor as u64).to_le_bytes());
        h.update((self.num_queries as u64).to_le_bytes());
        h.update((self.fri_rounds as u64).to_le_bytes());
        h.update(self.trace_merkle_root);
        h.update(self.comp_merkle_root);
        for r in &self.fri_layer_roots {
            h.update(r);
        }
        for &[a, b] in &self.ood_trace_curr {
            h.update(a.to_le_bytes());
            h.update(b.to_le_bytes());
        }
        for &[a, b] in &self.ood_trace_next {
            h.update(a.to_le_bytes());
            h.update(b.to_le_bytes());
        }
        for &[a, b] in &self.ood_comp {
            h.update(a.to_le_bytes());
            h.update(b.to_le_bytes());
        }
        h.update(self.fri_final_constant[0].to_le_bytes());
        h.update(self.fri_final_constant[1].to_le_bytes());
        for q in &self.query_openings {
            h.update((q.query_index as u64).to_le_bytes());
            for &v in &q.trace_pos {
                h.update(v.to_le_bytes());
            }
            for &v in &q.trace_neg {
                h.update(v.to_le_bytes());
            }
            for &[a, b] in &q.comp_pos {
                h.update(a.to_le_bytes());
                h.update(b.to_le_bytes());
            }
            for &[a, b] in &q.comp_neg {
                h.update(a.to_le_bytes());
                h.update(b.to_le_bytes());
            }
            for fl in &q.fri_layers {
                h.update(fl.left[0].to_le_bytes());
                h.update(fl.left[1].to_le_bytes());
                h.update(fl.right[0].to_le_bytes());
                h.update(fl.right[1].to_le_bytes());
            }
        }
        h.finalize().into()
    }

    /// Serialize this proof into compact JSON bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Serialize this proof to lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        crate::hex_encode(&self.to_bytes())
    }

    /// Deserialize a proof from JSON bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StarkError> {
        serde_json::from_slice(bytes)
            .map_err(|e| StarkError::Serialization(format!("invalid proof JSON: {e}")))
    }

    /// Estimate compact binary wire size (without JSON encoding overhead) for reporting.
    pub fn compact_wire_bytes(&self) -> usize {
        let mut size = 0usize;
        // Public inputs + metadata + roots + F_{p^2} OOD values + final constant
        size += 3 * 32 + 5 * 8 + 4 + 4 * 8;
        size += (2 + self.fri_layer_roots.len()) * 32;
        size += (self.ood_trace_curr.len() + self.ood_trace_next.len() + self.ood_comp.len() + 1) * 16;
        for q in &self.query_openings {
            size += 4;
            size += (q.trace_pos.len() + q.trace_neg.len()) * 8;
            size += (q.comp_pos.len() + q.comp_neg.len()) * 16;
            size += (q.trace_pos_proof.siblings.len()
                + q.trace_neg_proof.siblings.len()
                + q.comp_pos_proof.siblings.len()
                + q.comp_neg_proof.siblings.len())
                * 32;
            for fl in &q.fri_layers {
                size += 32 + fl.merkle_proof.siblings.len() * 32;
            }
        }
        size
    }

    /// Return a cloned copy of this proof with a mutated `new_state_root` (and recomputed
    /// `initial_state_acc` and `proof_hash`) for negative BBQ-STARK cryptographic verification checks.
    pub fn with_tampered_state_root(&self) -> Self {
        let mut tampered = self.clone();
        tampered.public_inputs.new_state_root[0] ^= 0x01;
        tampered.public_inputs.initial_state_acc = derive_initial_state_acc(
            &tampered.public_inputs.prev_state_root,
            &tampered.public_inputs.new_state_root,
        )
        .as_u64();
        tampered.proof_hash = tampered.compute_proof_hash();
        tampered
    }
}

/// Structured verification result returned by `StarkVerifier`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub valid: bool,
    pub verifier_ms: f64,
    pub fri_rounds_checked: usize,
    pub fri_queries_checked: usize,
    pub trace_len: usize,
    pub blowup_factor: usize,
    pub security_bits_estimate: u32,
    pub proof_hash: [u8; 32],
    pub public_inputs: BatchPublicInputs,
    pub reason: String,
}

fn absorb_public_inputs(transcript: &mut Transcript, pi: &BatchPublicInputs) {
    transcript.absorb_u64(b"PI_BATCH_ID", pi.batch_id);
    transcript.absorb_u64(b"PI_BLOCK_HEIGHT", pi.block_height);
    transcript.absorb_u64(b"PI_TX_COUNT", pi.tx_count as u64);
    transcript.absorb_digest(b"PI_PREV_STATE_ROOT", &pi.prev_state_root);
    transcript.absorb_digest(b"PI_NEW_STATE_ROOT", &pi.new_state_root);
    transcript.absorb_digest(b"PI_PQ_WITNESS_ROOT", &pi.pq_witness_root);
    transcript.absorb_u64(b"PI_TOTAL_FEES", pi.total_fees);
    transcript.absorb_u64(b"PI_INITIAL_STATE_ACC", pi.initial_state_acc);
    transcript.absorb_u64(b"PI_FINAL_STATE_ACC", pi.final_state_acc);
    transcript.absorb_u64(b"PI_FINAL_PQ_ACC", pi.final_pq_acc);
}

/// Conservative conjectured security-bit estimator for DEEP-FRI over `F_{p^2}` (`|F_{p^2}| ≈ 2^128`).
///
/// Computes `min(query_soundness_bits, ext_field_soundness_bits)`:
/// - `query_soundness_bits = num_queries * log2(blowup_factor)` (conjectured proximity-gap query bound)
/// - `ext_field_soundness_bits = 128 - (2 * log2(lde_size) + 2)` (conservative quadratic-extension
///   FRI commit-phase + OOD Schwartz-Zippel + batching soundness bound, where `lde_size = trace_len * blowup`).
#[inline]
pub fn estimate_security_bits(trace_len: usize, blowup_factor: usize, num_queries: usize) -> u32 {
    let bits_per_query = blowup_factor.trailing_zeros();
    let query_soundness_bits = (num_queries as u32).saturating_mul(bits_per_query);

    let lde_size = trace_len.saturating_mul(blowup_factor).max(1);
    let lde_log2 = lde_size.trailing_zeros();
    // Conservative commit-phase + OOD + batching loss: 2 * log2(N) + 2 bits over |F_{p^2}| ≈ 2^128
    let ext_field_soundness_bits = EXT_FIELD_BITS.saturating_sub(2u32.saturating_mul(lde_log2) + 2);

    query_soundness_bits.min(ext_field_soundness_bits)
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn eval_deep_point(
    x: Goldilocks,
    z: GoldilocksExt2,
    z_next: GoldilocksExt2,
    trace_row: &[Goldilocks],
    comp_row: &[GoldilocksExt2],
    ood_trace_curr: &[GoldilocksExt2],
    ood_trace_next: &[GoldilocksExt2],
    ood_comp: &[GoldilocksExt2],
    gammas: &[GoldilocksExt2],
) -> Option<GoldilocksExt2> {
    let x_ext = GoldilocksExt2::from_base(x);
    let inv_x_z = (x_ext - z).inv()?;
    let inv_x_z_next = (x_ext - z_next).inv()?;

    let mut num_z = GoldilocksExt2::ZERO;
    let mut num_z_next = GoldilocksExt2::ZERO;

    for j in 0..NUM_TRACE_COLS {
        let t = GoldilocksExt2::from_base(trace_row[j]);
        num_z += gammas[j] * (t - ood_trace_curr[j]);
        num_z_next += gammas[NUM_TRACE_COLS + j] * (t - ood_trace_next[j]);
    }
    for k in 0..NUM_COMP_CHUNKS {
        num_z += gammas[2 * NUM_TRACE_COLS + k] * (comp_row[k] - ood_comp[k]);
    }

    Some(num_z * inv_x_z + num_z_next * inv_x_z_next)
}

#[inline]
fn fri_fold_pair(
    f_pos: GoldilocksExt2,
    f_neg: GoldilocksExt2,
    x_pos: Goldilocks,
    beta: GoldilocksExt2,
    two_inv: Goldilocks,
) -> Option<GoldilocksExt2> {
    let x_inv = x_pos.inv()?;
    let f_even = (f_pos + f_neg).mul_base(two_inv);
    let f_odd = (f_pos - f_neg).mul_base(two_inv * x_inv);
    Some(f_even + beta * f_odd)
}

/// Generate a real BBQ-STARK DEEP-FRI batch proof over `F_p` traces with `F_{p^2}` challenges & FRI.
pub fn prove_batch_internal(
    witness: &BatchWitness,
    config: StarkConfig,
) -> Result<StarkBatchProof, StarkError> {
    config.validate()?;
    let start = Instant::now();

    // 1. Validate witness & construct execution trace (with base-4 range-check limb columns)
    let built = build_trace(witness)?;
    let n = built.trace_len;
    let blowup = config.blowup_factor;
    let lde_size = n * blowup;
    let num_queries = config.num_queries;
    let fri_rounds = n.trailing_zeros() as usize;

    let pi = built.public_inputs;
    let q_init = derive_initial_pq_acc(pi.batch_id, pi.block_height, &pi.pq_witness_root);
    let s_init = derive_initial_state_acc(&pi.prev_state_root, &pi.new_state_root);

    // 2. Compute base-field trace polynomial coefficients and LDE evaluations on COSET_OFFSET * H_lde
    let mut trace_coeffs: Vec<Vec<Goldilocks>> = Vec::with_capacity(NUM_TRACE_COLS);
    let mut trace_lde_cols: Vec<Vec<Goldilocks>> = Vec::with_capacity(NUM_TRACE_COLS);
    for col in &built.columns {
        let (coeffs, lde) = coset_lde(col, blowup);
        trace_coeffs.push(coeffs);
        trace_lde_cols.push(lde);
    }

    let mut trace_lde_rows: Vec<Vec<Goldilocks>> =
        vec![vec![Goldilocks::ZERO; NUM_TRACE_COLS]; lde_size];
    for (c, col_lde) in trace_lde_cols.iter().enumerate() {
        for (i, &val) in col_lde.iter().enumerate() {
            trace_lde_rows[i][c] = val;
        }
    }

    let trace_tree = MerkleTree::from_field_rows(&trace_lde_rows);
    let trace_merkle_root = trace_tree.root();

    // 3. Initialize Fiat-Shamir transcript & squeeze F_{p^2} AIR constraint weights
    let mut transcript = Transcript::new(n, blowup, num_queries);
    absorb_public_inputs(&mut transcript, &pi);
    transcript.absorb_digest(b"TRACE_ROOT", &trace_merkle_root);
    let alphas = transcript.squeeze_ext2s(b"AIR_ALPHAS", NUM_CONSTRAINTS);

    // 4. Evaluate F_{p^2} AIR composition quotient H(x) on LDE coset
    let omega_trace = Goldilocks::primitive_root_of_unity(n.trailing_zeros());
    let omega_last = omega_trace.inv().expect("omega_trace is non-zero");
    let domain_pts = coset_domain_points(lde_size, COSET_OFFSET);

    let mut zh_vals = Vec::with_capacity(lde_size);
    let mut z_start_vals = Vec::with_capacity(lde_size);
    let mut z_end_vals = Vec::with_capacity(lde_size);
    for &x in &domain_pts {
        zh_vals.push(x.pow(n as u64) - Goldilocks::ONE);
        z_start_vals.push(x - Goldilocks::ONE);
        z_end_vals.push(x - omega_last);
    }
    let inv_zh = Goldilocks::batch_inv(&zh_vals)
        .ok_or_else(|| StarkError::ProverInvariant("Z_H vanished on coset domain".into()))?;
    let inv_z_start = Goldilocks::batch_inv(&z_start_vals)
        .ok_or_else(|| StarkError::ProverInvariant("x - 1 vanished on coset domain".into()))?;
    let inv_z_end = Goldilocks::batch_inv(&z_end_vals).ok_or_else(|| {
        StarkError::ProverInvariant("x - omega_last vanished on coset domain".into())
    })?;

    let mut h_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let next_i = (i + blowup) % lde_size;
        let inv_z_trans = z_end_vals[i] * inv_zh[i];
        let val = eval_composition_quotient_base_point(
            &trace_lde_rows[i],
            &trace_lde_rows[next_i],
            &pi,
            q_init,
            s_init,
            &alphas,
            inv_zh[i],
            inv_z_trans,
            inv_z_start[i],
            inv_z_end[i],
        );
        h_evals.push(val);
    }

    // Interpolate H(X) in F_{p^2}[X] and verify exact degree < NUM_COMP_CHUNKS * n
    let h_coeffs = interpolate_ext2_from_coset(&h_evals, COSET_OFFSET);
    let max_comp_deg = NUM_COMP_CHUNKS * n;
    for (idx, &c) in h_coeffs[max_comp_deg..].iter().enumerate() {
        if !c.is_zero() {
            return Err(StarkError::ProverInvariant(format!(
                "AIR composition quotient exceeded degree bound at coeff {}: {:?}",
                max_comp_deg + idx,
                c
            )));
        }
    }

    // Split H(X) = H_0(X) + X^n H_1(X) + X^{2n} H_2(X) and commit chunks in F_{p^2} on LDE coset
    let mut comp_coeffs: Vec<Vec<GoldilocksExt2>> = Vec::with_capacity(NUM_COMP_CHUNKS);
    let mut comp_lde_cols: Vec<Vec<GoldilocksExt2>> = Vec::with_capacity(NUM_COMP_CHUNKS);
    for k in 0..NUM_COMP_CHUNKS {
        let chunk = h_coeffs[k * n..(k + 1) * n].to_vec();
        let lde = evaluate_ext2_on_coset(&chunk, lde_size, COSET_OFFSET);
        comp_coeffs.push(chunk);
        comp_lde_cols.push(lde);
    }

    let mut comp_lde_rows: Vec<Vec<GoldilocksExt2>> =
        vec![vec![GoldilocksExt2::ZERO; NUM_COMP_CHUNKS]; lde_size];
    for (k, col_lde) in comp_lde_cols.iter().enumerate() {
        for (i, &val) in col_lde.iter().enumerate() {
            comp_lde_rows[i][k] = val;
        }
    }

    let comp_tree = MerkleTree::from_ext2_rows(&comp_lde_rows);
    let comp_merkle_root = comp_tree.root();
    transcript.absorb_digest(b"COMP_ROOT", &comp_merkle_root);

    // 5. Out-of-domain (OOD) sampling in F_{p^2} \ F_p & DEEP quotient evaluation
    let z = transcript.squeeze_ood_ext2(b"OOD_Z");
    let z_next = z.mul_base(omega_trace);

    let ood_trace_curr: Vec<GoldilocksExt2> = trace_coeffs
        .iter()
        .map(|c| eval_base_poly_at_ext2(c, z))
        .collect();
    let ood_trace_next: Vec<GoldilocksExt2> = trace_coeffs
        .iter()
        .map(|c| eval_base_poly_at_ext2(c, z_next))
        .collect();
    let ood_comp: Vec<GoldilocksExt2> = comp_coeffs
        .iter()
        .map(|c| eval_ext2_poly(c, z))
        .collect();

    transcript.absorb_ext2s(b"OOD_TRACE_CURR", &ood_trace_curr);
    transcript.absorb_ext2s(b"OOD_TRACE_NEXT", &ood_trace_next);
    transcript.absorb_ext2s(b"OOD_COMP", &ood_comp);

    let gammas = transcript.squeeze_ext2s(b"DEEP_GAMMAS", 2 * NUM_TRACE_COLS + NUM_COMP_CHUNKS);

    // Compute f^(0) in F_{p^2} on LDE coset using batch inversions for (x - z) and (x - z_next)
    let x_minus_z: Vec<GoldilocksExt2> = domain_pts
        .iter()
        .map(|&x| GoldilocksExt2::from_base(x) - z)
        .collect();
    let x_minus_z_next: Vec<GoldilocksExt2> = domain_pts
        .iter()
        .map(|&x| GoldilocksExt2::from_base(x) - z_next)
        .collect();
    let inv_x_z = GoldilocksExt2::batch_inv(&x_minus_z)
        .ok_or_else(|| StarkError::ProverInvariant("z collided with LDE domain".into()))?;
    let inv_x_z_next = GoldilocksExt2::batch_inv(&x_minus_z_next)
        .ok_or_else(|| StarkError::ProverInvariant("omega*z collided with LDE domain".into()))?;

    let mut cur_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut num_z = GoldilocksExt2::ZERO;
        let mut num_z_next = GoldilocksExt2::ZERO;
        for j in 0..NUM_TRACE_COLS {
            let t = GoldilocksExt2::from_base(trace_lde_rows[i][j]);
            num_z += gammas[j] * (t - ood_trace_curr[j]);
            num_z_next += gammas[NUM_TRACE_COLS + j] * (t - ood_trace_next[j]);
        }
        for k in 0..NUM_COMP_CHUNKS {
            num_z += gammas[2 * NUM_TRACE_COLS + k] * (comp_lde_rows[i][k] - ood_comp[k]);
        }
        cur_evals.push(num_z * inv_x_z[i] + num_z_next * inv_x_z_next[i]);
    }

    // 6. FRI commit & folding phase over F_{p^2} (R = log2(n) rounds until degree < 1 constant)
    let two_inv = Goldilocks::TWO.inv().expect("2 is invertible");
    let mut cur_offset = COSET_OFFSET;
    let mut cur_size = lde_size;

    let mut fri_layer_trees: Vec<MerkleTree> = Vec::with_capacity(fri_rounds.saturating_sub(1));
    let mut fri_layer_roots: Vec<[u8; 32]> = Vec::with_capacity(fri_rounds.saturating_sub(1));
    let mut fri_layer_pairs: Vec<Vec<(GoldilocksExt2, GoldilocksExt2)>> =
        Vec::with_capacity(fri_rounds.saturating_sub(1));

    for r in 0..fri_rounds {
        let half = cur_size / 2;
        if r >= 1 {
            let mut pairs = Vec::with_capacity(half);
            for i in 0..half {
                pairs.push((cur_evals[i], cur_evals[i + half]));
            }
            let tree = MerkleTree::from_ext2_pairs(&pairs);
            let root = tree.root();
            transcript.absorb_digest(b"FRI_LAYER_ROOT", &root);
            fri_layer_trees.push(tree);
            fri_layer_roots.push(root);
            fri_layer_pairs.push(pairs);
        }

        let beta = transcript.squeeze_ext2(b"FRI_BETA");
        let omega_r = Goldilocks::primitive_root_of_unity(cur_size.trailing_zeros());
        let inv_omega_r = omega_r.inv().expect("root of unity invertible");
        let mut x_inv = cur_offset.inv().expect("coset offset invertible");

        let mut next_evals = Vec::with_capacity(half);
        for i in 0..half {
            let f_pos = cur_evals[i];
            let f_neg = cur_evals[i + half];
            let f_even = (f_pos + f_neg).mul_base(two_inv);
            let f_odd = (f_pos - f_neg).mul_base(two_inv * x_inv);
            next_evals.push(f_even + beta * f_odd);
            x_inv *= inv_omega_r;
        }

        cur_evals = next_evals;
        cur_offset = cur_offset.square();
        cur_size = half;
    }

    // Final polynomial has degree < 1 => must be constant across all `blowup` remaining points
    let fri_final_constant = cur_evals[0];
    for (idx, &v) in cur_evals.iter().enumerate() {
        if v != fri_final_constant {
            return Err(StarkError::ProverInvariant(format!(
                "FRI final layer not constant at idx {idx}: {:?} != {:?}",
                v, fri_final_constant
            )));
        }
    }
    transcript.absorb_ext2(b"FRI_FINAL_CONST", fri_final_constant);

    // 7. FRI query phase
    let query_indices =
        transcript.squeeze_query_indices(b"FRI_QUERIES", num_queries, lde_size / 2);
    let mut query_openings = Vec::with_capacity(num_queries);

    for q in query_indices {
        let pos_idx = q;
        let neg_idx = q + lde_size / 2;

        let trace_pos = trace_lde_rows[pos_idx].iter().map(|e| e.as_u64()).collect();
        let trace_neg = trace_lde_rows[neg_idx].iter().map(|e| e.as_u64()).collect();
        let comp_pos = comp_lde_rows[pos_idx]
            .iter()
            .map(|e| e.to_u64_pair())
            .collect();
        let comp_neg = comp_lde_rows[neg_idx]
            .iter()
            .map(|e| e.to_u64_pair())
            .collect();

        let trace_pos_proof = trace_tree.open(pos_idx);
        let trace_neg_proof = trace_tree.open(neg_idx);
        let comp_pos_proof = comp_tree.open(pos_idx);
        let comp_neg_proof = comp_tree.open(neg_idx);

        let mut fri_layers = Vec::with_capacity(fri_layer_trees.len());
        let mut cur_j = q;
        let mut layer_domain_size = lde_size / 2;

        for (layer_idx, tree) in fri_layer_trees.iter().enumerate() {
            let half = layer_domain_size / 2;
            let pair_idx = cur_j % half;
            let (left, right) = fri_layer_pairs[layer_idx][pair_idx];
            fri_layers.push(FriLayerOpening {
                left: left.to_u64_pair(),
                right: right.to_u64_pair(),
                merkle_proof: tree.open(pair_idx),
            });
            cur_j = pair_idx;
            layer_domain_size = half;
        }

        query_openings.push(FriQueryOpening {
            query_index: q,
            trace_pos,
            trace_pos_proof,
            trace_neg,
            trace_neg_proof,
            comp_pos,
            comp_pos_proof,
            comp_neg,
            comp_neg_proof,
            fri_layers,
        });
    }

    let prover_ms = start.elapsed().as_secs_f64() * 1000.0;
    let security_bits_estimate = estimate_security_bits(n, blowup, num_queries);

    let mut proof = StarkBatchProof {
        field_name: FIELD_NAME.to_string(),
        public_inputs: pi,
        trace_len: n,
        blowup_factor: blowup,
        num_queries,
        fri_rounds,
        trace_merkle_root,
        comp_merkle_root,
        fri_layer_roots,
        ood_trace_curr: ood_trace_curr.iter().map(|e| e.to_u64_pair()).collect(),
        ood_trace_next: ood_trace_next.iter().map(|e| e.to_u64_pair()).collect(),
        ood_comp: ood_comp.iter().map(|e| e.to_u64_pair()).collect(),
        fri_final_constant: fri_final_constant.to_u64_pair(),
        query_openings,
        prover_ms,
        proof_bytes_len: 0,
        proof_hash: [0u8; 32],
        security_bits_estimate,
    };

    proof.proof_hash = proof.compute_proof_hash();
    proof.proof_bytes_len = proof.compact_wire_bytes();

    Ok(proof)
}

fn parse_canonical_base_vec(
    raw: &[u64],
    expected_len: usize,
    label: &str,
) -> Result<Vec<Goldilocks>, StarkError> {
    if raw.len() != expected_len {
        return Err(StarkError::VerificationFailed(format!(
            "{label} length mismatch: expected {expected_len}, got {}",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(expected_len);
    for &v in raw {
        let fe = Goldilocks::from_canonical_u64(v).ok_or_else(|| {
            StarkError::VerificationFailed(format!(
                "{label} contains non-canonical base field element {v} >= {MODULUS}"
            ))
        })?;
        out.push(fe);
    }
    Ok(out)
}

fn parse_canonical_ext2_vec(
    raw: &[[u64; 2]],
    expected_len: usize,
    label: &str,
) -> Result<Vec<GoldilocksExt2>, StarkError> {
    if raw.len() != expected_len {
        return Err(StarkError::VerificationFailed(format!(
            "{label} length mismatch: expected {expected_len}, got {}",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(expected_len);
    for &pair in raw {
        let fe = GoldilocksExt2::from_canonical_pair(pair).ok_or_else(|| {
            StarkError::VerificationFailed(format!(
                "{label} contains non-canonical F_{{p^2}} element {:?}",
                pair
            ))
        })?;
        out.push(fe);
    }
    Ok(out)
}

/// Cryptographically verify a BBQ-STARK `StarkBatchProof` over `F_{p^2}`
/// (OOD AIR identity including base-4 range constraints + Merkle openings + FRI folding).
pub fn verify_batch_internal(proof: &StarkBatchProof) -> Result<VerifyReport, StarkError> {
    let start = Instant::now();

    // 1. Structural & parameter sanity checks
    let n = proof.trace_len;
    let blowup = proof.blowup_factor;
    let num_queries = proof.num_queries;

    if !n.is_power_of_two() || n < MIN_TRACE_LEN || n > (MAX_BATCH_TXS + 1).next_power_of_two() {
        return Err(StarkError::VerificationFailed(format!(
            "invalid trace_len {n}"
        )));
    }
    if !blowup.is_power_of_two() || blowup < 4 || blowup > 32 {
        return Err(StarkError::VerificationFailed(format!(
            "invalid blowup_factor {blowup} (must be power of two in 4..=32)"
        )));
    }
    if num_queries < 16 || num_queries > 128 {
        return Err(StarkError::VerificationFailed(format!(
            "invalid num_queries {num_queries} (must be in 16..=128)"
        )));
    }

    // Enforce strict verifier-side minimum security floor (never trust prover-chosen weak params
    // or prover-reported `security_bits_estimate`).
    let recomputed_security_bits = estimate_security_bits(n, blowup, num_queries);
    if blowup < MIN_BLOWUP_FACTOR
        || num_queries < MIN_NUM_QUERIES
        || recomputed_security_bits < MIN_SECURITY_BITS
    {
        return Err(StarkError::InsufficientSecurity {
            actual: recomputed_security_bits,
            minimum: MIN_SECURITY_BITS,
        });
    }
    let expected_fri_rounds = n.trailing_zeros() as usize;
    if proof.fri_rounds != expected_fri_rounds {
        return Err(StarkError::VerificationFailed(format!(
            "fri_rounds mismatch: expected {expected_fri_rounds}, got {}",
            proof.fri_rounds
        )));
    }
    if proof.fri_layer_roots.len() != expected_fri_rounds.saturating_sub(1) {
        return Err(StarkError::VerificationFailed(format!(
            "fri_layer_roots len mismatch: expected {}, got {}",
            expected_fri_rounds.saturating_sub(1),
            proof.fri_layer_roots.len()
        )));
    }
    if proof.query_openings.len() != num_queries {
        return Err(StarkError::VerificationFailed(format!(
            "query_openings len mismatch: expected {num_queries}, got {}",
            proof.query_openings.len()
        )));
    }

    let pi = &proof.public_inputs;
    if (pi.tx_count as usize) >= n {
        return Err(StarkError::VerificationFailed(format!(
            "tx_count {} >= trace_len {n}",
            pi.tx_count
        )));
    }
    if pi.total_fees >= MODULUS || pi.final_state_acc >= MODULUS || pi.final_pq_acc >= MODULUS {
        return Err(StarkError::VerificationFailed(
            "public input field exceeds Goldilocks modulus".into(),
        ));
    }

    // Verify algebraic initial state accumulator matches the 256-bit state roots
    let q_init = derive_initial_pq_acc(pi.batch_id, pi.block_height, &pi.pq_witness_root);
    let s_init = derive_initial_state_acc(&pi.prev_state_root, &pi.new_state_root);
    if pi.initial_state_acc != s_init.as_u64() {
        return Err(StarkError::VerificationFailed(
            "initial_state_acc does not match (prev_state_root, new_state_root) commitment".into(),
        ));
    }

    let ood_trace_curr =
        parse_canonical_ext2_vec(&proof.ood_trace_curr, NUM_TRACE_COLS, "ood_trace_curr")?;
    let ood_trace_next =
        parse_canonical_ext2_vec(&proof.ood_trace_next, NUM_TRACE_COLS, "ood_trace_next")?;
    let ood_comp = parse_canonical_ext2_vec(&proof.ood_comp, NUM_COMP_CHUNKS, "ood_comp")?;
    let fri_final_constant = GoldilocksExt2::from_canonical_pair(proof.fri_final_constant)
        .ok_or_else(|| {
            StarkError::VerificationFailed("non-canonical F_{p^2} fri_final_constant".into())
        })?;

    let lde_size = n * blowup;

    // 2. Replay Fiat-Shamir transcript identically to prover over F_{p^2}
    let mut transcript = Transcript::new(n, blowup, num_queries);
    absorb_public_inputs(&mut transcript, pi);
    transcript.absorb_digest(b"TRACE_ROOT", &proof.trace_merkle_root);
    let alphas = transcript.squeeze_ext2s(b"AIR_ALPHAS", NUM_CONSTRAINTS);

    transcript.absorb_digest(b"COMP_ROOT", &proof.comp_merkle_root);
    let z = transcript.squeeze_ood_ext2(b"OOD_Z");
    let omega_trace = Goldilocks::primitive_root_of_unity(n.trailing_zeros());
    let omega_last = omega_trace.inv().expect("omega_trace non-zero");
    let z_next = z.mul_base(omega_trace);

    // 3. Verify DEEP-ALI out-of-domain AIR constraint identity at z in F_{p^2}
    let z_n = z.pow(n as u64);
    let inv_zh = (z_n - GoldilocksExt2::ONE)
        .inv()
        .ok_or_else(|| StarkError::VerificationFailed("OOD z lies in trace domain".into()))?;
    let inv_z_start = (z - GoldilocksExt2::ONE)
        .inv()
        .ok_or_else(|| StarkError::VerificationFailed("OOD z == 1".into()))?;
    let z_minus_end = z - GoldilocksExt2::from_base(omega_last);
    let inv_z_end = z_minus_end
        .inv()
        .ok_or_else(|| StarkError::VerificationFailed("OOD z == omega_last".into()))?;
    let inv_z_trans = z_minus_end * inv_zh;

    let expected_h_z = eval_composition_quotient_ext2(
        &ood_trace_curr,
        &ood_trace_next,
        pi,
        q_init,
        s_init,
        &alphas,
        inv_zh,
        inv_z_trans,
        inv_z_start,
        inv_z_end,
    );

    let claimed_h_z = ood_comp[0] + z_n * ood_comp[1] + z_n.square() * ood_comp[2];
    if expected_h_z != claimed_h_z {
        return Err(StarkError::VerificationFailed(format!(
            "OOD AIR constraint identity failed at z in F_{{p^2}}: expected {:?}, got {:?}",
            expected_h_z, claimed_h_z
        )));
    }

    transcript.absorb_ext2s(b"OOD_TRACE_CURR", &ood_trace_curr);
    transcript.absorb_ext2s(b"OOD_TRACE_NEXT", &ood_trace_next);
    transcript.absorb_ext2s(b"OOD_COMP", &ood_comp);
    let gammas = transcript.squeeze_ext2s(b"DEEP_GAMMAS", 2 * NUM_TRACE_COLS + NUM_COMP_CHUNKS);

    // 4. Replay FRI commit rounds to recover F_{p^2} folding challenges beta_0 .. beta_{R-1}
    let mut betas = Vec::with_capacity(expected_fri_rounds);
    for r in 0..expected_fri_rounds {
        if r >= 1 {
            transcript.absorb_digest(b"FRI_LAYER_ROOT", &proof.fri_layer_roots[r - 1]);
        }
        betas.push(transcript.squeeze_ext2(b"FRI_BETA"));
    }
    transcript.absorb_ext2(b"FRI_FINAL_CONST", fri_final_constant);

    // 5. Derive expected query indices and verify every query's Merkle paths + F_{p^2} FRI folding chain
    let expected_queries =
        transcript.squeeze_query_indices(b"FRI_QUERIES", num_queries, lde_size / 2);

    let two_inv = Goldilocks::TWO.inv().expect("2 is invertible");
    let omega_lde = Goldilocks::primitive_root_of_unity(lde_size.trailing_zeros());

    for (qi, (&expected_q, opening)) in expected_queries
        .iter()
        .zip(proof.query_openings.iter())
        .enumerate()
    {
        if opening.query_index != expected_q {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] index mismatch: expected {expected_q}, got {}",
                opening.query_index
            )));
        }
        if opening.fri_layers.len() != proof.fri_layer_roots.len() {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] fri_layers len mismatch"
            )));
        }

        let pos_idx = expected_q;
        let neg_idx = expected_q + lde_size / 2;

        let trace_pos = parse_canonical_base_vec(&opening.trace_pos, NUM_TRACE_COLS, "trace_pos")?;
        let trace_neg = parse_canonical_base_vec(&opening.trace_neg, NUM_TRACE_COLS, "trace_neg")?;
        let comp_pos = parse_canonical_ext2_vec(&opening.comp_pos, NUM_COMP_CHUNKS, "comp_pos")?;
        let comp_neg = parse_canonical_ext2_vec(&opening.comp_neg, NUM_COMP_CHUNKS, "comp_neg")?;

        // Authenticate all 4 Layer-0 Merkle paths
        if !MerkleTree::verify_field_row(
            &proof.trace_merkle_root,
            lde_size,
            pos_idx,
            &trace_pos,
            &opening.trace_pos_proof,
        ) {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] trace_pos Merkle path invalid"
            )));
        }
        if !MerkleTree::verify_field_row(
            &proof.trace_merkle_root,
            lde_size,
            neg_idx,
            &trace_neg,
            &opening.trace_neg_proof,
        ) {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] trace_neg Merkle path invalid"
            )));
        }
        if !MerkleTree::verify_ext2_row(
            &proof.comp_merkle_root,
            lde_size,
            pos_idx,
            &comp_pos,
            &opening.comp_pos_proof,
        ) {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] comp_pos Merkle path invalid"
            )));
        }
        if !MerkleTree::verify_ext2_row(
            &proof.comp_merkle_root,
            lde_size,
            neg_idx,
            &comp_neg,
            &opening.comp_neg_proof,
        ) {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] comp_neg Merkle path invalid"
            )));
        }

        // Reconstruct F_{p^2} DEEP quotient evaluations at x_pos and x_neg = -x_pos
        let x_pos_0 = COSET_OFFSET * omega_lde.pow(pos_idx as u64);
        let x_neg_0 = -x_pos_0;

        let f0_pos = eval_deep_point(
            x_pos_0,
            z,
            z_next,
            &trace_pos,
            &comp_pos,
            &ood_trace_curr,
            &ood_trace_next,
            &ood_comp,
            &gammas,
        )
        .ok_or_else(|| StarkError::VerificationFailed("DEEP denominator zero at x_pos".into()))?;

        let f0_neg = eval_deep_point(
            x_neg_0,
            z,
            z_next,
            &trace_neg,
            &comp_neg,
            &ood_trace_curr,
            &ood_trace_next,
            &ood_comp,
            &gammas,
        )
        .ok_or_else(|| StarkError::VerificationFailed("DEEP denominator zero at x_neg".into()))?;

        // Fold round 0 in F_{p^2}
        let mut folded = fri_fold_pair(f0_pos, f0_neg, x_pos_0, betas[0], two_inv)
            .ok_or_else(|| StarkError::VerificationFailed("FRI fold division by zero".into()))?;

        // Fold rounds 1 .. expected_fri_rounds - 1 in F_{p^2}
        let mut cur_j = pos_idx;
        let mut cur_offset = COSET_OFFSET.square();
        let mut cur_omega = omega_lde.square();
        let mut cur_domain_size = lde_size / 2;

        for (layer_idx, layer_open) in opening.fri_layers.iter().enumerate() {
            let half = cur_domain_size / 2;
            let pair_idx = cur_j % half;
            let left = GoldilocksExt2::from_canonical_pair(layer_open.left).ok_or_else(|| {
                StarkError::VerificationFailed(format!(
                    "query[{qi}] layer[{layer_idx}] non-canonical F_{{p^2}} left"
                ))
            })?;
            let right = GoldilocksExt2::from_canonical_pair(layer_open.right).ok_or_else(|| {
                StarkError::VerificationFailed(format!(
                    "query[{qi}] layer[{layer_idx}] non-canonical F_{{p^2}} right"
                ))
            })?;

            if !MerkleTree::verify_ext2_pair(
                &proof.fri_layer_roots[layer_idx],
                half,
                pair_idx,
                (left, right),
                &layer_open.merkle_proof,
            ) {
                return Err(StarkError::VerificationFailed(format!(
                    "query[{qi}] FRI layer[{layer_idx}] Merkle path invalid"
                )));
            }

            let expected_elem = if cur_j < half { left } else { right };
            if folded != expected_elem {
                return Err(StarkError::VerificationFailed(format!(
                    "query[{qi}] FRI folding mismatch at layer {}: folded {:?} != committed {:?}",
                    layer_idx + 1,
                    folded,
                    expected_elem
                )));
            }

            let x_pos = cur_offset * cur_omega.pow(pair_idx as u64);
            folded = fri_fold_pair(left, right, x_pos, betas[layer_idx + 1], two_inv)
                .ok_or_else(|| {
                    StarkError::VerificationFailed("FRI fold division by zero".into())
                })?;

            cur_j = pair_idx;
            cur_offset = cur_offset.square();
            cur_omega = cur_omega.square();
            cur_domain_size = half;
        }

        // Final folded value must equal the committed F_{p^2} constant polynomial
        if folded != fri_final_constant {
            return Err(StarkError::VerificationFailed(format!(
                "query[{qi}] FRI final constant mismatch: folded {:?} != {:?}",
                folded, fri_final_constant
            )));
        }
    }

    // 6. Verify canonical proof_hash matches content (checked AFTER cryptographic checks)
    let recomputed_hash = proof.compute_proof_hash();
    if proof.proof_hash != recomputed_hash {
        return Err(StarkError::VerificationFailed(
            "proof_hash does not match canonical proof digest".into(),
        ));
    }

    let verifier_ms = start.elapsed().as_secs_f64() * 1000.0;
    let security_bits_estimate = estimate_security_bits(n, blowup, num_queries);

    Ok(VerifyReport {
        valid: true,
        verifier_ms,
        fri_rounds_checked: expected_fri_rounds,
        fri_queries_checked: num_queries,
        trace_len: n,
        blowup_factor: blowup,
        security_bits_estimate,
        proof_hash: recomputed_hash,
        public_inputs: pi.clone(),
        reason: format!(
            "VALID: BBQ-STARK Goldilocks F_p + F_{{p^2}} DEEP-FRI proof verified ({expected_fri_rounds} FRI rounds, {num_queries} Merkle-authenticated queries, {blowup}x blowup, ~{security_bits_estimate}-bit PQ soundness)"
        ),
    })
}

/// Test-only helper simulating a cheating prover that bypasses witness checks and
/// forces proof generation on an invalid trace (truncating the over-degree quotient)
/// to prove the verifier's `F_{p^2}` DEEP-ALI + FRI math independently catches forged
/// traces (including modulo-`p` wraparound balance minting).
#[cfg(test)]
pub(crate) fn prove_forged_trace_for_test(
    columns: &[Vec<Goldilocks>],
    pi: BatchPublicInputs,
    config: StarkConfig,
    forge_ood_comp: bool,
) -> StarkBatchProof {
    let n = columns[0].len();
    let blowup = config.blowup_factor;
    let lde_size = n * blowup;
    let num_queries = config.num_queries;
    let fri_rounds = n.trailing_zeros() as usize;

    let q_init = derive_initial_pq_acc(pi.batch_id, pi.block_height, &pi.pq_witness_root);
    let s_init = derive_initial_state_acc(&pi.prev_state_root, &pi.new_state_root);

    let mut trace_coeffs = Vec::with_capacity(NUM_TRACE_COLS);
    let mut trace_lde_cols = Vec::with_capacity(NUM_TRACE_COLS);
    for col in columns {
        let (coeffs, lde) = coset_lde(col, blowup);
        trace_coeffs.push(coeffs);
        trace_lde_cols.push(lde);
    }
    let mut trace_lde_rows = vec![vec![Goldilocks::ZERO; NUM_TRACE_COLS]; lde_size];
    for (c, col_lde) in trace_lde_cols.iter().enumerate() {
        for (i, &val) in col_lde.iter().enumerate() {
            trace_lde_rows[i][c] = val;
        }
    }
    let trace_tree = MerkleTree::from_field_rows(&trace_lde_rows);
    let trace_merkle_root = trace_tree.root();

    let mut transcript = Transcript::new(n, blowup, num_queries);
    absorb_public_inputs(&mut transcript, &pi);
    transcript.absorb_digest(b"TRACE_ROOT", &trace_merkle_root);
    let alphas = transcript.squeeze_ext2s(b"AIR_ALPHAS", NUM_CONSTRAINTS);

    let omega_trace = Goldilocks::primitive_root_of_unity(n.trailing_zeros());
    let omega_last = omega_trace.inv().unwrap();
    let domain_pts = coset_domain_points(lde_size, COSET_OFFSET);

    let zh_vals: Vec<_> = domain_pts
        .iter()
        .map(|&x| x.pow(n as u64) - Goldilocks::ONE)
        .collect();
    let z_start_vals: Vec<_> = domain_pts.iter().map(|&x| x - Goldilocks::ONE).collect();
    let z_end_vals: Vec<_> = domain_pts.iter().map(|&x| x - omega_last).collect();
    let inv_zh = Goldilocks::batch_inv(&zh_vals).unwrap();
    let inv_z_start = Goldilocks::batch_inv(&z_start_vals).unwrap();
    let inv_z_end = Goldilocks::batch_inv(&z_end_vals).unwrap();

    let mut h_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let next_i = (i + blowup) % lde_size;
        let inv_z_trans = z_end_vals[i] * inv_zh[i];
        h_evals.push(eval_composition_quotient_base_point(
            &trace_lde_rows[i],
            &trace_lde_rows[next_i],
            &pi,
            q_init,
            s_init,
            &alphas,
            inv_zh[i],
            inv_z_trans,
            inv_z_start[i],
            inv_z_end[i],
        ));
    }

    // Cheating prover truncates the non-zero high-degree coefficients of H(X)
    let h_coeffs = interpolate_ext2_from_coset(&h_evals, COSET_OFFSET);
    let mut comp_coeffs = Vec::with_capacity(NUM_COMP_CHUNKS);
    let mut comp_lde_cols = Vec::with_capacity(NUM_COMP_CHUNKS);
    for k in 0..NUM_COMP_CHUNKS {
        let chunk = h_coeffs[k * n..(k + 1) * n].to_vec();
        let lde = evaluate_ext2_on_coset(&chunk, lde_size, COSET_OFFSET);
        comp_coeffs.push(chunk);
        comp_lde_cols.push(lde);
    }
    let mut comp_lde_rows = vec![vec![GoldilocksExt2::ZERO; NUM_COMP_CHUNKS]; lde_size];
    for (k, col_lde) in comp_lde_cols.iter().enumerate() {
        for (i, &val) in col_lde.iter().enumerate() {
            comp_lde_rows[i][k] = val;
        }
    }
    let comp_tree = MerkleTree::from_ext2_rows(&comp_lde_rows);
    let comp_merkle_root = comp_tree.root();
    transcript.absorb_digest(b"COMP_ROOT", &comp_merkle_root);

    let z = transcript.squeeze_ood_ext2(b"OOD_Z");
    let z_next = z.mul_base(omega_trace);
    let ood_trace_curr: Vec<_> = trace_coeffs
        .iter()
        .map(|c| eval_base_poly_at_ext2(c, z))
        .collect();
    let ood_trace_next: Vec<_> = trace_coeffs
        .iter()
        .map(|c| eval_base_poly_at_ext2(c, z_next))
        .collect();
    let mut ood_comp: Vec<_> = comp_coeffs.iter().map(|c| eval_ext2_poly(c, z)).collect();

    if forge_ood_comp {
        // Cheating prover lies about ood_comp[0] so the OOD equation passes!
        // This MUST then fail FRI because (H_0(X) - lied_val)/(X - z) is not a polynomial.
        let z_n = z.pow(n as u64);
        let inv_zh_z = (z_n - GoldilocksExt2::ONE).inv().unwrap();
        let inv_z_start_z = (z - GoldilocksExt2::ONE).inv().unwrap();
        let z_minus_end = z - GoldilocksExt2::from_base(omega_last);
        let inv_z_end_z = z_minus_end.inv().unwrap();
        let inv_z_trans_z = z_minus_end * inv_zh_z;
        let expected_h_z = eval_composition_quotient_ext2(
            &ood_trace_curr,
            &ood_trace_next,
            &pi,
            q_init,
            s_init,
            &alphas,
            inv_zh_z,
            inv_z_trans_z,
            inv_z_start_z,
            inv_z_end_z,
        );
        ood_comp[0] = expected_h_z - z_n * ood_comp[1] - z_n.square() * ood_comp[2];
    }

    transcript.absorb_ext2s(b"OOD_TRACE_CURR", &ood_trace_curr);
    transcript.absorb_ext2s(b"OOD_TRACE_NEXT", &ood_trace_next);
    transcript.absorb_ext2s(b"OOD_COMP", &ood_comp);
    let gammas = transcript.squeeze_ext2s(b"DEEP_GAMMAS", 2 * NUM_TRACE_COLS + NUM_COMP_CHUNKS);

    let x_minus_z: Vec<_> = domain_pts
        .iter()
        .map(|&x| GoldilocksExt2::from_base(x) - z)
        .collect();
    let x_minus_z_next: Vec<_> = domain_pts
        .iter()
        .map(|&x| GoldilocksExt2::from_base(x) - z_next)
        .collect();
    let inv_x_z = GoldilocksExt2::batch_inv(&x_minus_z).unwrap();
    let inv_x_z_next = GoldilocksExt2::batch_inv(&x_minus_z_next).unwrap();

    let mut cur_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut num_z = GoldilocksExt2::ZERO;
        let mut num_z_next = GoldilocksExt2::ZERO;
        for j in 0..NUM_TRACE_COLS {
            let t = GoldilocksExt2::from_base(trace_lde_rows[i][j]);
            num_z += gammas[j] * (t - ood_trace_curr[j]);
            num_z_next += gammas[NUM_TRACE_COLS + j] * (t - ood_trace_next[j]);
        }
        for k in 0..NUM_COMP_CHUNKS {
            num_z += gammas[2 * NUM_TRACE_COLS + k] * (comp_lde_rows[i][k] - ood_comp[k]);
        }
        cur_evals.push(num_z * inv_x_z[i] + num_z_next * inv_x_z_next[i]);
    }

    let two_inv = Goldilocks::TWO.inv().unwrap();
    let mut cur_offset = COSET_OFFSET;
    let mut cur_size = lde_size;
    let mut fri_layer_trees = Vec::new();
    let mut fri_layer_roots = Vec::new();
    let mut fri_layer_pairs = Vec::new();

    for r in 0..fri_rounds {
        let half = cur_size / 2;
        if r >= 1 {
            let pairs: Vec<_> = (0..half)
                .map(|i| (cur_evals[i], cur_evals[i + half]))
                .collect();
            let tree = MerkleTree::from_ext2_pairs(&pairs);
            let root = tree.root();
            transcript.absorb_digest(b"FRI_LAYER_ROOT", &root);
            fri_layer_trees.push(tree);
            fri_layer_roots.push(root);
            fri_layer_pairs.push(pairs);
        }
        let beta = transcript.squeeze_ext2(b"FRI_BETA");
        let omega_r = Goldilocks::primitive_root_of_unity(cur_size.trailing_zeros());
        let inv_omega_r = omega_r.inv().unwrap();
        let mut x_inv = cur_offset.inv().unwrap();
        let mut next_evals = Vec::with_capacity(half);
        for i in 0..half {
            let f_even = (cur_evals[i] + cur_evals[i + half]).mul_base(two_inv);
            let f_odd = (cur_evals[i] - cur_evals[i + half]).mul_base(two_inv * x_inv);
            next_evals.push(f_even + beta * f_odd);
            x_inv *= inv_omega_r;
        }
        cur_evals = next_evals;
        cur_offset = cur_offset.square();
        cur_size = half;
    }

    let fri_final_constant = cur_evals[0];
    transcript.absorb_ext2(b"FRI_FINAL_CONST", fri_final_constant);
    let query_indices =
        transcript.squeeze_query_indices(b"FRI_QUERIES", num_queries, lde_size / 2);

    let mut query_openings = Vec::with_capacity(num_queries);
    for q in query_indices {
        let pos_idx = q;
        let neg_idx = q + lde_size / 2;
        let mut fri_layers = Vec::new();
        let mut cur_j = q;
        let mut layer_domain_size = lde_size / 2;
        for (layer_idx, tree) in fri_layer_trees.iter().enumerate() {
            let half = layer_domain_size / 2;
            let pair_idx = cur_j % half;
            let (left, right) = fri_layer_pairs[layer_idx][pair_idx];
            fri_layers.push(FriLayerOpening {
                left: left.to_u64_pair(),
                right: right.to_u64_pair(),
                merkle_proof: tree.open(pair_idx),
            });
            cur_j = pair_idx;
            layer_domain_size = half;
        }
        query_openings.push(FriQueryOpening {
            query_index: q,
            trace_pos: trace_lde_rows[pos_idx].iter().map(|e| e.as_u64()).collect(),
            trace_pos_proof: trace_tree.open(pos_idx),
            trace_neg: trace_lde_rows[neg_idx].iter().map(|e| e.as_u64()).collect(),
            trace_neg_proof: trace_tree.open(neg_idx),
            comp_pos: comp_lde_rows[pos_idx]
                .iter()
                .map(|e| e.to_u64_pair())
                .collect(),
            comp_pos_proof: comp_tree.open(pos_idx),
            comp_neg: comp_lde_rows[neg_idx]
                .iter()
                .map(|e| e.to_u64_pair())
                .collect(),
            comp_neg_proof: comp_tree.open(neg_idx),
            fri_layers,
        });
    }

    let mut proof = StarkBatchProof {
        field_name: FIELD_NAME.to_string(),
        public_inputs: pi,
        trace_len: n,
        blowup_factor: blowup,
        num_queries,
        fri_rounds,
        trace_merkle_root,
        comp_merkle_root,
        fri_layer_roots,
        ood_trace_curr: ood_trace_curr.iter().map(|e| e.to_u64_pair()).collect(),
        ood_trace_next: ood_trace_next.iter().map(|e| e.to_u64_pair()).collect(),
        ood_comp: ood_comp.iter().map(|e| e.to_u64_pair()).collect(),
        fri_final_constant: fri_final_constant.to_u64_pair(),
        query_openings,
        prover_ms: 0.0,
        proof_bytes_len: 0,
        proof_hash: [0u8; 32],
        security_bits_estimate: estimate_security_bits(n, blowup, num_queries),
    };
    proof.proof_hash = proof.compute_proof_hash();
    proof.proof_bytes_len = proof.compact_wire_bytes();
    proof
}
