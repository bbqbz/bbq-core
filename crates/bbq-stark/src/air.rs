//! BBQ-STARK Algebraic Intermediate Representation (AIR) for BBQ-L2 Track 1 transaction batches.
//!
//! Proves over the Goldilocks base field `F_p` (`p = 2^64 - 2^32 + 1`) with 128-bit
//! quadratic-extension (`F_{p^2} = F_p[u] / (u^2 - 7)`) constraint batching and OOD evaluation:
//! 1. State transition accumulator consistency (`prev_state_root -> new_state_root` bound via
//!    cubic-S-box accumulator and full 256-bit roots in the Fiat-Shamir transcript).
//! 2. Exact integer transaction balance conservation (`sender_debit == recipient_credit + fee`,
//!    with **in-circuit base-4 algebraic range constraints** bounding `amount, sender_bal_after,
//!    recip_bal_before, nonce_before in [0, 2^60)` and `fee in [0, 2^54)` so modulo-`p`
//!    wraparound underflow/minting is algebraically impossible to satisfy).
//! 3. Exact integer monotonic nonce progression (`nonce_after == nonce_before + 1`, no wraparound).
//! 4. Post-quantum signature commitment binding (SHA3-256 Merkle root over
//!    `(tx_hash, pq_pubkey_id, pq_sig_digest, alg_id)` + algebraic trace accumulator).
//! 5. Contiguous active rows (`is_active in {0, 1}`, monotonic, exact `tx_count` & `total_fees`).

use crate::field::{Goldilocks, GoldilocksExt2, MODULUS};
use crate::merkle::merkle_root_padded;
use crate::StarkError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Minimum power-of-two execution trace length (ensures `N / 2 >= 64` at blowup 8).
pub const MIN_TRACE_LEN: usize = 16;

/// Maximum transactions per single STARK batch (padded trace length <= 512).
pub const MAX_BATCH_TXS: usize = 256;

/// Number of core execution trace columns (before base-4 range-check limb columns).
pub const NUM_CORE_COLS: usize = 15;

/// Strict upper bound (`2^60`) for in-circuit range-checked balances, amounts, and nonces.
/// Guarantees `sa + amount + fee < 2^61 + 2^54 < p` and `rb + amount < 2^61 < p` (zero wraparound).
pub const MAX_RANGE_VALUE_60: u64 = 1u64 << 60;

/// Strict upper bound (`2^54`) for per-transaction fees.
/// Guarantees `MAX_BATCH_TXS * fee < 256 * 2^54 = 2^62 < p` (zero `cum_fee` wraparound).
pub const MAX_FEE_VALUE_54: u64 = 1u64 << 54;

// Base-4 (2-bit) limb counts for each range-checked column: l * (l - 1) * (l - 2) * (l - 3) == 0.
pub const LIMBS_AMOUNT: usize = 30; // 60 bits
pub const LIMBS_FEE: usize = 27; // 54 bits
pub const LIMBS_SENDER_AFTER: usize = 30; // 60 bits
pub const LIMBS_RECIP_BEFORE: usize = 30; // 60 bits
pub const LIMBS_NONCE_BEFORE: usize = 30; // 60 bits

/// Total number of base-4 range-check limb columns.
pub const TOTAL_RANGE_LIMBS: usize =
    LIMBS_AMOUNT + LIMBS_FEE + LIMBS_SENDER_AFTER + LIMBS_RECIP_BEFORE + LIMBS_NONCE_BEFORE;

/// Total execution trace columns (`15 core + 147 base-4 range limbs = 162`).
pub const NUM_TRACE_COLS: usize = NUM_CORE_COLS + TOTAL_RANGE_LIMBS;

/// Total algebraic AIR constraints (`6 core domain + 5 limb sums + 147 quartic limb checks + 5 transition + 4 start + 5 end = 172`).
pub const NUM_CONSTRAINTS: usize = 6 + 5 + TOTAL_RANGE_LIMBS + 5 + 4 + 5;

/// Number of degree-`< n` composition polynomial chunks (`max constraint deg = 4 => quotient deg < 3n`).
pub const NUM_COMP_CHUNKS: usize = 3;

// Core trace column indices
pub const COL_IS_ACTIVE: usize = 0;
pub const COL_AMOUNT: usize = 1;
pub const COL_FEE: usize = 2;
pub const COL_SENDER_BAL_BEFORE: usize = 3;
pub const COL_SENDER_BAL_AFTER: usize = 4;
pub const COL_RECIP_BAL_BEFORE: usize = 5;
pub const COL_RECIP_BAL_AFTER: usize = 6;
pub const COL_NONCE_BEFORE: usize = 7;
pub const COL_NONCE_AFTER: usize = 8;
pub const COL_TX_COMMIT: usize = 9;
pub const COL_PQ_WITNESS: usize = 10;
pub const COL_CUM_FEE: usize = 11;
pub const COL_ACTIVE_CNT: usize = 12;
pub const COL_PQ_ACC: usize = 13;
pub const COL_STATE_ACC: usize = 14;

// Limb column starting offsets
pub const LIMB_START_AMOUNT: usize = NUM_CORE_COLS;
pub const LIMB_START_FEE: usize = LIMB_START_AMOUNT + LIMBS_AMOUNT;
pub const LIMB_START_SENDER_AFTER: usize = LIMB_START_FEE + LIMBS_FEE;
pub const LIMB_START_RECIP_BEFORE: usize = LIMB_START_SENDER_AFTER + LIMBS_SENDER_AFTER;
pub const LIMB_START_NONCE_BEFORE: usize = LIMB_START_RECIP_BEFORE + LIMBS_RECIP_BEFORE;

/// `(target_column, limb_start_column, num_base4_limbs)` for all 5 in-circuit range-checked columns.
pub const RANGE_CHECK_SPECS: [(usize, usize, usize); 5] = [
    (COL_AMOUNT, LIMB_START_AMOUNT, LIMBS_AMOUNT),
    (COL_FEE, LIMB_START_FEE, LIMBS_FEE),
    (
        COL_SENDER_BAL_AFTER,
        LIMB_START_SENDER_AFTER,
        LIMBS_SENDER_AFTER,
    ),
    (
        COL_RECIP_BAL_BEFORE,
        LIMB_START_RECIP_BEFORE,
        LIMBS_RECIP_BEFORE,
    ),
    (
        COL_NONCE_BEFORE,
        LIMB_START_NONCE_BEFORE,
        LIMBS_NONCE_BEFORE,
    ),
];

// Algebraic S-box round constants (fixed domain constants in Goldilocks)
const PQ_C1: Goldilocks = Goldilocks::new(0x9E37_79B9_7F4A_7C15);
const PQ_C2: Goldilocks = Goldilocks::new(0xBF58_476D_1CE4_E5B9);
const PQ_C3: Goldilocks = Goldilocks::new(0x94D0_49BB_1331_11EB);

const ST_D1: Goldilocks = Goldilocks::new(0xD1B5_4A32_D192_ED03);
const ST_D2: Goldilocks = Goldilocks::new(0xA24B_AED4_963E_E407);
const ST_D3: Goldilocks = Goldilocks::new(0x9FB2_1C65_1E98_DF25);
const ST_D4: Goldilocks = Goldilocks::new(0xC6A4_A793_5BD1_E995);
const ST_D5: Goldilocks = Goldilocks::new(0x5851_F42D_4C95_7F2D);

const THREE_BASE: Goldilocks = Goldilocks::new(3);
const FOUR_BASE: Goldilocks = Goldilocks::new(4);

/// Per-transaction execution witness for a BBQ-L2 Track 1 STARK batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxWitness {
    pub tx_hash: [u8; 32],
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub alg_id: u8,
    pub amount: u64,
    pub fee: u64,
    pub sender_balance_before: u64,
    pub sender_balance_after: u64,
    pub recipient_balance_before: u64,
    pub recipient_balance_after: u64,
    pub sender_nonce_before: u64,
    pub sender_nonce_after: u64,
    pub pq_pubkey_id: [u8; 32],
    pub pq_sig_digest: [u8; 32],
}

impl TxWitness {
    /// Convenience constructor that computes consistent before/after balances
    /// for both regular transfers and self-transfers (`sender == recipient`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_transfer(
        tx_hash: [u8; 32],
        sender: [u8; 32],
        recipient: [u8; 32],
        alg_id: u8,
        amount: u64,
        fee: u64,
        sender_balance_before: u64,
        recipient_balance_before: u64,
        sender_nonce_before: u64,
        pq_pubkey_id: [u8; 32],
        pq_sig_digest: [u8; 32],
    ) -> Result<Self, StarkError> {
        let total_debit = amount
            .checked_add(fee)
            .ok_or_else(|| StarkError::InvalidWitness("amount + fee overflows u64".into()))?;
        let sender_balance_after = sender_balance_before
            .checked_sub(total_debit)
            .ok_or_else(|| {
                StarkError::InvalidWitness("insufficient sender balance for amount + fee".into())
            })?;
        let eff_recip_before = if sender == recipient {
            sender_balance_after
        } else {
            recipient_balance_before
        };
        let recipient_balance_after = eff_recip_before
            .checked_add(amount)
            .ok_or_else(|| StarkError::InvalidWitness("recipient balance overflows u64".into()))?;
        let sender_nonce_after = sender_nonce_before
            .checked_add(1)
            .ok_or_else(|| StarkError::InvalidWitness("sender nonce overflows u64".into()))?;

        Ok(Self {
            tx_hash,
            sender,
            recipient,
            alg_id,
            amount,
            fee,
            sender_balance_before,
            sender_balance_after,
            recipient_balance_before: eff_recip_before,
            recipient_balance_after,
            sender_nonce_before,
            sender_nonce_after,
            pq_pubkey_id,
            pq_sig_digest,
        })
    }

    /// Compute the SHA3-256 leaf digest binding this transaction's PQ signature verification witness.
    pub fn pq_witness_leaf_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"BBQ_PQ_WITNESS_LEAF_V1");
        h.update(self.tx_hash);
        h.update(self.pq_pubkey_id);
        h.update(self.pq_sig_digest);
        h.update([self.alg_id]);
        h.finalize().into()
    }

    /// Map transaction identity fields to a Goldilocks field element.
    pub fn tx_commit_fe(&self) -> Goldilocks {
        let mut h = Sha3_256::new();
        h.update(b"BBQ_TX_COMMIT_V1");
        h.update(self.tx_hash);
        h.update(self.sender);
        h.update(self.recipient);
        h.update([self.alg_id]);
        let digest: [u8; 32] = h.finalize().into();
        Goldilocks::from_hash_bytes(&digest)
    }

    /// Map PQ verification witness fields to a Goldilocks field element.
    pub fn pq_witness_fe(&self) -> Goldilocks {
        let digest = self.pq_witness_leaf_digest();
        Goldilocks::from_hash_bytes(&digest)
    }
}

/// Complete batch witness fed to `StarkProver::prove_batch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchWitness {
    pub batch_id: u64,
    pub block_height: u64,
    pub prev_state_root: [u8; 32],
    pub new_state_root: [u8; 32],
    pub txs: Vec<TxWitness>,
}

/// Public inputs verified against the BBQ-STARK proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPublicInputs {
    pub batch_id: u64,
    pub block_height: u64,
    pub tx_count: u32,
    pub prev_state_root: [u8; 32],
    pub new_state_root: [u8; 32],
    pub pq_witness_root: [u8; 32],
    pub total_fees: u64,
    pub initial_state_acc: u64,
    pub final_state_acc: u64,
    pub final_pq_acc: u64,
}

/// Derive the initial PQ accumulator field element from public batch metadata and PQ witness root.
pub fn derive_initial_pq_acc(
    batch_id: u64,
    block_height: u64,
    pq_witness_root: &[u8; 32],
) -> Goldilocks {
    let mut h = Sha3_256::new();
    h.update(b"BBQ_PQ_ACC_INIT_V1");
    h.update(batch_id.to_le_bytes());
    h.update(block_height.to_le_bytes());
    h.update(pq_witness_root);
    let digest: [u8; 32] = h.finalize().into();
    Goldilocks::from_hash_bytes(&digest)
}

/// Derive the initial state accumulator field element, binding both 256-bit state roots.
pub fn derive_initial_state_acc(
    prev_state_root: &[u8; 32],
    new_state_root: &[u8; 32],
) -> Goldilocks {
    let mut h = Sha3_256::new();
    h.update(b"BBQ_STATE_ACC_INIT_V1");
    h.update(prev_state_root);
    h.update(new_state_root);
    let digest: [u8; 32] = h.finalize().into();
    Goldilocks::from_hash_bytes(&digest)
}

/// Compute the next PQ witness accumulator step in `F_p` (cubic S-box over Goldilocks).
#[inline]
pub fn step_pq_acc(
    pq_acc: Goldilocks,
    tx_commit: Goldilocks,
    pq_witness: Goldilocks,
) -> Goldilocks {
    pq_acc.cube() + PQ_C1 * pq_acc + tx_commit + PQ_C2 * pq_witness + PQ_C3
}

/// Compute the next PQ witness accumulator step in `F_{p^2}` (for OOD verification).
#[inline]
pub fn step_pq_acc_ext2(
    pq_acc: GoldilocksExt2,
    tx_commit: GoldilocksExt2,
    pq_witness: GoldilocksExt2,
) -> GoldilocksExt2 {
    pq_acc.cube()
        + pq_acc.mul_base(PQ_C1)
        + tx_commit
        + pq_witness.mul_base(PQ_C2)
        + GoldilocksExt2::from_base(PQ_C3)
}

/// Compute the next state transition accumulator step in `F_p` (cubic S-box over Goldilocks).
#[inline]
pub fn step_state_acc(
    state_acc: Goldilocks,
    tx_commit: Goldilocks,
    sender_bal_after: Goldilocks,
    recip_bal_after: Goldilocks,
    nonce_after: Goldilocks,
    pq_witness: Goldilocks,
) -> Goldilocks {
    state_acc.cube()
        + ST_D1 * state_acc
        + tx_commit
        + ST_D2 * sender_bal_after
        + ST_D3 * recip_bal_after
        + ST_D4 * nonce_after
        + ST_D5 * pq_witness
}

/// Compute the next state transition accumulator step in `F_{p^2}` (for OOD verification).
#[inline]
pub fn step_state_acc_ext2(
    state_acc: GoldilocksExt2,
    tx_commit: GoldilocksExt2,
    sender_bal_after: GoldilocksExt2,
    recip_bal_after: GoldilocksExt2,
    nonce_after: GoldilocksExt2,
    pq_witness: GoldilocksExt2,
) -> GoldilocksExt2 {
    state_acc.cube()
        + state_acc.mul_base(ST_D1)
        + tx_commit
        + sender_bal_after.mul_base(ST_D2)
        + recip_bal_after.mul_base(ST_D3)
        + nonce_after.mul_base(ST_D4)
        + pq_witness.mul_base(ST_D5)
}

/// Built execution trace table (`columns[col][row]`) plus derived `BatchPublicInputs`.
#[derive(Clone, Debug)]
pub struct BuiltTrace {
    pub trace_len: usize,
    pub columns: Vec<Vec<Goldilocks>>,
    pub public_inputs: BatchPublicInputs,
}

#[inline]
fn write_base4_limbs(
    columns: &mut [Vec<Goldilocks>],
    row: usize,
    start_col: usize,
    num_limbs: usize,
    mut val: u64,
) {
    for k in 0..num_limbs {
        columns[start_col + k][row] = Goldilocks::new(val & 3);
        val >>= 2;
    }
    debug_assert_eq!(val, 0, "value exceeded base-4 limb bit-width");
}

/// Validate a `BatchWitness` and construct the padded power-of-two execution trace
/// including all base-4 range-check limb columns.
pub fn build_trace(witness: &BatchWitness) -> Result<BuiltTrace, StarkError> {
    if witness.txs.len() > MAX_BATCH_TXS {
        return Err(StarkError::InvalidWitness(format!(
            "batch has {} txs, exceeding MAX_BATCH_TXS ({})",
            witness.txs.len(),
            MAX_BATCH_TXS
        )));
    }

    // Reserve at least 1 terminal snapshot row after active tx rows.
    let trace_len = (witness.txs.len() + 1)
        .next_power_of_two()
        .max(MIN_TRACE_LEN);

    let mut leaf_digests = Vec::with_capacity(witness.txs.len());
    let mut total_fees: u64 = 0;

    for (idx, tx) in witness.txs.iter().enumerate() {
        // Enforce in-circuit range bounds (`< 2^60` for amount/balances/nonce, `< 2^54` for fee)
        if tx.amount >= MAX_RANGE_VALUE_60 {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}].amount = {} exceeds 60-bit AIR range bound",
                tx.amount
            )));
        }
        if tx.fee >= MAX_FEE_VALUE_54 {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}].fee = {} exceeds 54-bit AIR range bound",
                tx.fee
            )));
        }
        if tx.sender_balance_after >= MAX_RANGE_VALUE_60 {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}].sender_balance_after = {} exceeds 60-bit AIR range bound",
                tx.sender_balance_after
            )));
        }
        if tx.recipient_balance_before >= MAX_RANGE_VALUE_60 {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}].recipient_balance_before = {} exceeds 60-bit AIR range bound",
                tx.recipient_balance_before
            )));
        }
        if tx.sender_nonce_before >= MAX_RANGE_VALUE_60 {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}].sender_nonce_before = {} exceeds 60-bit AIR range bound",
                tx.sender_nonce_before
            )));
        }
        for (name, val) in [
            ("sender_balance_before", tx.sender_balance_before),
            ("recipient_balance_after", tx.recipient_balance_after),
            ("sender_nonce_after", tx.sender_nonce_after),
        ] {
            if val >= MODULUS {
                return Err(StarkError::InvalidWitness(format!(
                    "tx[{idx}].{name} = {val} exceeds Goldilocks modulus"
                )));
            }
        }

        // Strict integer conservation checks
        let debit_expected = tx
            .amount
            .checked_add(tx.fee)
            .ok_or_else(|| StarkError::InvalidWitness(format!("tx[{idx}] amount+fee overflow")))?;
        if tx.sender_balance_before < debit_expected
            || tx.sender_balance_before - debit_expected != tx.sender_balance_after
        {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}] sender balance conservation violated"
            )));
        }
        let recip_expected = tx
            .recipient_balance_before
            .checked_add(tx.amount)
            .ok_or_else(|| {
                StarkError::InvalidWitness(format!("tx[{idx}] recipient balance overflow"))
            })?;
        if recip_expected != tx.recipient_balance_after {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}] recipient balance conservation violated"
            )));
        }
        let nonce_expected = tx
            .sender_nonce_before
            .checked_add(1)
            .ok_or_else(|| StarkError::InvalidWitness(format!("tx[{idx}] nonce overflow")))?;
        if nonce_expected != tx.sender_nonce_after {
            return Err(StarkError::InvalidWitness(format!(
                "tx[{idx}] nonce progression violated (expected {}, got {})",
                nonce_expected, tx.sender_nonce_after
            )));
        }

        total_fees = total_fees
            .checked_add(tx.fee)
            .ok_or_else(|| StarkError::InvalidWitness("total_fees overflow".into()))?;
        if total_fees >= MODULUS {
            return Err(StarkError::InvalidWitness(
                "total_fees exceeds Goldilocks modulus".into(),
            ));
        }

        leaf_digests.push(tx.pq_witness_leaf_digest());
    }

    let pq_witness_root = merkle_root_padded(&leaf_digests);
    let q_init = derive_initial_pq_acc(witness.batch_id, witness.block_height, &pq_witness_root);
    let s_init = derive_initial_state_acc(&witness.prev_state_root, &witness.new_state_root);

    let mut columns = vec![vec![Goldilocks::ZERO; trace_len]; NUM_TRACE_COLS];

    let mut cum_fee = Goldilocks::ZERO;
    let mut active_cnt = Goldilocks::ZERO;
    let mut pq_acc = q_init;
    let mut state_acc = s_init;

    for row in 0..trace_len {
        columns[COL_CUM_FEE][row] = cum_fee;
        columns[COL_ACTIVE_CNT][row] = active_cnt;
        columns[COL_PQ_ACC][row] = pq_acc;
        columns[COL_STATE_ACC][row] = state_acc;

        if let Some(tx) = witness.txs.get(row) {
            let amount = Goldilocks::new(tx.amount);
            let fee = Goldilocks::new(tx.fee);
            let sb = Goldilocks::new(tx.sender_balance_before);
            let sa = Goldilocks::new(tx.sender_balance_after);
            let rb = Goldilocks::new(tx.recipient_balance_before);
            let ra = Goldilocks::new(tx.recipient_balance_after);
            let nb = Goldilocks::new(tx.sender_nonce_before);
            let na = Goldilocks::new(tx.sender_nonce_after);
            let tx_commit = tx.tx_commit_fe();
            let pq_witness = tx.pq_witness_fe();

            columns[COL_IS_ACTIVE][row] = Goldilocks::ONE;
            columns[COL_AMOUNT][row] = amount;
            columns[COL_FEE][row] = fee;
            columns[COL_SENDER_BAL_BEFORE][row] = sb;
            columns[COL_SENDER_BAL_AFTER][row] = sa;
            columns[COL_RECIP_BAL_BEFORE][row] = rb;
            columns[COL_RECIP_BAL_AFTER][row] = ra;
            columns[COL_NONCE_BEFORE][row] = nb;
            columns[COL_NONCE_AFTER][row] = na;
            columns[COL_TX_COMMIT][row] = tx_commit;
            columns[COL_PQ_WITNESS][row] = pq_witness;

            // Populate base-4 (2-bit) range-check limb columns
            write_base4_limbs(&mut columns, row, LIMB_START_AMOUNT, LIMBS_AMOUNT, tx.amount);
            write_base4_limbs(&mut columns, row, LIMB_START_FEE, LIMBS_FEE, tx.fee);
            write_base4_limbs(
                &mut columns,
                row,
                LIMB_START_SENDER_AFTER,
                LIMBS_SENDER_AFTER,
                tx.sender_balance_after,
            );
            write_base4_limbs(
                &mut columns,
                row,
                LIMB_START_RECIP_BEFORE,
                LIMBS_RECIP_BEFORE,
                tx.recipient_balance_before,
            );
            write_base4_limbs(
                &mut columns,
                row,
                LIMB_START_NONCE_BEFORE,
                LIMBS_NONCE_BEFORE,
                tx.sender_nonce_before,
            );

            cum_fee += fee;
            active_cnt += Goldilocks::ONE;
            pq_acc = step_pq_acc(pq_acc, tx_commit, pq_witness);
            state_acc = step_state_acc(state_acc, tx_commit, sa, ra, na, pq_witness);
        }
    }

    let public_inputs = BatchPublicInputs {
        batch_id: witness.batch_id,
        block_height: witness.block_height,
        tx_count: witness.txs.len() as u32,
        prev_state_root: witness.prev_state_root,
        new_state_root: witness.new_state_root,
        pq_witness_root,
        total_fees,
        initial_state_acc: s_init.as_u64(),
        final_state_acc: state_acc.as_u64(),
        final_pq_acc: pq_acc.as_u64(),
    };

    Ok(BuiltTrace {
        trace_len,
        columns,
        public_inputs,
    })
}

/// Evaluate the combined AIR constraint quotient polynomial `H(x) in F_{p^2}` at a
/// base-field LDE coset point `x in F_p` (fast path used by prover across LDE domain).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn eval_composition_quotient_base_point(
    curr: &[Goldilocks],
    next: &[Goldilocks],
    pi: &BatchPublicInputs,
    q_init: Goldilocks,
    s_init: Goldilocks,
    alphas: &[GoldilocksExt2],
    inv_zh: Goldilocks,
    inv_z_trans: Goldilocks,
    inv_z_start: Goldilocks,
    inv_z_end: Goldilocks,
) -> GoldilocksExt2 {
    debug_assert_eq!(curr.len(), NUM_TRACE_COLS);
    debug_assert_eq!(next.len(), NUM_TRACE_COLS);
    debug_assert_eq!(alphas.len(), NUM_CONSTRAINTS);

    let is_active = curr[COL_IS_ACTIVE];
    let one_minus_active = Goldilocks::ONE - is_active;
    let amount = curr[COL_AMOUNT];
    let fee = curr[COL_FEE];
    let sb = curr[COL_SENDER_BAL_BEFORE];
    let sa = curr[COL_SENDER_BAL_AFTER];
    let rb = curr[COL_RECIP_BAL_BEFORE];
    let ra = curr[COL_RECIP_BAL_AFTER];
    let nb = curr[COL_NONCE_BEFORE];
    let na = curr[COL_NONCE_AFTER];
    let tx_commit = curr[COL_TX_COMMIT];
    let pq_witness = curr[COL_PQ_WITNESS];
    let cum_fee = curr[COL_CUM_FEE];
    let active_cnt = curr[COL_ACTIVE_CNT];
    let pq_acc = curr[COL_PQ_ACC];
    let state_acc = curr[COL_STATE_ACC];

    // 1. Domain-wide constraints (divided by Z_H = x^n - 1)
    let c0 = is_active * (is_active - Goldilocks::ONE);
    let c1 = is_active * ((sb - sa) - (amount + fee));
    let c2 = is_active * ((ra - rb) - amount);
    let c3 = is_active * (na - nb - Goldilocks::ONE);
    let c4 = one_minus_active * amount;
    let c5 = one_minus_active * fee;

    let mut sum_domain = alphas[0].mul_base(c0)
        + alphas[1].mul_base(c1)
        + alphas[2].mul_base(c2)
        + alphas[3].mul_base(c3)
        + alphas[4].mul_base(c4)
        + alphas[5].mul_base(c5);

    let mut alpha_idx = 6usize;

    // 1b. In-circuit base-4 range reconstruction & quartic limb constraints:
    //     target == sum_{k=0}^{K-1} 4^k * limb_k  AND  limb_k * (limb_k - 1) * (limb_k - 2) * (limb_k - 3) == 0
    for &(target_col, start_col, num_limbs) in &RANGE_CHECK_SPECS {
        let mut reconstructed = Goldilocks::ZERO;
        let mut pow4 = Goldilocks::ONE;
        for k in 0..num_limbs {
            let l = curr[start_col + k];
            reconstructed += l * pow4;
            pow4 *= FOUR_BASE;
        }
        let sum_err = curr[target_col] - reconstructed;
        sum_domain += alphas[alpha_idx].mul_base(sum_err);
        alpha_idx += 1;
    }

    for &(_, start_col, num_limbs) in &RANGE_CHECK_SPECS {
        for k in 0..num_limbs {
            let l = curr[start_col + k];
            let l_m1 = l - Goldilocks::ONE;
            let l_m2 = l - Goldilocks::TWO;
            let l_m3 = l - THREE_BASE;
            let quartic = (l * l_m1) * (l_m2 * l_m3);
            sum_domain += alphas[alpha_idx].mul_base(quartic);
            alpha_idx += 1;
        }
    }

    // 2. Transition constraints (divided by Z_trans = (x^n - 1) / (x - omega^{n-1}))
    let t0 = next[COL_IS_ACTIVE] * one_minus_active;
    let t1 = next[COL_CUM_FEE] - cum_fee - is_active * fee;
    let t2 = next[COL_ACTIVE_CNT] - active_cnt - is_active;

    let pq_step = step_pq_acc(pq_acc, tx_commit, pq_witness);
    let t3 = next[COL_PQ_ACC] - pq_acc - is_active * (pq_step - pq_acc);

    let st_step = step_state_acc(state_acc, tx_commit, sa, ra, na, pq_witness);
    let t4 = next[COL_STATE_ACC] - state_acc - is_active * (st_step - state_acc);

    let sum_trans = alphas[alpha_idx].mul_base(t0)
        + alphas[alpha_idx + 1].mul_base(t1)
        + alphas[alpha_idx + 2].mul_base(t2)
        + alphas[alpha_idx + 3].mul_base(t3)
        + alphas[alpha_idx + 4].mul_base(t4);
    alpha_idx += 5;

    // 3. Start boundary constraints at x = 1 (divided by x - 1)
    let sum_start = alphas[alpha_idx].mul_base(cum_fee)
        + alphas[alpha_idx + 1].mul_base(active_cnt)
        + alphas[alpha_idx + 2].mul_base(pq_acc - q_init)
        + alphas[alpha_idx + 3].mul_base(state_acc - s_init);
    alpha_idx += 4;

    // 4. End boundary constraints at x = omega^{n-1} (divided by x - omega^{n-1})
    let sum_end = alphas[alpha_idx].mul_base(is_active)
        + alphas[alpha_idx + 1].mul_base(cum_fee - Goldilocks::new(pi.total_fees))
        + alphas[alpha_idx + 2].mul_base(active_cnt - Goldilocks::new(pi.tx_count as u64))
        + alphas[alpha_idx + 3].mul_base(pq_acc - Goldilocks::new(pi.final_pq_acc))
        + alphas[alpha_idx + 4].mul_base(state_acc - Goldilocks::new(pi.final_state_acc));
    debug_assert_eq!(alpha_idx + 5, NUM_CONSTRAINTS);

    sum_domain.mul_base(inv_zh)
        + sum_trans.mul_base(inv_z_trans)
        + sum_start.mul_base(inv_z_start)
        + sum_end.mul_base(inv_z_end)
}

/// Evaluate the combined AIR constraint quotient polynomial `H(z) in F_{p^2}` at an
/// out-of-domain point `z in F_{p^2}` (used by the verifier for DEEP-ALI check).
#[allow(clippy::too_many_arguments)]
pub fn eval_composition_quotient_ext2(
    curr: &[GoldilocksExt2],
    next: &[GoldilocksExt2],
    pi: &BatchPublicInputs,
    q_init: Goldilocks,
    s_init: Goldilocks,
    alphas: &[GoldilocksExt2],
    inv_zh: GoldilocksExt2,
    inv_z_trans: GoldilocksExt2,
    inv_z_start: GoldilocksExt2,
    inv_z_end: GoldilocksExt2,
) -> GoldilocksExt2 {
    debug_assert_eq!(curr.len(), NUM_TRACE_COLS);
    debug_assert_eq!(next.len(), NUM_TRACE_COLS);
    debug_assert_eq!(alphas.len(), NUM_CONSTRAINTS);

    let one = GoldilocksExt2::ONE;
    let two = GoldilocksExt2::from_base(Goldilocks::TWO);
    let three = GoldilocksExt2::from_base(THREE_BASE);

    let is_active = curr[COL_IS_ACTIVE];
    let one_minus_active = one - is_active;
    let amount = curr[COL_AMOUNT];
    let fee = curr[COL_FEE];
    let sb = curr[COL_SENDER_BAL_BEFORE];
    let sa = curr[COL_SENDER_BAL_AFTER];
    let rb = curr[COL_RECIP_BAL_BEFORE];
    let ra = curr[COL_RECIP_BAL_AFTER];
    let nb = curr[COL_NONCE_BEFORE];
    let na = curr[COL_NONCE_AFTER];
    let tx_commit = curr[COL_TX_COMMIT];
    let pq_witness = curr[COL_PQ_WITNESS];
    let cum_fee = curr[COL_CUM_FEE];
    let active_cnt = curr[COL_ACTIVE_CNT];
    let pq_acc = curr[COL_PQ_ACC];
    let state_acc = curr[COL_STATE_ACC];

    // 1. Domain-wide constraints
    let c0 = is_active * (is_active - one);
    let c1 = is_active * ((sb - sa) - (amount + fee));
    let c2 = is_active * ((ra - rb) - amount);
    let c3 = is_active * (na - nb - one);
    let c4 = one_minus_active * amount;
    let c5 = one_minus_active * fee;

    let mut sum_domain = alphas[0] * c0
        + alphas[1] * c1
        + alphas[2] * c2
        + alphas[3] * c3
        + alphas[4] * c4
        + alphas[5] * c5;

    let mut alpha_idx = 6usize;

    // 1b. In-circuit base-4 range reconstruction & quartic limb constraints
    for &(target_col, start_col, num_limbs) in &RANGE_CHECK_SPECS {
        let mut reconstructed = GoldilocksExt2::ZERO;
        let mut pow4 = Goldilocks::ONE;
        for k in 0..num_limbs {
            reconstructed += curr[start_col + k].mul_base(pow4);
            pow4 *= FOUR_BASE;
        }
        let sum_err = curr[target_col] - reconstructed;
        sum_domain += alphas[alpha_idx] * sum_err;
        alpha_idx += 1;
    }

    for &(_, start_col, num_limbs) in &RANGE_CHECK_SPECS {
        for k in 0..num_limbs {
            let l = curr[start_col + k];
            let l_m1 = l - one;
            let l_m2 = l - two;
            let l_m3 = l - three;
            let quartic = (l * l_m1) * (l_m2 * l_m3);
            sum_domain += alphas[alpha_idx] * quartic;
            alpha_idx += 1;
        }
    }

    // 2. Transition constraints
    let t0 = next[COL_IS_ACTIVE] * one_minus_active;
    let t1 = next[COL_CUM_FEE] - cum_fee - is_active * fee;
    let t2 = next[COL_ACTIVE_CNT] - active_cnt - is_active;

    let pq_step = step_pq_acc_ext2(pq_acc, tx_commit, pq_witness);
    let t3 = next[COL_PQ_ACC] - pq_acc - is_active * (pq_step - pq_acc);

    let st_step = step_state_acc_ext2(state_acc, tx_commit, sa, ra, na, pq_witness);
    let t4 = next[COL_STATE_ACC] - state_acc - is_active * (st_step - state_acc);

    let sum_trans = alphas[alpha_idx] * t0
        + alphas[alpha_idx + 1] * t1
        + alphas[alpha_idx + 2] * t2
        + alphas[alpha_idx + 3] * t3
        + alphas[alpha_idx + 4] * t4;
    alpha_idx += 5;

    // 3. Start boundary constraints at x = 1
    let sum_start = alphas[alpha_idx] * cum_fee
        + alphas[alpha_idx + 1] * active_cnt
        + alphas[alpha_idx + 2] * (pq_acc - GoldilocksExt2::from_base(q_init))
        + alphas[alpha_idx + 3] * (state_acc - GoldilocksExt2::from_base(s_init));
    alpha_idx += 4;

    // 4. End boundary constraints at x = omega^{n-1}
    let sum_end = alphas[alpha_idx] * is_active
        + alphas[alpha_idx + 1] * (cum_fee - GoldilocksExt2::from_base(Goldilocks::new(pi.total_fees)))
        + alphas[alpha_idx + 2]
            * (active_cnt - GoldilocksExt2::from_base(Goldilocks::new(pi.tx_count as u64)))
        + alphas[alpha_idx + 3]
            * (pq_acc - GoldilocksExt2::from_base(Goldilocks::new(pi.final_pq_acc)))
        + alphas[alpha_idx + 4]
            * (state_acc - GoldilocksExt2::from_base(Goldilocks::new(pi.final_state_acc)));
    debug_assert_eq!(alpha_idx + 5, NUM_CONSTRAINTS);

    sum_domain * inv_zh + sum_trans * inv_z_trans + sum_start * inv_z_start + sum_end * inv_z_end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base_and_ext2_air_evaluators_match_identically() {
        let curr_base: Vec<Goldilocks> = (0..NUM_TRACE_COLS)
            .map(|i| Goldilocks::new((i as u64 + 1) * 1337))
            .collect();
        let next_base: Vec<Goldilocks> = (0..NUM_TRACE_COLS)
            .map(|i| Goldilocks::new((i as u64 + 3) * 7331))
            .collect();
        let curr_ext: Vec<GoldilocksExt2> = curr_base.iter().copied().map(GoldilocksExt2::from_base).collect();
        let next_ext: Vec<GoldilocksExt2> = next_base.iter().copied().map(GoldilocksExt2::from_base).collect();

        let alphas: Vec<GoldilocksExt2> = (0..NUM_CONSTRAINTS)
            .map(|i| GoldilocksExt2::from_u64_pair([(i as u64) * 19 + 1, (i as u64) * 37 + 5]))
            .collect();

        let pi = BatchPublicInputs {
            batch_id: 7,
            block_height: 99,
            tx_count: 3,
            prev_state_root: [1u8; 32],
            new_state_root: [2u8; 32],
            pq_witness_root: [3u8; 32],
            total_fees: 45,
            initial_state_acc: 123,
            final_state_acc: 456,
            final_pq_acc: 789,
        };
        let q_init = Goldilocks::new(111);
        let s_init = Goldilocks::new(222);
        let inv_zh = Goldilocks::new(901);
        let inv_z_trans = Goldilocks::new(902);
        let inv_z_start = Goldilocks::new(903);
        let inv_z_end = Goldilocks::new(904);

        let a = eval_composition_quotient_base_point(
            &curr_base,
            &next_base,
            &pi,
            q_init,
            s_init,
            &alphas,
            inv_zh,
            inv_z_trans,
            inv_z_start,
            inv_z_end,
        );
        let b = eval_composition_quotient_ext2(
            &curr_ext,
            &next_ext,
            &pi,
            q_init,
            s_init,
            &alphas,
            GoldilocksExt2::from_base(inv_zh),
            GoldilocksExt2::from_base(inv_z_trans),
            GoldilocksExt2::from_base(inv_z_start),
            GoldilocksExt2::from_base(inv_z_end),
        );
        assert_eq!(a, b);
    }
}
