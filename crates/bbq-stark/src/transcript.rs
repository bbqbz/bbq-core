//! Domain-separated SHA3-256 Fiat-Shamir sponge transcript.
//!
//! Derives constraint composition weights, out-of-domain (OOD) sampling points,
//! DEEP combination scalars, and FRI folding challenges in the 128-bit quadratic
//! extension field `F_{p^2} = F_p[u] / (u^2 - 7)`, plus Merkle query indices.

use crate::field::{Goldilocks, GoldilocksExt2};
use sha3::{Digest, Sha3_256};

const PROTOCOL_DOMAIN: &[u8] = b"BBQ_STARK_GOLDILOCKS_EXT2_SHA3_V2";

#[derive(Clone, Debug)]
pub struct Transcript {
    state: [u8; 32],
    counter: u64,
}

impl Transcript {
    /// Initialize a fresh Fiat-Shamir transcript bound to protocol parameters.
    pub fn new(trace_len: usize, blowup_factor: usize, num_queries: usize) -> Self {
        let mut h = Sha3_256::new();
        h.update(PROTOCOL_DOMAIN);
        h.update((trace_len as u64).to_le_bytes());
        h.update((blowup_factor as u64).to_le_bytes());
        h.update((num_queries as u64).to_le_bytes());
        Self {
            state: h.finalize().into(),
            counter: 0,
        }
    }

    /// Absorb an arbitrary labelled byte slice into the transcript state.
    pub fn absorb_bytes(&mut self, label: &[u8], data: &[u8]) {
        let mut h = Sha3_256::new();
        h.update(b"ABSORB");
        h.update(self.state);
        h.update((label.len() as u32).to_le_bytes());
        h.update(label);
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        self.state = h.finalize().into();
        self.counter = 0;
    }

    /// Absorb a 32-byte digest.
    #[inline]
    pub fn absorb_digest(&mut self, label: &[u8], digest: &[u8; 32]) {
        self.absorb_bytes(label, digest);
    }

    /// Absorb a `u64` integer.
    #[inline]
    pub fn absorb_u64(&mut self, label: &[u8], val: u64) {
        self.absorb_bytes(label, &val.to_le_bytes());
    }

    /// Absorb a `GoldilocksExt2` element.
    #[inline]
    pub fn absorb_ext2(&mut self, label: &[u8], fe: GoldilocksExt2) {
        self.absorb_bytes(label, &fe.to_le_bytes());
    }

    /// Absorb a slice of `GoldilocksExt2` elements.
    pub fn absorb_ext2s(&mut self, label: &[u8], elems: &[GoldilocksExt2]) {
        let mut buf = Vec::with_capacity(elems.len() * 16);
        for e in elems {
            buf.extend_from_slice(&e.to_le_bytes());
        }
        self.absorb_bytes(label, &buf);
    }

    /// Squeeze 32 pseudorandom bytes and ratchet the transcript counter.
    fn squeeze_bytes(&mut self, label: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"SQUEEZE");
        h.update(self.state);
        h.update((label.len() as u32).to_le_bytes());
        h.update(label);
        h.update(self.counter.to_le_bytes());
        self.counter += 1;
        let out: [u8; 32] = h.finalize().into();
        let mut ratchet = Sha3_256::new();
        ratchet.update(b"RATCHET");
        ratchet.update(self.state);
        ratchet.update(out);
        self.state = ratchet.finalize().into();
        out
    }

    /// Squeeze a near-uniform base-field Goldilocks element (`statistical bias < 2^-64`).
    pub fn squeeze_field(&mut self, label: &[u8]) -> Goldilocks {
        let bytes = self.squeeze_bytes(label);
        Goldilocks::from_hash_bytes(&bytes)
    }

    /// Squeeze a near-uniform 128-bit challenge in `F_{p^2} = F_p[u] / (u^2 - 7)`.
    pub fn squeeze_ext2(&mut self, label: &[u8]) -> GoldilocksExt2 {
        let c0 = self.squeeze_field(label);
        let c1 = self.squeeze_field(label);
        GoldilocksExt2::new(c0, c1)
    }

    /// Squeeze `count` challenges in `F_{p^2}`.
    pub fn squeeze_ext2s(&mut self, label: &[u8], count: usize) -> Vec<GoldilocksExt2> {
        (0..count).map(|_| self.squeeze_ext2(label)).collect()
    }

    /// Squeeze an out-of-domain (OOD) point `z in F_{p^2} \ F_p`.
    ///
    /// Requiring `z.c1 != 0` guarantees `z` (and `omega_trace * z`) lies strictly outside
    /// the base field `F_p`, and therefore strictly outside BOTH the trace subgroup `H_trace`
    /// AND the LDE coset `COSET_OFFSET * H_lde`.
    pub fn squeeze_ood_ext2(&mut self, label: &[u8]) -> GoldilocksExt2 {
        loop {
            let z = self.squeeze_ext2(label);
            if !z.c1.is_zero() {
                return z;
            }
        }
    }

    /// Squeeze `count` query indices in `[0, bound_pow2)`.
    /// Prefers distinct indices when `count <= bound_pow2`.
    pub fn squeeze_query_indices(
        &mut self,
        label: &[u8],
        count: usize,
        bound_pow2: usize,
    ) -> Vec<usize> {
        assert!(bound_pow2.is_power_of_two() && bound_pow2 >= 1);
        let mask = bound_pow2 - 1;
        let mut indices = Vec::with_capacity(count);
        let want_distinct = count <= bound_pow2;
        while indices.len() < count {
            let bytes = self.squeeze_bytes(label);
            for chunk in bytes.chunks_exact(4) {
                if indices.len() == count {
                    break;
                }
                let raw = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
                let idx = raw & mask;
                if !want_distinct || !indices.contains(&idx) {
                    indices.push(idx);
                }
            }
        }
        indices
    }
}
