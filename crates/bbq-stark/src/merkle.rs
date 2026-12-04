//! Domain-separated SHA3-256 Merkle tree (NIST FIPS 202, pure-hash, zero ECC).

use crate::field::{Goldilocks, GoldilocksExt2};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

const LEAF_DOMAIN_TAG: &[u8] = b"BBQ_STARK_MERKLE_LEAF_V1";
const NODE_DOMAIN_TAG: &[u8] = b"BBQ_STARK_MERKLE_NODE_V1";

/// Hash a leaf byte slice with leaf domain separation.
#[inline]
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(LEAF_DOMAIN_TAG);
    hasher.update(data);
    hasher.finalize().into()
}

/// Hash two 32-byte child digests with internal-node domain separation.
#[inline]
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(NODE_DOMAIN_TAG);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Encode a slice of Goldilocks base-field elements into canonical little-endian bytes.
#[inline]
pub fn encode_field_slice(elems: &[Goldilocks]) -> Vec<u8> {
    let mut out = Vec::with_capacity(elems.len() * 8);
    for e in elems {
        out.extend_from_slice(&e.to_le_bytes());
    }
    out
}

/// Encode a slice of `GoldilocksExt2` elements into canonical little-endian bytes.
#[inline]
pub fn encode_ext2_slice(elems: &[GoldilocksExt2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(elems.len() * 16);
    for e in elems {
        out.extend_from_slice(&e.to_le_bytes());
    }
    out
}

/// Authentication path from a leaf up to the Merkle root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub siblings: Vec<[u8; 32]>,
}

/// Full binary Merkle tree over a power-of-two number of leaves (`nodes[1]` is root).
#[derive(Clone, Debug)]
pub struct MerkleTree {
    num_leaves: usize,
    nodes: Vec<[u8; 32]>,
}

impl MerkleTree {
    /// Build a Merkle tree from pre-hashed 32-byte leaf digests (`leaves.len()` must be a power of two).
    pub fn from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> Self {
        let n = leaf_hashes.len();
        assert!(
            n.is_power_of_two() && n >= 1,
            "Merkle tree leaf count must be a power of two (got {n})"
        );
        let mut nodes = vec![[0u8; 32]; 2 * n];
        nodes[n..(2 * n)].copy_from_slice(leaf_hashes);
        for i in (1..n).rev() {
            nodes[i] = hash_node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            num_leaves: n,
            nodes,
        }
    }

    /// Build a Merkle tree committing rows of Goldilocks base-field elements (one row per leaf).
    pub fn from_field_rows(rows: &[Vec<Goldilocks>]) -> Self {
        let leaf_hashes: Vec<[u8; 32]> = rows
            .iter()
            .map(|r| hash_leaf(&encode_field_slice(r)))
            .collect();
        Self::from_leaf_hashes(&leaf_hashes)
    }

    /// Build a Merkle tree committing rows of `GoldilocksExt2` elements (one row per leaf).
    pub fn from_ext2_rows(rows: &[Vec<GoldilocksExt2>]) -> Self {
        let leaf_hashes: Vec<[u8; 32]> = rows
            .iter()
            .map(|r| hash_leaf(&encode_ext2_slice(r)))
            .collect();
        Self::from_leaf_hashes(&leaf_hashes)
    }

    /// Build a Merkle tree committing `F_{p^2}` sibling pairs `(left_eval, right_eval)` for a FRI layer.
    pub fn from_ext2_pairs(pairs: &[(GoldilocksExt2, GoldilocksExt2)]) -> Self {
        let leaf_hashes: Vec<[u8; 32]> = pairs
            .iter()
            .map(|&(a, b)| {
                let mut buf = [0u8; 32];
                buf[0..16].copy_from_slice(&a.to_le_bytes());
                buf[16..32].copy_from_slice(&b.to_le_bytes());
                hash_leaf(&buf)
            })
            .collect();
        Self::from_leaf_hashes(&leaf_hashes)
    }

    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    #[inline]
    pub fn num_leaves(&self) -> usize {
        self.num_leaves
    }

    /// Generate an authentication path for leaf at `index`.
    pub fn open(&self, index: usize) -> MerkleProof {
        assert!(index < self.num_leaves, "leaf index out of range");
        let depth = self.num_leaves.trailing_zeros() as usize;
        let mut siblings = Vec::with_capacity(depth);
        let mut node_idx = self.num_leaves + index;
        for _ in 0..depth {
            let sibling_idx = node_idx ^ 1;
            siblings.push(self.nodes[sibling_idx]);
            node_idx >>= 1;
        }
        MerkleProof { siblings }
    }

    /// Verify a Merkle opening against `root` for a raw leaf byte slice at `index`.
    pub fn verify_bytes(
        root: &[u8; 32],
        num_leaves: usize,
        index: usize,
        leaf_bytes: &[u8],
        proof: &MerkleProof,
    ) -> bool {
        if !num_leaves.is_power_of_two() || index >= num_leaves {
            return false;
        }
        let expected_depth = num_leaves.trailing_zeros() as usize;
        if proof.siblings.len() != expected_depth {
            return false;
        }
        let mut cur = hash_leaf(leaf_bytes);
        let mut idx = index;
        for sibling in &proof.siblings {
            if idx & 1 == 0 {
                cur = hash_node(&cur, sibling);
            } else {
                cur = hash_node(sibling, &cur);
            }
            idx >>= 1;
        }
        &cur == root
    }

    /// Verify a Merkle opening for a Goldilocks base-field row slice.
    pub fn verify_field_row(
        root: &[u8; 32],
        num_leaves: usize,
        index: usize,
        row: &[Goldilocks],
        proof: &MerkleProof,
    ) -> bool {
        Self::verify_bytes(root, num_leaves, index, &encode_field_slice(row), proof)
    }

    /// Verify a Merkle opening for a `GoldilocksExt2` row slice.
    pub fn verify_ext2_row(
        root: &[u8; 32],
        num_leaves: usize,
        index: usize,
        row: &[GoldilocksExt2],
        proof: &MerkleProof,
    ) -> bool {
        Self::verify_bytes(root, num_leaves, index, &encode_ext2_slice(row), proof)
    }

    /// Verify a Merkle opening for a `F_{p^2}` FRI sibling pair `(a, b)`.
    pub fn verify_ext2_pair(
        root: &[u8; 32],
        num_leaves: usize,
        index: usize,
        pair: (GoldilocksExt2, GoldilocksExt2),
        proof: &MerkleProof,
    ) -> bool {
        let mut buf = [0u8; 32];
        buf[0..16].copy_from_slice(&pair.0.to_le_bytes());
        buf[16..32].copy_from_slice(&pair.1.to_le_bytes());
        Self::verify_bytes(root, num_leaves, index, &buf, proof)
    }
}

/// Compute a SHA3-256 Merkle root over an arbitrary (possibly empty or non-power-of-two)
/// slice of 32-byte item digests by padding with zero leaves up to the next power of two.
pub fn merkle_root_padded(digests: &[[u8; 32]]) -> [u8; 32] {
    if digests.is_empty() {
        return hash_leaf(b"EMPTY_PQ_WITNESS_BATCH");
    }
    let size = digests.len().next_power_of_two();
    let mut leaves = Vec::with_capacity(size);
    for d in digests {
        leaves.push(hash_leaf(d));
    }
    while leaves.len() < size {
        leaves.push(hash_leaf(&[0u8; 32]));
    }
    MerkleTree::from_leaf_hashes(&leaves).root()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_open_verify_and_tamper_rejection() {
        let rows: Vec<Vec<Goldilocks>> = (0..16u64)
            .map(|i| vec![Goldilocks::new(i), Goldilocks::new(i * 10 + 1)])
            .collect();
        let tree = MerkleTree::from_field_rows(&rows);
        let root = tree.root();

        for (i, row) in rows.iter().enumerate() {
            let proof = tree.open(i);
            assert!(MerkleTree::verify_field_row(&root, 16, i, row, &proof));

            let mut bad_row = row.clone();
            bad_row[0] = bad_row[0] + Goldilocks::ONE;
            assert!(!MerkleTree::verify_field_row(&root, 16, i, &bad_row, &proof));

            assert!(!MerkleTree::verify_field_row(
                &root,
                16,
                (i + 1) % 16,
                row,
                &proof
            ));

            let mut bad_proof = proof.clone();
            bad_proof.siblings[0][0] ^= 0x01;
            assert!(!MerkleTree::verify_field_row(
                &root, 16, i, row, &bad_proof
            ));
        }

        // Verify F_{p^2} pair Merkle commitment
        let pairs: Vec<(GoldilocksExt2, GoldilocksExt2)> = (0..8u64)
            .map(|i| {
                (
                    GoldilocksExt2::from_u64_pair([i + 1, i + 10]),
                    GoldilocksExt2::from_u64_pair([i + 20, i + 30]),
                )
            })
            .collect();
        let ptree = MerkleTree::from_ext2_pairs(&pairs);
        let proot = ptree.root();
        for (i, &pair) in pairs.iter().enumerate() {
            let proof = ptree.open(i);
            assert!(MerkleTree::verify_ext2_pair(&proot, 8, i, pair, &proof));
            let bad_pair = (pair.0 + GoldilocksExt2::ONE, pair.1);
            assert!(!MerkleTree::verify_ext2_pair(&proot, 8, i, bad_pair, &proof));
        }
    }
}
