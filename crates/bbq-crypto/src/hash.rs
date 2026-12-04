//! Post-quantum symmetric hashing, NIST SP 800-185 KMAC256, SHAKE256,
//! 32-byte Native AA address derivation, `pk_id` commitments, and transaction digests.

use bbq_types::{Address32, AlgId, Hash32, PqTxBody};
use tiny_keccak::{Hasher, Kmac, Sha3, Shake, Xof};

/// Canonical BBQ-PQ v1 domain separation tags.
pub const DOMAIN_ADDR_V1: &[u8] = b"BBQ-ADDR-V1";
pub const DOMAIN_RECOVERY_V1: &[u8] = b"BBQ-RECOVERY-V1";
pub const DOMAIN_SEED_MIGRATE_V1: &[u8] = b"BBQ-SEED-V1";
pub const DOMAIN_TX_SIGN_V1: &[u8] = b"BBQ-TX-V1";
pub const DOMAIN_TX_HASH_V1: &[u8] = b"BBQ-TXHASH-V1";
pub const DOMAIN_CANARY_V1: &[u8] = b"BBQ-BREAKER-V1";
pub const DOMAIN_PQ_HD_V1: &[u8] = b"BBQ-HD-V1";

/// Compute raw SHA3-256 digest.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// Compute domain-separated SHA3-256 over a slice of byte chunks.
pub fn sha3_256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha3::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    Hash32(out)
}

/// NIST SP 800-185 KMAC256 with key `key`, input `input`, customization `customization`,
/// producing `out_len` bytes.
pub fn kmac256(key: &[u8], input: &[u8], customization: &[u8], out_len: usize) -> Vec<u8> {
    let mut kmac = Kmac::v256(key, customization);
    kmac.update(input);
    let mut out = vec![0u8; out_len];
    kmac.finalize(&mut out);
    out
}

/// SHAKE256 extendable-output function producing `out_len` bytes.
pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut shake = Shake::v256();
    shake.update(input);
    let mut out = vec![0u8; out_len];
    shake.squeeze(&mut out);
    out
}

/// Compute 32-byte public key registry commitment:
/// `pk_id = SHA3-256(alg_id_be_u16 || pubkey_bytes)`.
///
/// Allows registered accounts (`0x010E PQ_PUBKEY_REGISTRY`) to send a 32-byte `pk_id`
/// (or 0-byte `REF_BY_ACCOUNT`) instead of repeating a 1,952-byte ML-DSA-65 pubkey.
pub fn compute_pk_id(alg_id: AlgId, pubkey_bytes: &[u8]) -> Hash32 {
    let alg_bytes = alg_id.as_u16().to_be_bytes();
    sha3_256_parts(&[&alg_bytes, pubkey_bytes])
}

/// Compute 32-byte hidden SLH-DSA recovery commitment:
/// `recovery_commit = SHA3-256("BBQ-RECOVERY-V1" || slh_alg_id_be || slh_pk)`.
pub fn compute_recovery_commit(slh_alg_id: AlgId, slh_pk_bytes: &[u8]) -> Hash32 {
    let alg_bytes = slh_alg_id.as_u16().to_be_bytes();
    sha3_256_parts(&[DOMAIN_RECOVERY_V1, &alg_bytes, slh_pk_bytes])
}

/// Compute 32-byte dormant BBQ-STARK seed migration commitment:
/// `seed_migration_commit = SHA3-256("BBQ-SEED-V1" || migration_secret)`.
pub fn compute_seed_migration_commit(migration_secret: &[u8; 32]) -> Hash32 {
    sha3_256_parts(&[DOMAIN_SEED_MIGRATE_V1, migration_secret])
}

/// Derive a 256-bit (32-byte) quantum-resistant Native AA address (`bbq0x...`),
/// decoupled from any single signature algorithm and anchoring recovery & dormant migration commits:
///
/// `Address32 = SHA3-256("BBQ-ADDR-V1" || init_pk_id || salt || recovery_commit || seed_migration_commit)`
pub fn derive_native_aa_address(
    init_pk_id: &Hash32,
    salt: &[u8; 32],
    recovery_commit: &Hash32,
    seed_migration_commit: &Hash32,
) -> Address32 {
    let digest = sha3_256_parts(&[
        DOMAIN_ADDR_V1,
        init_pk_id.as_bytes(),
        salt,
        recovery_commit.as_bytes(),
        seed_migration_commit.as_bytes(),
    ]);
    Address32::from_bytes(digest.0)
}

/// Compute canonical domain-separated signing digest `M_bind` for a transaction body.
///
/// Binds `chain_id`, `alg_id`, `track`, `from`, `to`, `asset`, `amount`, `nonce`, `timestamp`,
/// and `SHA3-256(data)` so signatures cannot be stripped, downgraded, or replayed across tracks/chains.
pub fn compute_tx_signing_digest(body: &PqTxBody) -> Hash32 {
    let data_hash = sha3_256(&body.data);
    sha3_256_parts(&[
        DOMAIN_TX_SIGN_V1,
        &body.chain_id.to_be_bytes(),
        &body.alg_id.as_u16().to_be_bytes(),
        &[body.track.as_u8()],
        body.from.as_bytes(),
        body.to.as_bytes(),
        &[body.asset.as_u8()],
        &body.amount.to_be_bytes(),
        &body.nonce.to_be_bytes(),
        &body.timestamp.to_be_bytes(),
        &data_hash,
    ])
}

/// Compute canonical transaction hash `tx_hash` binding the signing digest and signature bytes.
pub fn compute_tx_hash(signing_digest: &Hash32, sig_bytes: &[u8]) -> Hash32 {
    sha3_256_parts(&[DOMAIN_TX_HASH_V1, signing_digest.as_bytes(), sig_bytes])
}

/// Compute MEV-resistant circuit-breaker challenge message:
/// `M_breaker(payout_addr) = SHA3-256("BBQ-BREAKER-V1" || chain_id || alg_id || payout_addr)`.
pub fn compute_canary_challenge_msg(
    chain_id: u64,
    alg_id: AlgId,
    payout_addr: &Address32,
) -> Hash32 {
    sha3_256_parts(&[
        DOMAIN_CANARY_V1,
        &chain_id.to_be_bytes(),
        &alg_id.as_u16().to_be_bytes(),
        payout_addr.as_bytes(),
    ])
}
