//! PQ-HD Deterministic Wallet Derivation (replaces ECC HD).
//!
//! - Uses 24-word BIP-39 mnemonics (256-bit quantum-resistant entropy).
//! - Uses NIST SP 800-185 `KMAC256` hardened tree derivation:
//!   `m / 44' / 20481' / <alg_id>' / <account>' / <tier>' / <index>'`
//! - Deterministically derives:
//!   - Tier 0 (`0'`): Primary signing keypair (`ML-DSA-65`, `SLH-DSA-SHA2-128s`, or `Hybrid`)
//!   - Tier 2 (`2'`): Offline `SLH-DSA-SHA2-128s` emergency recovery key + hidden `recovery_commit`
//!   - Tier 4 (`4'`): Dormant asset BBQ-STARK `migration_secret` + `seed_migration_commit`
//!   - 32-byte Native AA address (`bbq0x...`) anchoring all commitments.

use crate::error::CryptoError;
use crate::hash::{
    compute_recovery_commit, compute_seed_migration_commit, derive_native_aa_address, kmac256,
    sha3_256_parts, DOMAIN_PQ_HD_V1,
};
use crate::pq_sig::{ensure_genesis_active, PqKeypair};
use bbq_types::constants::CHAIN_ID;
use bbq_types::{Address32, AlgId, Hash32};
use bip39::{Language, Mnemonic};
use serde::{Deserialize, Serialize};

/// Hardened index bit (`2^31`).
const HARDENED_BIT: u32 = 0x8000_0000;

/// PQ-HD tier indices.
pub const TIER_PRIMARY: u32 = 0;
pub const TIER_VAULT_COSIGN: u32 = 1;
pub const TIER_SLH_RECOVERY: u32 = 2;
pub const TIER_STEALTH_KEM: u32 = 3;
pub const TIER_DORMANT_MIGRATION: u32 = 4;

/// Internal hardened node state `(chain_code (32B), key_seed (32B))`.
#[derive(Clone, Debug)]
pub struct PqHdNode {
    pub chain_code: [u8; 32],
    pub key_seed: [u8; 32],
}

impl PqHdNode {
    /// Initialize root node from 64-byte BIP-39 master seed.
    pub fn from_master_seed(master_seed: &[u8; 64]) -> Self {
        let root = kmac256(b"BBQ-PQ-HD-ROOT-V1", master_seed, DOMAIN_PQ_HD_V1, 64);
        let mut chain_code = [0u8; 32];
        let mut key_seed = [0u8; 32];
        chain_code.copy_from_slice(&root[0..32]);
        key_seed.copy_from_slice(&root[32..64]);
        Self {
            chain_code,
            key_seed,
        }
    }

    /// Derive a hardened child node using pure-symmetric NIST SP 800-185 KMAC256:
    /// `(cc_child || ks_child) = KMAC256(K = cc_parent, X = ks_parent || uint32_be(index | 2^31), L = 64, S = "BBQ-HD-V1")`.
    pub fn derive_hardened(&self, index: u32) -> Self {
        let hardened_idx = index | HARDENED_BIT;
        let mut input = [0u8; 36];
        input[0..32].copy_from_slice(&self.key_seed);
        input[32..36].copy_from_slice(&hardened_idx.to_be_bytes());
        let derived = kmac256(&self.chain_code, &input, DOMAIN_PQ_HD_V1, 64);
        let mut chain_code = [0u8; 32];
        let mut key_seed = [0u8; 32];
        chain_code.copy_from_slice(&derived[0..32]);
        key_seed.copy_from_slice(&derived[32..64]);
        Self {
            chain_code,
            key_seed,
        }
    }

    /// Derive along a full hardened path slice (each element is hardened automatically).
    pub fn derive_path(&self, path: &[u32]) -> Self {
        let mut current = self.clone();
        for &idx in path {
            current = current.derive_hardened(idx);
        }
        current
    }

    /// Combine `(chain_code || key_seed)` into a 64-byte leaf seed material.
    pub fn leaf_seed_64(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.chain_code);
        out[32..64].copy_from_slice(&self.key_seed);
        out
    }
}

/// Complete generated / recovered PQ-HD Native AA Wallet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqWallet {
    /// 24-word BIP-39 mnemonic phrase (256-bit quantum-resistant entropy).
    pub mnemonic_24: String,
    /// Derivation path string for the primary signing key.
    pub derivation_path: String,
    /// 32-byte (256-bit) Native AA address (`bbq0x...`).
    pub address: Address32,
    /// Primary signing keypair (`ML-DSA-65`, `SLH-DSA-SHA2-128s`, or `Hybrid`).
    pub keypair: PqKeypair,
    /// 32-byte hidden `SLH-DSA-SHA2-128s` emergency recovery commitment (Tier 2).
    pub recovery_commit: Hash32,
    /// 32-byte dormant STARK migration commitment (Tier 4).
    pub seed_migration_commit: Hash32,
}

impl PqWallet {
    /// Generate a new random 24-word PQ-HD wallet for `alg_id`.
    pub fn generate(alg_id: AlgId) -> Result<Self, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let mut entropy = [0u8; 32]; // 256-bit entropy -> 24 BIP-39 words
        getrandom::getrandom(&mut entropy).map_err(|e| CryptoError::RngFailure(e.to_string()))?;
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
        Self::from_mnemonic(&mnemonic.to_string(), "", alg_id, 0)
    }

    /// Deterministically derive a `PqWallet` from a 24-word BIP-39 mnemonic, optional passphrase,
    /// target `alg_id`, and `account_index`.
    pub fn from_mnemonic(
        phrase: &str,
        passphrase: &str,
        alg_id: AlgId,
        account_index: u32,
    ) -> Result<Self, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let word_count = phrase.split_whitespace().count();
        if word_count != 24 {
            return Err(CryptoError::InsufficientMnemonicEntropy { word_count });
        }
        let mnemonic = Mnemonic::parse_in(Language::English, phrase)
            .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
        let master_seed = mnemonic.to_seed(passphrase);
        let root = PqHdNode::from_master_seed(&master_seed);

        let coin_type = CHAIN_ID as u32;
        let alg_u32 = alg_id.as_u16() as u32;

        // Tier 0: Primary signing key
        let primary_node = root.derive_path(&[44, coin_type, alg_u32, account_index, TIER_PRIMARY, 0]);
        let keypair = PqKeypair::from_seed(alg_id, &primary_node.leaf_seed_64())?;

        // Tier 2: Offline SLH-DSA-SHA2-128s recovery key commitment (never exposed until recovery)
        let recovery_node = root.derive_path(&[
            44,
            coin_type,
            AlgId::SlhDsaSha2_128s.as_u16() as u32,
            account_index,
            TIER_SLH_RECOVERY,
            0,
        ]);
        let recovery_kp = PqKeypair::from_seed(AlgId::SlhDsaSha2_128s, &recovery_node.leaf_seed_64())?;
        let recovery_commit =
            compute_recovery_commit(AlgId::SlhDsaSha2_128s, &recovery_kp.public_key.bytes);

        // Tier 4: Dormant STARK migration anchor secret (algorithm-independent)
        let migration_node = root.derive_path(&[44, coin_type, 0, account_index, TIER_DORMANT_MIGRATION, 0]);
        let mig_bytes = kmac256(
            &migration_node.key_seed,
            b"STARK-SEED-MIGRATE",
            DOMAIN_PQ_HD_V1,
            32,
        );
        let mut migration_secret = [0u8; 32];
        migration_secret.copy_from_slice(&mig_bytes);
        let seed_migration_commit = compute_seed_migration_commit(&migration_secret);

        // Deterministic account salt anchored to account index
        let salt = sha3_256_parts(&[b"BBQ-ACCOUNT-SALT-V1", &account_index.to_be_bytes()]).0;
        let address = derive_native_aa_address(
            &keypair.pk_id,
            &salt,
            &recovery_commit,
            &seed_migration_commit,
        );

        let derivation_path = format!(
            "m/44'/{}'/{}'/{}'/{}'/0'",
            coin_type, alg_u32, account_index, TIER_PRIMARY
        );

        Ok(Self {
            mnemonic_24: mnemonic.to_string(),
            derivation_path,
            address,
            keypair,
            recovery_commit,
            seed_migration_commit,
        })
    }

    /// Deterministically derive a wallet from an arbitrary label seed (for reproducible testnet genesis accounts).
    pub fn deterministic_for_genesis(label: &str, alg_id: AlgId) -> Result<Self, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let entropy = sha3_256_parts(&[b"BBQ-GENESIS-MNEMONIC-V1", label.as_bytes()]).0;
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
        Self::from_mnemonic(&mnemonic.to_string(), "", alg_id, 0)
    }
}
