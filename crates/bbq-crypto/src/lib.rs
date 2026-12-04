//! `bbq-crypto`: Real Post-Quantum Cryptography & Native AA Account Layer for BBQ L2.
//!
//! Zero classical ECC / ECDSA / Ed25519 fallbacks. Implements:
//! - **ML-DSA-65** (`AlgId = 0x01`): NIST FIPS 204 (Category 3, PK 1,952 B, Sig 3,309 B)
//! - **SLH-DSA-SHA2-128s** (`AlgId = 0x02`): NIST FIPS 205 (pure hash-based, PK 32 B, Sig 7,856 B)
//! - **Hybrid ML-DSA-65 + SLH-DSA-SHA2-128s** (`AlgId = 0x03`): Strong Combiner (PK 1,984 B, Sig 11,165 B)
//! - **FN-DSA-512** (`AlgId = 0x07`): Reserved slot, explicitly rejected at genesis
//! - **PQ-HD**: 24-word BIP-39 (256-bit entropy) + NIST SP 800-185 KMAC256 hardened tree derivation
//! - **32-byte Native AA Address** (`bbq0x...`) + `0x010E PQ_PUBKEY_REGISTRY` + `0x010F AlgorithmRegistry`

pub mod error;
pub mod hash;
pub mod hd;
pub mod pq_sig;
pub mod registry;

pub use bbq_types;
pub use error::CryptoError;
pub use hash::{
    compute_canary_challenge_msg, compute_pk_id, compute_recovery_commit,
    compute_seed_migration_commit, compute_tx_hash, compute_tx_signing_digest,
    derive_native_aa_address, kmac256, sha3_256, sha3_256_parts, shake256,
};
pub use hd::{PqHdNode, PqWallet};
pub use pq_sig::{
    ensure_genesis_active, sign_with_secret_key, verify_signature, verify_transaction, PqKeypair,
};
pub use registry::{AlgorithmRegistry, PubkeyRegistration, PubkeyRegistry};

#[cfg(test)]
mod tests {
    use super::*;
    use bbq_types::constants::{
        CHAIN_ID, HYBRID_PK_BYTES, HYBRID_SIG_BYTES, ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_BYTES,
        ONE_BBQ, SLH_DSA_128S_PK_BYTES, SLH_DSA_128S_SIG_BYTES,
    };
    use bbq_types::{
        Address32, AlgId, AlgLifecycleState, AssetKind, Gas4D, PkMode, PqTxBody, TxTrack,
    };
    use std::time::Instant;

    #[test]
    fn ml_dsa_65_real_keygen_sign_verify_and_tamper_rejection() {
        let t0 = Instant::now();
        let kp = PqKeypair::generate(AlgId::MlDsa65).expect("ML-DSA-65 keygen");
        let kg_ms = t0.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(kp.public_key.len(), ML_DSA_65_PK_BYTES);
        assert_eq!(kp.public_key.len(), 1_952);
        assert_eq!(kp.secret_key.len(), 4_032);

        let msg = b"BBQ-Testnet ML-DSA-65 transaction payload";
        let t1 = Instant::now();
        let sig = kp.sign(msg, PkMode::RefByAccount).expect("ML-DSA-65 sign");
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.len(), ML_DSA_65_SIG_BYTES);
        assert_eq!(sig.len(), 3_309);
        assert_eq!(sig.envelope_wire_bytes(), 3_317);

        let t2 = Instant::now();
        verify_signature(&kp.public_key, msg, &sig).expect("ML-DSA-65 verify must pass");
        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;

        println!(
            "[BENCH] ML-DSA-65 (0x01): PK={}B, Sig={}B | keygen={:.2}ms, sign={:.2}ms, verify={:.2}ms",
            kp.public_key.len(),
            sig.len(),
            kg_ms,
            sign_ms,
            verify_ms
        );

        // Negative test 1: tampered message MUST fail
        assert!(verify_signature(&kp.public_key, b"tampered message", &sig).is_err());

        // Negative test 2: bit-flipped signature MUST fail
        let mut bad_sig = sig.clone();
        bad_sig.bytes[42] ^= 0x01;
        assert!(verify_signature(&kp.public_key, msg, &bad_sig).is_err());

        // Negative test 3: wrong public key MUST fail
        let kp2 = PqKeypair::generate(AlgId::MlDsa65).unwrap();
        assert!(verify_signature(&kp2.public_key, msg, &sig).is_err());
    }

    #[test]
    fn slh_dsa_sha2_128s_real_keygen_sign_verify_and_tamper_rejection() {
        let t0 = Instant::now();
        let kp = PqKeypair::generate(AlgId::SlhDsaSha2_128s).expect("SLH-DSA keygen");
        let kg_ms = t0.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(kp.public_key.len(), SLH_DSA_128S_PK_BYTES);
        assert_eq!(kp.public_key.len(), 32);
        assert_eq!(kp.secret_key.len(), 64);

        let msg = b"BBQ-Testnet SLH-DSA-SHA2-128s vault recovery payload";
        let t1 = Instant::now();
        let sig = kp.sign(msg, PkMode::InlinePk).expect("SLH-DSA sign");
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.len(), SLH_DSA_128S_SIG_BYTES);
        assert_eq!(sig.len(), 7_856);
        assert_eq!(sig.envelope_wire_bytes(), 7_896);

        let t2 = Instant::now();
        verify_signature(&kp.public_key, msg, &sig).expect("SLH-DSA verify must pass");
        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;

        println!(
            "[BENCH] SLH-DSA-SHA2-128s (0x02): PK={}B, Sig={}B | keygen={:.2}ms, sign={:.2}ms, verify={:.2}ms",
            kp.public_key.len(),
            sig.len(),
            kg_ms,
            sign_ms,
            verify_ms
        );

        // Negative tests: tampered message & bit-flipped signature MUST fail
        assert!(verify_signature(&kp.public_key, b"wrong msg", &sig).is_err());
        let mut bad_sig = sig.clone();
        bad_sig.bytes[100] ^= 0x80;
        assert!(verify_signature(&kp.public_key, msg, &bad_sig).is_err());
    }

    #[test]
    fn hybrid_mldsa65_slhdsa128s_strong_combiner_rejects_partial_tamper() {
        let t0 = Instant::now();
        let kp = PqKeypair::generate(AlgId::HybridMlDsa65SlhDsa128s).expect("Hybrid keygen");
        let kg_ms = t0.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(kp.public_key.len(), HYBRID_PK_BYTES);
        assert_eq!(kp.public_key.len(), 1_984);

        let msg = b"BBQ-Testnet Orthogonal Hybrid Vault TX";
        let t1 = Instant::now();
        let sig = kp.sign(msg, PkMode::RefByAccount).expect("Hybrid sign");
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.len(), HYBRID_SIG_BYTES);
        assert_eq!(sig.len(), 11_165);

        let t2 = Instant::now();
        verify_signature(&kp.public_key, msg, &sig).expect("Hybrid verify must pass");
        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;

        println!(
            "[BENCH] Hybrid ML-DSA-65+SLH-DSA-128s (0x03): PK={}B, Sig={}B | keygen={:.2}ms, sign={:.2}ms, verify={:.2}ms",
            kp.public_key.len(),
            sig.len(),
            kg_ms,
            sign_ms,
            verify_ms
        );

        // Tamper ONLY the ML-DSA-65 lattice portion -> MUST fail!
        let mut bad_lattice = sig.clone();
        bad_lattice.bytes[10] ^= 0x01;
        assert!(verify_signature(&kp.public_key, msg, &bad_lattice).is_err());

        // Tamper ONLY the SLH-DSA-128s hash portion -> MUST fail!
        let mut bad_hash = sig.clone();
        bad_hash.bytes[ML_DSA_65_SIG_BYTES + 10] ^= 0x01;
        assert!(verify_signature(&kp.public_key, msg, &bad_hash).is_err());
    }

    #[test]
    fn fn_dsa_reserved_slot_0x07_rejected_at_genesis() {
        let err = PqKeypair::generate(AlgId::FnDsa512Reserved).unwrap_err();
        assert!(
            matches!(err, CryptoError::AlgorithmNotActiveAtGenesis { alg_id: AlgId::FnDsa512Reserved, .. }),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("0x07"));
        assert!(err.to_string().contains("FN-DSA-512"));

        let wallet_err = PqWallet::generate(AlgId::FnDsa512Reserved).unwrap_err();
        assert!(matches!(
            wallet_err,
            CryptoError::AlgorithmNotActiveAtGenesis { .. }
        ));
    }

    #[test]
    fn pq_hd_24_word_deterministic_recovery_and_native_aa_address() {
        let w1 = PqWallet::generate(AlgId::MlDsa65).expect("PQ-HD wallet gen");
        assert_eq!(w1.mnemonic_24.split_whitespace().count(), 24);
        assert!(w1.address.to_bbq_string().starts_with("bbq0x"));
        assert_eq!(w1.address.as_bytes().len(), 32);

        // Recovering from the same 24-word mnemonic MUST reproduce identical keys & address!
        let w2 = PqWallet::from_mnemonic(&w1.mnemonic_24, "", AlgId::MlDsa65, 0)
            .expect("PQ-HD deterministic recovery");
        assert_eq!(w1.address, w2.address);
        assert_eq!(w1.keypair.public_key, w2.keypair.public_key);
        assert_eq!(w1.keypair.secret_key, w2.keypair.secret_key);
        assert_eq!(w1.recovery_commit, w2.recovery_commit);
        assert_eq!(w1.seed_migration_commit, w2.seed_migration_commit);

        // Account index 1 derives a completely distinct key & address
        let w3 = PqWallet::from_mnemonic(&w1.mnemonic_24, "", AlgId::MlDsa65, 1).unwrap();
        assert_ne!(w1.address, w3.address);
        assert_ne!(w1.keypair.pk_id, w3.keypair.pk_id);

        // 12-word mnemonics must be rejected for PQ quantum resistance
        let short_err = PqWallet::from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
            AlgId::MlDsa65,
            0,
        )
        .unwrap_err();
        assert!(matches!(
            short_err,
            CryptoError::InsufficientMnemonicEntropy { word_count: 12 }
        ));
    }

    #[test]
    fn pubkey_registry_0x010e_and_transaction_sign_verify_flow() {
        let wallet = PqWallet::deterministic_for_genesis("Gang Agent #001", AlgId::MlDsa65).unwrap();
        let mut reg = PubkeyRegistry::new();

        let registration = reg.register(wallet.keypair.public_key.clone()).unwrap();
        assert!(!registration.already_registered);
        assert_eq!(registration.pk_id, wallet.keypair.pk_id);
        assert_eq!(registration.pk_bytes, 1_952);
        assert_eq!(registration.bytes_saved_ref_by_account, 1_952);
        assert_eq!(registration.bytes_saved_ref_by_hash32, 1_920);
        assert_eq!(registration.da_gas_saved_per_tx, 1_952 * 16);

        let body = PqTxBody {
            chain_id: CHAIN_ID,
            from: wallet.address,
            to: Address32::from_bytes([0x42; 32]),
            asset: AssetKind::Bbq,
            amount: 100 * ONE_BBQ,
            nonce: 0,
            track: TxTrack::Track1StarkAggregated,
            alg_id: AlgId::MlDsa65,
            data: b"gang.fun agent transfer".to_vec(),
            timestamp: 1_796_360_000,
        };
        let gas = Gas4D::calculate(
            AlgId::MlDsa65,
            TxTrack::Track1StarkAggregated,
            PkMode::RefByAccount,
            body.data.len(),
            0,
        );
        let tx = wallet
            .keypair
            .sign_transaction(body, PkMode::RefByAccount, gas)
            .unwrap();

        // Notice public_key is omitted on wire because PkMode::RefByAccount uses 0x010E!
        assert!(tx.public_key.is_none());
        let resolved_pk = reg.get(&tx.pk_id.unwrap()).expect("pk found in 0x010E");
        verify_transaction(&tx, resolved_pk).expect("tx verify via 0x010E registry");

        // Tampering amount MUST break tx verification!
        let mut tampered_tx = tx.clone();
        tampered_tx.amount += 1;
        assert!(verify_transaction(&tampered_tx, resolved_pk).is_err());
    }

    #[test]
    fn algorithm_registry_0x010f_canary_circuit_breaker() {
        let mut algo_reg = AlgorithmRegistry::genesis(CHAIN_ID);
        assert!(algo_reg.is_active(AlgId::MlDsa65));
        assert!(algo_reg.is_active(AlgId::SlhDsaSha2_128s));
        assert!(algo_reg.is_active(AlgId::HybridMlDsa65SlhDsa128s));
        assert!(!algo_reg.is_active(AlgId::FnDsa512Reserved));
        assert_eq!(
            algo_reg.state(AlgId::FnDsa512Reserved),
            AlgLifecycleState::Proposed
        );

        // Fake forgery signature MUST be rejected and keep algorithm ACTIVE
        let random_kp = PqKeypair::generate(AlgId::MlDsa65).unwrap();
        let payout = Address32::from_bytes([0x77; 32]);
        let challenge = compute_canary_challenge_msg(CHAIN_ID, AlgId::MlDsa65, &payout);
        let non_canary_sig = random_kp
            .sign(challenge.as_bytes(), PkMode::InlinePk)
            .unwrap();
        let tripped = algo_reg
            .submit_canary_forgery(AlgId::MlDsa65, &payout, &non_canary_sig, 10)
            .unwrap();
        assert!(!tripped);
        assert!(algo_reg.is_active(AlgId::MlDsa65));

        // Drill freeze -> blocks direct spend -> restore -> active again
        let frozen = algo_reg.simulate_drill_freeze(AlgId::MlDsa65, 11).unwrap();
        assert_eq!(frozen.state, AlgLifecycleState::FreezeDirectSpend);
        assert!(algo_reg.ensure_spendable(AlgId::MlDsa65).is_err());
        assert!(algo_reg.ensure_spendable(AlgId::SlhDsaSha2_128s).is_ok());

        algo_reg.restore_drill(AlgId::MlDsa65).unwrap();
        assert!(algo_reg.ensure_spendable(AlgId::MlDsa65).is_ok());
    }
}
