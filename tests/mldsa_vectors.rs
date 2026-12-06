//! Known answers for the ML-DSA code path (src/pq_sig.rs), from
//! tests/data/mldsa-vectors.json. The file was made with @noble/post-quantum 0.7.1,
//! @noble/hashes' BLAKE3 and libsodium's Ed25519, the web apps' stack, then given
//! signatures made here with aws-lc-rs (examples/mldsa_rust_signatures.rs), so passing here
//! and in the web apps' copies means a signature made by either side verifies on the other:
//!
//! - account: `derive_account_mldsa_secret` gives the file's seed and public key for its root.
//! - signatures: a seed gives the same public key as noble's `ml_dsa65.keygen`; noble's
//!   signature (`signature`) and this crate's (`signature_rust`) verify, and nothing else does.
//! - pairs: `hybrid_verify` takes the web stack's pair and the pair with this crate's ML-DSA
//!   half, refuses either with the other half spoilt, and this crate's Ed25519 half is libsodium's.
//! - pq_keys_statements: an account's X-Wing and ML-DSA keys from one root, the account statement
//!   over them (the same bytes: `statement_sha256`), and both stacks' signatures of it, which
//!   `account_pq_keys_verify` takes for this account's keys only.
//!
//! The file's SHA-256 is pinned here and in the web apps' copies of it: change the file only on
//! purpose, and every copy with it.

use pingolin_crypto::keys::{Ed25519PublicKey, Ed25519SecretKey};
use pingolin_crypto::pq::{derive_account_xwing_secret, XWingPublicKey};
use pingolin_crypto::pq_sig::{
    account_pq_keys_statement, account_pq_keys_verify, derive_account_mldsa_secret, hybrid_sign, hybrid_verify,
    HybridSignature, MlDsaPublicKey, MlDsaSecretKey, ACCOUNT_MLDSA_SEED_CONTEXT,
};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("data/mldsa-vectors.json");
const VECTORS_SHA256: &str = "91e290d3c8616d703c2cda7007865e92248bb1a6a1aae6836d99c9f5da153afc";

fn cases(group: &str) -> Vec<serde_json::Value> {
    let all: serde_json::Value = serde_json::from_str(VECTORS).expect("json");
    all[group].as_array().expect(group).clone()
}

fn bytes(case: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().expect(field)).expect("hex")
}

fn array32(case: &serde_json::Value, field: &str) -> [u8; 32] {
    bytes(case, field).try_into().expect("32 bytes")
}

#[test]
fn the_file_is_the_one_pinned() {
    assert_eq!(hex::encode(Sha256::digest(VECTORS.as_bytes())), VECTORS_SHA256);
}

#[test]
fn an_account_key_derives_from_its_root_as_on_the_web() {
    let all = cases("account");
    assert_eq!(all.len(), 3);
    for case in all {
        let root = array32(&case, "pq_root");
        assert_eq!(blake3::derive_key(ACCOUNT_MLDSA_SEED_CONTEXT, &root).to_vec(), bytes(&case, "seed"));
        let public = derive_account_mldsa_secret(&root).public_key().unwrap();
        assert_eq!(public.as_bytes(), &bytes(&case, "pk")[..]);
    }
}

#[test]
fn signatures_from_either_side_verify_and_nothing_else_does() {
    let all = cases("signatures");
    assert_eq!(all.len(), 5);
    for case in all {
        let public = MlDsaSecretKey::from_seed(array32(&case, "seed")).public_key().unwrap();
        assert_eq!(public.as_bytes(), &bytes(&case, "pk")[..], "the same key as noble's keygen");
        let message = bytes(&case, "message");
        for field in ["signature", "signature_rust"] {
            let signature = bytes(&case, field);
            assert!(public.verify(&message, &signature), "{field}");
            let mut spoilt = signature.clone();
            spoilt[0] ^= 1;
            assert!(!public.verify(&message, &spoilt), "{field} spoilt");
            let mut other = message.clone();
            other.push(0);
            assert!(!public.verify(&other, &signature), "{field} over another message");
        }
        // A fresh signature made here verifies too (hedged: different bytes each time).
        let fresh = MlDsaSecretKey::from_seed(array32(&case, "seed")).sign(&message).unwrap();
        assert!(public.verify(&message, &fresh));
    }
}

#[test]
fn a_pair_from_either_side_verifies_and_needs_both_halves() {
    let all = cases("pairs");
    assert_eq!(all.len(), 2);
    for case in all {
        let ed_public = Ed25519PublicKey::from_bytes(array32(&case, "ed25519_pk"));
        let ml_public = MlDsaPublicKey::from_bytes(&bytes(&case, "mldsa_pk")).unwrap();
        let message = bytes(&case, "message");
        let ed25519: [u8; 64] = bytes(&case, "ed25519_signature").try_into().unwrap();
        for field in ["mldsa_signature", "mldsa_signature_rust"] {
            let pair = HybridSignature { ed25519, mldsa: bytes(&case, field) };
            assert!(hybrid_verify(&ed_public, &ml_public, &message, &pair), "{field}");
            let mut spoilt = pair.clone();
            spoilt.ed25519[5] ^= 1;
            assert!(!hybrid_verify(&ed_public, &ml_public, &message, &spoilt), "{field}: Ed25519 half spoilt");
            let mut spoilt = pair.clone();
            spoilt.mldsa[5] ^= 1;
            assert!(!hybrid_verify(&ed_public, &ml_public, &message, &spoilt), "{field}: ML-DSA half spoilt");
        }
        // Made here: the Ed25519 half is libsodium's byte for byte, the pair verifies.
        let made = hybrid_sign(
            &Ed25519SecretKey::from_bytes(array32(&case, "ed25519_seed")),
            &MlDsaSecretKey::from_seed(array32(&case, "mldsa_seed")),
            &message,
        )
        .unwrap();
        assert_eq!(made.ed25519, ed25519);
        assert!(hybrid_verify(&ed_public, &ml_public, &message, &made));
    }
}

#[test]
fn an_account_statement_is_the_same_bytes_and_verifies_from_either_side() {
    let all = cases("pq_keys_statements");
    assert_eq!(all.len(), 2);
    for case in all {
        let root = array32(&case, "pq_root");
        let kem = derive_account_xwing_secret(&root).public_key();
        assert_eq!(kem.as_bytes(), &bytes(&case, "kem_pk")[..], "the X-Wing key from the root");
        let mldsa_secret = derive_account_mldsa_secret(&root);
        let mldsa = mldsa_secret.public_key().unwrap();
        assert_eq!(mldsa.as_bytes(), &bytes(&case, "mldsa_pk")[..], "the ML-DSA key from the root");
        let user: [u8; 16] = bytes(&case, "user_id").try_into().unwrap();
        let sharing = array32(&case, "sharing_pk");
        let statement = account_pq_keys_statement(&user, &sharing, &kem, &mldsa);
        assert_eq!(hex::encode(Sha256::digest(&statement)), case["statement_sha256"].as_str().unwrap());
        let signer = Ed25519PublicKey::from_bytes(array32(&case, "signing_pk"));
        let ed25519: [u8; 64] = bytes(&case, "signature").try_into().unwrap();
        for field in ["mldsa_signature", "mldsa_signature_rust"] {
            let pair = HybridSignature { ed25519, mldsa: bytes(&case, field) };
            assert!(account_pq_keys_verify(&user, &sharing, &kem, &mldsa, &signer, &pair), "{field}");
            let mut other_user = user;
            other_user[0] ^= 1;
            assert!(!account_pq_keys_verify(&other_user, &sharing, &kem, &mldsa, &signer, &pair), "{field}: another account");
            let mut other_sharing = sharing;
            other_sharing[0] ^= 1;
            assert!(!account_pq_keys_verify(&user, &other_sharing, &kem, &mldsa, &signer, &pair), "{field}: another identity");
            let mut spoilt = pair.clone();
            spoilt.mldsa[9] ^= 1;
            assert!(!account_pq_keys_verify(&user, &sharing, &kem, &mldsa, &signer, &spoilt), "{field}: ML-DSA half spoilt");
        }
        let other_kem = XWingPublicKey::from_slice(&bytes(&cases("pq_keys_statements")[0], "kem_pk")).unwrap();
        if other_kem != kem {
            let pair = HybridSignature { ed25519, mldsa: bytes(&case, "mldsa_signature") };
            assert!(!account_pq_keys_verify(&user, &sharing, &other_kem, &mldsa, &signer, &pair), "another X-Wing key");
        }
        // Made here: the Ed25519 half is libsodium's byte for byte.
        let made = hybrid_sign(&Ed25519SecretKey::from_bytes(array32(&case, "signing_seed")), &mldsa_secret, &statement).unwrap();
        assert_eq!(made.ed25519, ed25519);
        assert!(account_pq_keys_verify(&user, &sharing, &kem, &mldsa, &signer, &made));
    }
}
