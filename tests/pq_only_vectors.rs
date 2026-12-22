//! Known answers for the post-quantum-only statement (src/pq_sig.rs
//! `account_pq_only_statement`), from tests/data/pq-only-vectors.json. The file was
//! made with the web apps' stack (@noble/post-quantum, @noble/hashes' BLAKE3, libsodium's Ed25519
//! and X-Wing), then given ML-DSA
//! signatures made here with aws-lc-rs (examples/mldsa_rust_signatures.rs). Passing here and in
//! the web apps' copies means both sides build the same bytes from the same account, and a
//! statement signed by either verifies on the other:
//!
//! - an account's X-Wing and ML-DSA keys derive from its root as the file says;
//! - the statement for each product is the same bytes (`statement_sha256`);
//! - the web stack's pair (`signature`, `mldsa_signature`) and the pair with this crate's ML-DSA
//!   half (`mldsa_signature_rust`) verify for that product, account and identity, and for no other.
//!
//! The file's SHA-256 is pinned here and in every copy: change the file only on purpose, and
//! every copy with it.

#![cfg(feature = "mldsa")]

use pingolin_crypto::keys::{Ed25519PublicKey, Ed25519SecretKey};
use pingolin_crypto::pq::{derive_account_xwing_secret, generate_xwing_keypair};
use pingolin_crypto::pq_sig::{
    account_pq_keys_statement, account_pq_only_statement, account_pq_only_verify, derive_account_mldsa_secret,
    hybrid_sign, HybridSignature, MlDsaSecretKey, PqOnlyProduct,
};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("data/pq-only-vectors.json");
const VECTORS_SHA256: &str = "dc983bbec170e88b342d05b9a33b8871c3fb794a9295afe75ed0cfd62246f7eb";

fn cases() -> Vec<serde_json::Value> {
    let all: serde_json::Value = serde_json::from_str(VECTORS).expect("json");
    all["pq_only_statements"].as_array().expect("pq_only_statements").clone()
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
fn both_products_are_covered_for_two_accounts() {
    let products: Vec<String> = cases().iter().map(|c| c["product"].as_str().unwrap().to_string()).collect();
    assert_eq!(products, ["track", "note", "track", "note"]);
    let all = cases();
    assert_eq!(all[0]["user_id"], all[1]["user_id"], "one account, both products");
    assert_ne!(all[0]["user_id"], all[2]["user_id"], "then another account");
    assert_ne!(all[0]["statement_sha256"], all[1]["statement_sha256"], "a statement per product");
}

#[test]
fn a_statement_is_the_same_bytes_and_verifies_from_either_side() {
    for case in cases() {
        let product = PqOnlyProduct::parse(case["product"].as_str().unwrap()).expect("a product");
        let other_product = if product == PqOnlyProduct::Track { PqOnlyProduct::Note } else { PqOnlyProduct::Track };
        let root = array32(&case, "pq_root");
        let kem = derive_account_xwing_secret(&root).public_key();
        assert_eq!(kem.as_bytes(), &bytes(&case, "kem_pk")[..], "the X-Wing key from the root");
        let mldsa_secret = derive_account_mldsa_secret(&root);
        let mldsa = mldsa_secret.public_key().unwrap();
        assert_eq!(mldsa.as_bytes(), &bytes(&case, "mldsa_pk")[..], "the ML-DSA key from the root");
        let user: [u8; 16] = bytes(&case, "user_id").try_into().unwrap();
        let sharing = array32(&case, "sharing_pk");

        let statement = account_pq_only_statement(product, &user, &sharing, &kem, &mldsa);
        assert_eq!(hex::encode(Sha256::digest(&statement)), case["statement_sha256"].as_str().unwrap());
        assert!(statement.starts_with(format!("pingolin.sig.v1.account_pq_only.{}\0", product.label()).as_bytes()));

        let signer = Ed25519PublicKey::from_bytes(array32(&case, "signing_pk"));
        let ed25519: [u8; 64] = bytes(&case, "signature").try_into().unwrap();
        for field in ["mldsa_signature", "mldsa_signature_rust"] {
            let pair = HybridSignature { ed25519, mldsa: bytes(&case, field) };
            assert_eq!(pair.mldsa.len(), 3309, "{field}");
            assert!(account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &pair), "{field}");
            assert!(
                !account_pq_only_verify(other_product, &user, &sharing, &kem, &mldsa, &signer, &pair),
                "{field}: the other product"
            );
            let mut other_user = user;
            other_user[0] ^= 1;
            assert!(!account_pq_only_verify(product, &other_user, &sharing, &kem, &mldsa, &signer, &pair), "{field}: another account");
            let mut other_sharing = sharing;
            other_sharing[0] ^= 1;
            assert!(!account_pq_only_verify(product, &user, &other_sharing, &kem, &mldsa, &signer, &pair), "{field}: another identity");
            let (_, other_kem) = generate_xwing_keypair();
            assert!(!account_pq_only_verify(product, &user, &sharing, &other_kem, &mldsa, &signer, &pair), "{field}: another X-Wing key");
            let other_mldsa = MlDsaSecretKey::from_seed([7u8; 32]).public_key().unwrap();
            assert!(!account_pq_only_verify(product, &user, &sharing, &kem, &other_mldsa, &signer, &pair), "{field}: another ML-DSA key");
            let mut spoilt = pair.clone();
            spoilt.mldsa[9] ^= 1;
            assert!(!account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &spoilt), "{field}: ML-DSA half spoilt");
            let mut spoilt = pair.clone();
            spoilt.ed25519[9] ^= 1;
            assert!(!account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &spoilt), "{field}: Ed25519 half spoilt");
            let alone = HybridSignature { ed25519, mldsa: Vec::new() };
            assert!(!account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &alone), "{field}: the Ed25519 half alone");
        }

        // Made here: the Ed25519 half is libsodium's byte for byte, and the pair verifies.
        let signing = Ed25519SecretKey::from_bytes(array32(&case, "signing_seed"));
        let made = hybrid_sign(&signing, &mldsa_secret, &statement).unwrap();
        assert_eq!(made.ed25519, ed25519);
        assert!(account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &made));
        // The account's key statement, signed by the same two keys, is not this statement.
        let keys = hybrid_sign(&signing, &mldsa_secret, &account_pq_keys_statement(&user, &sharing, &kem, &mldsa)).unwrap();
        assert!(!account_pq_only_verify(product, &user, &sharing, &kem, &mldsa, &signer, &keys));
    }
}
