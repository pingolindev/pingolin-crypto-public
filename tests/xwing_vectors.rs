//! Known answers for the X-Wing code path (src/pq.rs), from
//! tests/data/xwing-vectors.json. The file was made with libsodium 1.0.22
//! (libsodium-wrappers 0.8.4) and @noble/hashes' BLAKE3, the web apps' stack,
//! so passing here means a seal made by either side opens on the other:
//!
//! - kem: a seed gives the same public key, and the same encapsulation
//!   randomness gives the same ciphertext and shared secret, as libsodium's
//!   `crypto_kem_xwing_*`; libsodium's ciphertexts decapsulate here.
//! - seal: `seal_to_xwing` with the file's randomness and nonce makes the
//!   file's bytes, and `open_from_xwing` opens them.
//! - account: `derive_account_pq_root` and `derive_account_xwing_secret` give
//!   the file's root, seed and key.
//! - kem_key_statements: `account_kem_key_statement` makes the bytes the file's
//!   Ed25519 signature (libsodium) covers.
//!
//! The file's SHA-256 is pinned here and in the web apps' copies of it: change
//! the file only on purpose, and every copy with it.

use kem::{Decapsulate, Decapsulator};
use pingolin_crypto::asymmetric::verify;
use pingolin_crypto::keys::{Ed25519PublicKey, Signature};
use pingolin_crypto::pq::{
    account_kem_key_statement, derive_account_pq_root, derive_account_xwing_secret,
    open_from_xwing, seal_to_xwing_with_randomness, XWingPublicKey, XWingSecretKey,
};
use sha2::{Digest, Sha256};
use x_wing::{DecapsulationKey, KeyExport};

const VECTORS: &str = include_str!("data/xwing-vectors.json");
const VECTORS_SHA256: &str = "979ae405118456ba4a959d1535bbc5495ead98931b2d9a9e11a29dc60bde1692";

fn cases(group: &str) -> Vec<serde_json::Value> {
    let all: serde_json::Value = serde_json::from_str(VECTORS).expect("json");
    all[group].as_array().expect(group).clone()
}

fn bytes(case: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().expect(field)).expect("hex")
}

fn array<const N: usize>(case: &serde_json::Value, field: &str) -> [u8; N] {
    bytes(case, field).try_into().expect("length")
}

#[test]
fn vector_file_is_the_pinned_one() {
    assert_eq!(
        hex::encode(Sha256::digest(VECTORS.as_bytes())),
        VECTORS_SHA256
    );
}

#[test]
fn kem_matches_libsodium() {
    let kem = cases("kem");
    assert_eq!(kem.len(), 4);
    for (i, case) in kem.iter().enumerate() {
        let secret = XWingSecretKey::from_bytes(array(case, "seed"));
        assert_eq!(secret.public_key().as_bytes(), bytes(case, "pk"), "pk {i}");

        let dk = DecapsulationKey::from(array::<32>(case, "seed"));
        let eseed: [u8; 64] = array(case, "eseed");
        let (ct, ss) = dk
            .encapsulation_key()
            .encapsulate_deterministic(&eseed.into());
        assert_eq!(ct.as_slice(), bytes(case, "ct"), "ct {i}");
        assert_eq!(ss.as_slice(), bytes(case, "ss"), "ss {i}");

        let libsodium_ct: x_wing::Ciphertext = bytes(case, "ct").as_slice().try_into().unwrap();
        assert_eq!(
            dk.decapsulate(&libsodium_ct).as_slice(),
            bytes(case, "ss"),
            "decapsulate {i}"
        );
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            bytes(case, "pk")
        );
    }
}

#[test]
fn seal_matches_the_web_construction() {
    let seal = cases("seal");
    assert_eq!(seal.len(), 5);
    for (i, case) in seal.iter().enumerate() {
        let context = case["context"].as_str().unwrap();
        let aad = bytes(case, "aad");
        let payload = bytes(case, "payload");
        let secret = XWingSecretKey::from_bytes(array(case, "seed"));
        let public = XWingPublicKey::from_slice(&bytes(case, "pk")).unwrap();
        assert_eq!(secret.public_key(), public, "pk {i}");

        let sealed = seal_to_xwing_with_randomness(
            &public,
            &payload,
            context,
            &aad,
            &array(case, "eseed"),
            &array(case, "nonce"),
        )
        .unwrap();
        assert_eq!(sealed, bytes(case, "sealed"), "sealed {i}");

        let opened = open_from_xwing(&secret, &bytes(case, "sealed"), context, &aad).unwrap();
        assert_eq!(&opened[..], &payload[..], "open {i}");
        assert!(open_from_xwing(&secret, &sealed, "pingolin.wrong.xwing.v1", &aad).is_err());
    }
}

#[test]
fn account_keys_are_derived_from_the_master_key() {
    let account = cases("account");
    assert_eq!(account.len(), 3);
    for (i, case) in account.iter().enumerate() {
        let root = derive_account_pq_root(&array(case, "master_key"));
        assert_eq!(*root, array::<32>(case, "pq_root"), "root {i}");
        let secret = derive_account_xwing_secret(&root);
        assert_eq!(secret.as_bytes(), &array::<32>(case, "seed"), "seed {i}");
        assert_eq!(secret.public_key().as_bytes(), bytes(case, "pk"), "pk {i}");
    }
}

#[test]
fn kem_key_statement_matches_and_verifies() {
    let statements = cases("kem_key_statements");
    assert_eq!(statements.len(), 3);
    for (i, case) in statements.iter().enumerate() {
        let kem = XWingPublicKey::from_slice(&bytes(case, "kem_pk")).unwrap();
        let statement =
            account_kem_key_statement(&array(case, "user_id"), &array(case, "sharing_pk"), &kem);
        assert_eq!(
            hex::encode(Sha256::digest(&statement)),
            case["statement_sha256"].as_str().unwrap(),
            "statement {i}"
        );
        let signer = Ed25519PublicKey::from_bytes(array(case, "signing_pk"));
        let signature = Signature::from_bytes(array(case, "signature"));
        assert!(
            verify(&signer, &statement, &signature).is_ok(),
            "signature {i}"
        );
        let mut other = statement.clone();
        other[40] ^= 1;
        assert!(verify(&signer, &other, &signature).is_err());
    }
}
