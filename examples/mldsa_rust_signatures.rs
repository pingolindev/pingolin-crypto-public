//! Adds signatures made here (aws-lc-rs) to an ML-DSA vectors file made by the web apps' stack:
//! `signature_rust` for each pure ML-DSA-65 case, and `mldsa_signature_rust` for each hybrid
//! pair and each account statement (whose bytes it makes here and checks against the file's
//! `statement_sha256`). The web apps' tests verify them, as tests/mldsa_vectors.rs verifies the
//! web stack's. Hedged, so a signature already in the file is kept and only missing ones are
//! made.
//!
//!     cargo run --example mldsa_rust_signatures <in.json> <out.json>

use pingolin_crypto::pq::XWingPublicKey;
use pingolin_crypto::pq_sig::{account_pq_keys_statement, derive_account_mldsa_secret, MlDsaPublicKey, MlDsaSecretKey};
use sha2::{Digest, Sha256};

fn bytes(case: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().expect(field)).expect("hex")
}

fn array<const N: usize>(case: &serde_json::Value, field: &str) -> [u8; N] {
    bytes(case, field).try_into().expect("length")
}

fn add(case: &mut serde_json::Value, field: &str, sign: impl FnOnce(&serde_json::Value) -> Vec<u8>) {
    if case.get(field).is_none() {
        let signature = sign(case);
        case[field] = serde_json::Value::String(hex::encode(signature));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (input, output) = (&args[1], &args[2]);
    let mut all: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(input).expect("read")).expect("json");
    for case in all["signatures"].as_array_mut().expect("signatures") {
        add(case, "signature_rust", |c| MlDsaSecretKey::from_seed(array(c, "seed")).sign(&bytes(c, "message")).expect("sign"));
    }
    for case in all["pairs"].as_array_mut().expect("pairs") {
        add(case, "mldsa_signature_rust", |c| {
            MlDsaSecretKey::from_seed(array(c, "mldsa_seed")).sign(&bytes(c, "message")).expect("sign")
        });
    }
    for case in all["pq_keys_statements"].as_array_mut().expect("pq_keys_statements") {
        add(case, "mldsa_signature_rust", |c| {
            let secret = derive_account_mldsa_secret(&array(c, "pq_root"));
            let statement = account_pq_keys_statement(
                &array(c, "user_id"),
                &array(c, "sharing_pk"),
                &XWingPublicKey::from_slice(&bytes(c, "kem_pk")).expect("X-Wing key"),
                &MlDsaPublicKey::from_bytes(&bytes(c, "mldsa_pk")).expect("ML-DSA key"),
            );
            assert_eq!(hex::encode(Sha256::digest(&statement)), c["statement_sha256"].as_str().expect("sha256"), "the same statement bytes");
            secret.sign(&statement).expect("sign")
        });
    }
    std::fs::write(output, serde_json::to_string_pretty(&all).expect("json") + "\n").expect("write");
}
