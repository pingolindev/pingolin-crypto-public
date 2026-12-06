//! Vectors for Track circle keys sealed to an X-Wing key (src/pq_wrap.rs): the
//! associated data, the seal made with fixed randomness, the signed digest and
//! its Ed25519 signature. Readers in other languages (Track web, the SDK)
//! reproduce them.
//!
//! The file's SHA-256 is pinned here; copies of it pin the same value. Regenerate:
//! `WRITE_XWING_WRAP_VECTORS=1 cargo test --test xwing_wrap_vectors`, then update
//! every pin.

use ed25519_dalek::{Signer, SigningKey};
use pingolin_crypto::pq::{seal_to_xwing_with_randomness, XWingSecretKey};
use pingolin_crypto::pq_wrap::{
    circle_key_wrap_aad, open_circle_key, xwing_wrap_signature_digest, CIRCLE_KEY_WRAP_XWING_CONTEXT,
    DOMAIN_CIRCLE_INVITE_WRAP_XWING, DOMAIN_CIRCLE_MEMBER_WRAP_XWING, PERSONAL_KEY_COPY_XWING_CONTEXT,
};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/xwing-wrap-vectors.json");
const VECTORS_SHA256: &str = "e709599b38ab5d263170d8388a798fbff28e9dd972a916eab2c218137719c9b5";

struct Case {
    context: &'static str,
    domain: &'static str,
    with_circle: bool,
    seed: [u8; 32],
    sender: [u8; 16],
    recipient: [u8; 16],
    circle_id: [u8; 16],
    key_version: u32,
    circle_key: [u8; 32],
    eseed: [u8; 64],
    nonce: [u8; 24],
    signing_seed: [u8; 32],
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            context: CIRCLE_KEY_WRAP_XWING_CONTEXT,
            domain: DOMAIN_CIRCLE_MEMBER_WRAP_XWING,
            with_circle: true,
            seed: [0x11; 32],
            sender: [0xa1; 16],
            recipient: [0xb2; 16],
            circle_id: [0xc3; 16],
            key_version: 7,
            circle_key: [0x42; 32],
            eseed: [0x5a; 64],
            nonce: [0x24; 24],
            signing_seed: [0x77; 32],
        },
        Case {
            context: PERSONAL_KEY_COPY_XWING_CONTEXT,
            domain: DOMAIN_CIRCLE_INVITE_WRAP_XWING,
            with_circle: false,
            seed: [0x22; 32],
            sender: [0xd4; 16],
            recipient: [0xd4; 16],
            circle_id: [0xe5; 16],
            key_version: 0xfedc_ba98,
            circle_key: [0x99; 32],
            eseed: [0x6b; 64],
            nonce: [0x35; 24],
            signing_seed: [0x88; 32],
        },
    ]
}

fn compute(case: &Case) -> serde_json::Value {
    let secret = XWingSecretKey::from_bytes(case.seed);
    let kem = secret.public_key();
    let aad = circle_key_wrap_aad(&case.circle_id, case.key_version, &case.recipient);
    let seal = seal_to_xwing_with_randomness(&kem, &case.circle_key, case.context, &aad, &case.eseed, &case.nonce)
        .unwrap();
    let opened =
        open_circle_key(&secret, &seal, case.context, &case.circle_id, case.key_version, &case.recipient).unwrap();
    assert_eq!(*opened, case.circle_key);
    let circle = case.with_circle.then_some(&case.circle_id);
    let digest = xwing_wrap_signature_digest(
        case.domain, &case.sender, &case.recipient, circle, None, case.key_version, &seal, &kem,
    );
    let signature = SigningKey::from_bytes(&case.signing_seed).sign(&digest);
    serde_json::json!({
        "context": case.context,
        "domain": case.domain,
        "seed": hex::encode(case.seed),
        "kem_pk": hex::encode(kem.as_bytes()),
        "sender": hex::encode(case.sender),
        "recipient": hex::encode(case.recipient),
        "circle_id": hex::encode(case.circle_id),
        "circle_in_digest": case.with_circle,
        "key_version": case.key_version,
        "circle_key": hex::encode(case.circle_key),
        "eseed": hex::encode(case.eseed),
        "nonce": hex::encode(case.nonce),
        "aad": hex::encode(&aad),
        "seal": hex::encode(&seal),
        "digest": hex::encode(digest),
        "signing_seed": hex::encode(case.signing_seed),
        "signing_pk": hex::encode(SigningKey::from_bytes(&case.signing_seed).verifying_key().to_bytes()),
        "signature": hex::encode(signature.to_bytes()),
    })
}

fn document() -> String {
    let doc = serde_json::json!({
        "about": "Track circle keys sealed to an X-Wing key (pingolin-crypto src/pq_wrap.rs; docs security/post-quantum.md, section 6).",
        "cases": cases().iter().map(compute).collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&doc).unwrap() + "\n"
}

#[test]
fn vectors_match_the_pinned_file() {
    let now = document();
    if std::env::var("WRITE_XWING_WRAP_VECTORS").as_deref() == Ok("1") {
        std::fs::write(PATH, &now).unwrap();
        println!("wrote {PATH}, sha256 {}", hex::encode(Sha256::digest(now.as_bytes())));
        return;
    }
    let file = std::fs::read_to_string(PATH).expect("the vector file");
    assert_eq!(hex::encode(Sha256::digest(file.as_bytes())), VECTORS_SHA256, "the pinned vector file");
    assert_eq!(file, now, "the code no longer reproduces the vectors");
}
