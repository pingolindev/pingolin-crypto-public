//! Vectors for Note content keys sealed to an X-Wing key (src/pq_note_share.rs): the
//! associated data, the seal made with fixed randomness, the signed digest and its
//! Ed25519 signature. Readers in other languages
//! (Note web) reproduce them.
//!
//! The file's SHA-256 is pinned here; copies of it pin the same value. Regenerate:
//! `WRITE_XWING_NOTE_SHARE_VECTORS=1 cargo test --test xwing_note_share_vectors`, then
//! update every pin.

use ed25519_dalek::{Signer, SigningKey};
use pingolin_crypto::pq::{seal_to_xwing_with_randomness, XWingSecretKey};
use pingolin_crypto::pq_note_share::{
    note_content_key_aad, note_share_xwing_signature_digest, open_note_content_key, DOMAIN_NOTE_SHARE_INVITE_XWING,
    NOTE_CONTENT_KEY_XWING_CONTEXT,
};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/xwing-note-share-vectors.json");
const VECTORS_SHA256: &str = "d9efa6c1acb8096ca41c892c8d1a6cdf5f3c42f6de6aa5e6dabb7c4932bcffb4";

struct Case {
    seed: [u8; 32],
    sender: [u8; 16],
    recipient: [u8; 16],
    item_id: [u8; 16],
    generation: u32,
    content_key: [u8; 32],
    eseed: [u8; 64],
    nonce: [u8; 24],
    signing_seed: [u8; 32],
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            seed: [0x13; 32],
            sender: [0xa4; 16],
            recipient: [0xb5; 16],
            item_id: [0xc6; 16],
            generation: 1,
            content_key: [0x52; 32],
            eseed: [0x5c; 64],
            nonce: [0x26; 24],
            signing_seed: [0x79; 32],
        },
        Case {
            seed: [0x31; 32],
            sender: [0x4a; 16],
            recipient: [0x5b; 16],
            item_id: [0x6c; 16],
            generation: 0xfedc_ba98,
            content_key: [0x25; 32],
            eseed: [0xc5; 64],
            nonce: [0x62; 24],
            signing_seed: [0x97; 32],
        },
    ]
}

fn compute(case: &Case) -> serde_json::Value {
    let secret = XWingSecretKey::from_bytes(case.seed);
    let kem = secret.public_key();
    let aad = note_content_key_aad(&case.item_id, case.generation, &case.recipient);
    let seal = seal_to_xwing_with_randomness(
        &kem,
        &case.content_key,
        NOTE_CONTENT_KEY_XWING_CONTEXT,
        &aad,
        &case.eseed,
        &case.nonce,
    )
    .unwrap();
    let opened = open_note_content_key(&secret, &seal, &case.item_id, case.generation, &case.recipient).unwrap();
    assert_eq!(*opened, case.content_key);
    let digest =
        note_share_xwing_signature_digest(&case.sender, &case.recipient, &case.item_id, case.generation, &seal, &kem);
    let signature = SigningKey::from_bytes(&case.signing_seed).sign(&digest);
    serde_json::json!({
        "context": NOTE_CONTENT_KEY_XWING_CONTEXT,
        "domain": DOMAIN_NOTE_SHARE_INVITE_XWING,
        "seed": hex::encode(case.seed),
        "kem_pk": hex::encode(kem.as_bytes()),
        "sender": hex::encode(case.sender),
        "recipient": hex::encode(case.recipient),
        "item_id": hex::encode(case.item_id),
        "generation": case.generation,
        "content_key": hex::encode(case.content_key),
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
        "about": "Note content keys sealed to an X-Wing key (pingolin-crypto src/pq_note_share.rs; docs security/post-quantum.md, section 6).",
        "cases": cases().iter().map(compute).collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&doc).unwrap() + "\n"
}

#[test]
fn vectors_match_the_pinned_file() {
    let now = document();
    if std::env::var("WRITE_XWING_NOTE_SHARE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(PATH, &now).unwrap();
        println!("wrote {PATH}, sha256 {}", hex::encode(Sha256::digest(now.as_bytes())));
        return;
    }
    let file = std::fs::read_to_string(PATH).expect("the vector file");
    assert_eq!(hex::encode(Sha256::digest(file.as_bytes())), VECTORS_SHA256, "the pinned vector file");
    assert_eq!(file, now, "the code no longer reproduces the vectors");
}
