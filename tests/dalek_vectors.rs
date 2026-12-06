//! Known answers for the X25519 and Ed25519 code paths, pinned so a change of
//! the underlying dalek crates (curve25519-dalek 4 -> 5, x25519-dalek 2 -> 3,
//! ed25519-dalek 2 -> 3) cannot change a key, a shared secret, a signature or
//! the ability to open a wrapped key made before the change.
//!
//! The X25519 and Ed25519 values are the published test vectors (RFC 7748
//! section 6.1, RFC 8032 section 7.1 tests 1-3). The sharing vector was
//! produced by this crate on x25519-dalek 2.0.1 / curve25519-dalek 4.1.3
//! (`print_sharing_vector` below), so it pins cross-version compatibility of
//! `encrypt_for_recipient` / `decrypt_from_sender`.

use pingolin_crypto::asymmetric::{sign, verify, x25519_diffie_hellman};
use pingolin_crypto::keys::{
    EncryptedBlob, Ed25519PublicKey, Ed25519SecretKey, Nonce, Signature, SymmetricKey,
    X25519PublicKey, X25519SecretKey,
};
use pingolin_crypto::sharing::decrypt_from_sender;

fn h<const N: usize>(s: &str) -> [u8; N] {
    let v = hex::decode(s).expect("hex");
    v.try_into().expect("length")
}

fn base_point() -> X25519PublicKey {
    let mut u = [0u8; 32];
    u[0] = 9;
    X25519PublicKey::from_bytes(u)
}

// RFC 7748, section 6.1.
const ALICE_PRIV: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUB: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_PRIV: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

#[test]
fn x25519_public_keys_match_rfc7748() {
    let alice = X25519SecretKey::from_bytes(h(ALICE_PRIV));
    let bob = X25519SecretKey::from_bytes(h(BOB_PRIV));
    assert_eq!(hex::encode(x25519_diffie_hellman(&alice, &base_point())), ALICE_PUB);
    assert_eq!(hex::encode(x25519_diffie_hellman(&bob, &base_point())), BOB_PUB);
}

#[test]
fn x25519_shared_secret_matches_rfc7748_both_ways() {
    let alice = X25519SecretKey::from_bytes(h(ALICE_PRIV));
    let bob = X25519SecretKey::from_bytes(h(BOB_PRIV));
    let alice_pub = X25519PublicKey::from_bytes(h(ALICE_PUB));
    let bob_pub = X25519PublicKey::from_bytes(h(BOB_PUB));
    assert_eq!(hex::encode(x25519_diffie_hellman(&alice, &bob_pub)), SHARED);
    assert_eq!(hex::encode(x25519_diffie_hellman(&bob, &alice_pub)), SHARED);
}

// RFC 8032, section 7.1, tests 1-3: (secret key, public key, message, signature).
const ED25519: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

#[test]
fn ed25519_signatures_match_rfc8032() {
    for (sk, pk, msg, sig) in ED25519 {
        let message = hex::decode(msg).unwrap();
        let signature = sign(&Ed25519SecretKey::from_bytes(h(sk)), &message);
        assert_eq!(hex::encode(signature.0), sig, "signature for message {msg:?}");
        let public = Ed25519PublicKey::from_bytes(h(pk));
        verify(&public, &message, &Signature::from_bytes(h(sig))).expect("verifies");
        let mut tampered = h::<64>(sig);
        tampered[0] ^= 1;
        assert!(verify(&public, &message, &Signature::from_bytes(tampered)).is_err());
    }
}

// Produced on x25519-dalek 2.0.1 / curve25519-dalek 4.1.3 by `print_sharing_vector`.
const SHARING_RECIPIENT_SECRET: &str =
    "a8abababababababababababababababababababababababababababababab6b";
const SHARING_KEY: &str = "2424242424242424242424242424242424242424242424242424242424242424";
const SHARING_KEY_ID: &str = "dalek-vector-v1";
const SHARING_EPHEMERAL_PUBLIC: &str = "54cbee8a749c5dcbd01c7e6d5bae664767d48d60a633edbe4608b2020c6f3f11";
const SHARING_NONCE: &str = "d4257202df321747090904739bdcba1de9cdc2a359a63638";
const SHARING_CIPHERTEXT: &str = "0639b6b5b7c3706d523ec1e7c52d3bb03449129170475616e49283c95628d0cb203576ef1c3f86af63355b29784ed7d4";

#[test]
fn a_key_wrapped_before_the_upgrade_still_opens() {
    let blob = EncryptedBlob::new(
        Nonce::from_bytes(h(SHARING_NONCE)),
        hex::decode(SHARING_CIPHERTEXT).unwrap(),
        SHARING_KEY_ID,
    );
    let opened = decrypt_from_sender(
        &blob,
        &X25519PublicKey::from_bytes(h(SHARING_EPHEMERAL_PUBLIC)),
        &X25519SecretKey::from_bytes(h(SHARING_RECIPIENT_SECRET)),
    )
    .expect("opens");
    assert_eq!(hex::encode(opened.as_bytes()), SHARING_KEY);
}

#[test]
#[ignore = "prints a fresh sharing vector; run once on the old crates to pin it"]
fn print_sharing_vector() {
    use pingolin_crypto::sharing::encrypt_for_recipient;
    let recipient = X25519SecretKey::from_bytes(h(SHARING_RECIPIENT_SECRET));
    let recipient_public = X25519PublicKey::from_bytes(x25519_diffie_hellman(&recipient, &base_point()));
    let key = SymmetricKey::from_bytes(h(SHARING_KEY));
    let (ephemeral, blob) = encrypt_for_recipient(&key, &recipient_public, SHARING_KEY_ID).unwrap();
    println!("EPHEMERAL={}", hex::encode(ephemeral.0));
    println!("NONCE={}", hex::encode(blob.nonce.0));
    println!("CIPHERTEXT={}", hex::encode(&blob.ciphertext));
}
