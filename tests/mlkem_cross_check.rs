//! The post-quantum half of every seal, cross-checked against a second implementation.
//!
//! X-Wing's ML-KEM-768 is RustCrypto's `ml-kem`, reached through `x-wing`. Neither crate has had
//! an independent audit (both READMEs say so), and everything sealed with X-Wing alone rests on
//! them. aws-lc-rs, which this crate already links for ML-DSA, carries AWS-LC's ML-KEM-768, the
//! implementation in its FIPS module. These tests encapsulate with one and decapsulate with the
//! other, both ways, on fresh keys each run, and work X-Wing's combiner out here from the draft's
//! formula, so a slip in RustCrypto's ML-KEM arithmetic, in its key or ciphertext encodings or in
//! the combiner shows as a mismatch.
//!
//! They compare results only. They say nothing about timing or other side channels, and they are
//! no audit. X-Wing being a hybrid is what bounds a flaw there: the X25519 half still holds.
#![cfg(feature = "mldsa")]

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use kem::Decapsulate;
use pingolin_crypto::pq::generate_xwing_keypair;
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};

const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;
const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;
/// draft-connolly-cfrg-xwing-kem-06: XWingLabel.
const X_WING_LABEL: &[u8; 6] = br"\.//^\";
const ROUNDS: usize = 25;

/// draft-connolly-cfrg-xwing-kem-06, Combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(X_WING_LABEL);
    hasher.finalize().into()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    bytes
}

/// AWS-LC encapsulates to the ML-KEM key this crate derived from a seed; this crate's X-Wing
/// decapsulation must arrive at the secret the draft's combiner gives.
#[test]
fn what_aws_lc_encapsulates_this_crate_decapsulates() {
    for _ in 0..ROUNDS {
        let (secret, public) = generate_xwing_keypair();
        let (pk_m, pk_x) = public.as_bytes().split_at(ML_KEM_768_PUBLIC_KEY_BYTES);

        // AWS-LC runs FIPS 203's encapsulation key check on import: it must take the key.
        let ek_m = EncapsulationKey::new(&ML_KEM_768, pk_m).expect("AWS-LC takes the ML-KEM key");
        let (ct_m, ss_m) = ek_m.encapsulate().expect("AWS-LC encapsulates");
        let ephemeral = StaticSecret::from(random::<32>());
        let ct_x = PublicKey::from(&ephemeral);
        let pk_x_key = PublicKey::from(<[u8; 32]>::try_from(pk_x).expect("32 bytes"));
        let ss_x = ephemeral.diffie_hellman(&pk_x_key);
        let expected = combiner(ss_m.as_ref(), ss_x.as_bytes(), ct_x.as_bytes(), pk_x);

        let mut ciphertext = Vec::with_capacity(x_wing::CIPHERTEXT_SIZE);
        ciphertext.extend_from_slice(ct_m.as_ref());
        ciphertext.extend_from_slice(ct_x.as_bytes());
        let ciphertext: x_wing::Ciphertext = ciphertext.as_slice().try_into().expect("1120 bytes");
        let shared = x_wing::DecapsulationKey::from(*secret.as_bytes()).decapsulate(&ciphertext);
        assert_eq!(shared.as_slice(), expected);
    }
}

/// This crate's X-Wing encapsulates to a key whose ML-KEM half AWS-LC made; AWS-LC's
/// decapsulation and the draft's combiner must arrive at the same secret.
#[test]
fn what_this_crate_encapsulates_aws_lc_decapsulates() {
    for _ in 0..ROUNDS {
        let dk_m = DecapsulationKey::generate(&ML_KEM_768).expect("AWS-LC makes a key");
        let pk_m = dk_m.encapsulation_key().expect("its public half").key_bytes().expect("as bytes");
        let sk_x = StaticSecret::from(random::<32>());
        let pk_x = PublicKey::from(&sk_x);
        let mut public = Vec::with_capacity(x_wing::ENCAPSULATION_KEY_SIZE);
        public.extend_from_slice(pk_m.as_ref());
        public.extend_from_slice(pk_x.as_bytes());

        // RustCrypto runs the same key check: it must take AWS-LC's key.
        let ek = x_wing::EncapsulationKey::try_from(public.as_slice()).expect("x-wing takes AWS-LC's key");
        let (ciphertext, shared) = ek.encapsulate_deterministic(&random::<64>().into());
        let (ct_m, ct_x) = ciphertext.as_slice().split_at(ML_KEM_768_CIPHERTEXT_BYTES);

        let ss_m = dk_m.decapsulate(Ciphertext::from(ct_m)).expect("AWS-LC decapsulates");
        let ct_x_key = PublicKey::from(<[u8; 32]>::try_from(ct_x).expect("32 bytes"));
        let ss_x = sk_x.diffie_hellman(&ct_x_key);
        assert_eq!(shared.as_slice(), combiner(ss_m.as_ref(), ss_x.as_bytes(), ct_x, pk_x.as_bytes()));
    }
}

/// A ciphertext with one bit changed never decapsulates to the secret it was made with (FIPS
/// 203's implicit rejection for the ML-KEM part, the combiner for the X25519 part).
#[test]
fn a_spoilt_ciphertext_never_gives_the_real_secret() {
    for _ in 0..ROUNDS {
        let (secret, public) = generate_xwing_keypair();
        let ek = x_wing::EncapsulationKey::try_from(public.as_bytes()).expect("own key");
        let (ciphertext, shared) = ek.encapsulate_deterministic(&random::<64>().into());
        let mut spoilt = ciphertext.as_slice().to_vec();
        spoilt[usize::from(random::<2>()[0]) * 4] ^= 0x01;
        let spoilt_ct: x_wing::Ciphertext = spoilt.as_slice().try_into().expect("1120 bytes");
        let rejected = x_wing::DecapsulationKey::from(*secret.as_bytes()).decapsulate(&spoilt_ct);
        assert_ne!(rejected.as_slice(), shared.as_slice());
    }
}
