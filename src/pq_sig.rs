//! Post-quantum signatures: an account's ML-DSA-65 key (FIPS 204), derived from its
//! post-quantum root as its X-Wing key is, and a hybrid signature: an Ed25519 signature and an
//! ML-DSA-65 signature of the same message.
//!
//! Every message signed this way is a domain-separated digest or statement, as the Ed25519
//! signatures already are, so the two halves need no binding of their own. A reader that knows
//! the signer's ML-DSA key requires both halves to verify ([`hybrid_verify`]), so a flaw in either
//! one cannot weaken the other; a reader that does not know it checks the Ed25519 half alone, as
//! every reader does today.
//!
//! ML-DSA is aws-lc-rs's (the AWS-LC FIPS module; stable since aws-lc-rs 1.18): pure ML-DSA-65
//! with an empty context, hedged (fresh randomness for each signature), as @noble/post-quantum
//! signs on the web. tests/mldsa_vectors.rs checks that both make the same key from a seed and
//! verify each other's signatures.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::{Ed25519PublicKey, Ed25519SecretKey};
use crate::pq::XWingPublicKey;

/// `derive_key` context for an account's ML-DSA-65 seed, under its post-quantum root.
pub const ACCOUNT_MLDSA_SEED_CONTEXT: &str = "pingolin.account.mldsa_seed.v1";
/// ML-DSA-65 seed size (FIPS 204's xi).
pub const MLDSA_SEED_BYTES: usize = 32;
/// ML-DSA-65 public key size.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature size.
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// An ML-DSA-65 secret key: the 32-byte seed the key pair expands from (FIPS 204
/// `ML-DSA.KeyGen_internal`). Wiped on drop; the expanded key lives only for one call.
pub struct MlDsaSecretKey(Zeroizing<[u8; MLDSA_SEED_BYTES]>);

impl MlDsaSecretKey {
    /// The key whose seed is `seed`.
    pub fn from_seed(seed: [u8; MLDSA_SEED_BYTES]) -> Self {
        Self(Zeroizing::new(seed))
    }

    fn key_pair(&self) -> Result<PqdsaKeyPair, CryptoError> {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.0[..]).map_err(|_| CryptoError::InvalidSecretKey)
    }

    /// The public key (1952 bytes).
    pub fn public_key(&self) -> Result<MlDsaPublicKey, CryptoError> {
        MlDsaPublicKey::from_bytes(self.key_pair()?.public_key().as_ref())
    }

    /// An ML-DSA-65 signature of `message` (3309 bytes): pure, empty context, hedged.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key_pair = self.key_pair()?;
        let mut signature = vec![0u8; MLDSA65_SIGNATURE_BYTES];
        let len = key_pair.sign(message, &mut signature).map_err(|_| CryptoError::InvalidSecretKey)?;
        signature.truncate(len);
        Ok(signature)
    }
}

/// An ML-DSA-65 public key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaPublicKey(Vec<u8>);

impl MlDsaPublicKey {
    /// A public key from its bytes; any other length is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidKeyLength { expected: MLDSA65_PUBLIC_KEY_BYTES, actual: bytes.len() });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether `signature` is this key's ML-DSA-65 signature of `message` (pure, empty context).
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        signature.len() == MLDSA65_SIGNATURE_BYTES
            && UnparsedPublicKey::new(&ML_DSA_65, &self.0).verify(message, signature).is_ok()
    }
}

/// An account's ML-DSA-65 secret key, derived from its post-quantum root
/// ([`crate::pq::derive_account_pq_root`]): the same on every device of the account, stored
/// nowhere, and replaced with the root by an email reset.
pub fn derive_account_mldsa_secret(pq_root: &[u8; 32]) -> MlDsaSecretKey {
    MlDsaSecretKey::from_seed(blake3::derive_key(ACCOUNT_MLDSA_SEED_CONTEXT, pq_root))
}

/// A hybrid signature: an Ed25519 signature and an ML-DSA-65 signature of the same message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    /// The Ed25519 half (64 bytes), the signature every reader checks today.
    pub ed25519: [u8; 64],
    /// The ML-DSA-65 half (3309 bytes).
    pub mldsa: Vec<u8>,
}

/// Signs `message` with both keys.
pub fn hybrid_sign(
    ed25519: &Ed25519SecretKey,
    mldsa: &MlDsaSecretKey,
    message: &[u8],
) -> Result<HybridSignature, CryptoError> {
    let ed25519 = SigningKey::from_bytes(&ed25519.0).sign(message).to_bytes();
    Ok(HybridSignature { ed25519, mldsa: mldsa.sign(message)? })
}

/// Whether both halves of `signature` verify for `message`: the Ed25519 one under `ed25519`
/// (strict, as the wrap signatures are checked) and the ML-DSA-65 one under `mldsa`. Never one
/// half alone: a reader that does not know the signer's ML-DSA key checks the Ed25519 half on its
/// own, outside this function.
pub fn hybrid_verify(
    ed25519: &Ed25519PublicKey,
    mldsa: &MlDsaPublicKey,
    message: &[u8],
    signature: &HybridSignature,
) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(&ed25519.0) else {
        return false;
    };
    let ed25519_ok = verifying_key
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature.ed25519))
        .is_ok();
    ed25519_ok && mldsa.verify(message, &signature.mldsa)
}

/// Domain of the account statement over the account's post-quantum public keys.
pub const ACCOUNT_PQ_KEYS_DOMAIN: &[u8] = b"pingolin.sig.v1.account_pq_keys\0";

/// The account statement: the bytes an account signs with its Ed25519 signing key and its
/// ML-DSA-65 key to publish the ML-DSA key (`PUT /api/v1/auth/mldsa-key`): the domain, the user
/// id, the X25519 sharing key, the X-Wing key and the ML-DSA key.
///
/// As in [`crate::pq::account_kem_key_statement`], the sharing key ties the keys to one identity
/// (an email reset makes new keys of every kind) and no key version is named (a password change
/// keeps every key, and the statement with them). The X-Wing key is named too, so one statement
/// vouches for both post-quantum keys; the ML-DSA signature over it shows the publisher holds the
/// ML-DSA key it names.
pub fn account_pq_keys_statement(
    user_id: &[u8; 16],
    sharing_public_key: &[u8; 32],
    kem_public_key: &XWingPublicKey,
    mldsa_public_key: &MlDsaPublicKey,
) -> Vec<u8> {
    let kem = kem_public_key.as_bytes();
    let mldsa = mldsa_public_key.as_bytes();
    let mut out = Vec::with_capacity(ACCOUNT_PQ_KEYS_DOMAIN.len() + 16 + 32 + kem.len() + mldsa.len());
    out.extend_from_slice(ACCOUNT_PQ_KEYS_DOMAIN);
    out.extend_from_slice(user_id);
    out.extend_from_slice(sharing_public_key);
    out.extend_from_slice(kem);
    out.extend_from_slice(mldsa);
    out
}

/// Whether an account statement vouches for `mldsa_public_key`: both signatures over
/// [`account_pq_keys_statement`] verify, the Ed25519 one under `signing_public_key` (the key a
/// reader pinned, or the one the server holds for the account) and the ML-DSA one under the key
/// the statement names.
pub fn account_pq_keys_verify(
    user_id: &[u8; 16],
    sharing_public_key: &[u8; 32],
    kem_public_key: &XWingPublicKey,
    mldsa_public_key: &MlDsaPublicKey,
    signing_public_key: &Ed25519PublicKey,
    signature: &HybridSignature,
) -> bool {
    let statement = account_pq_keys_statement(user_id, sharing_public_key, kem_public_key, mldsa_public_key);
    hybrid_verify(signing_public_key, mldsa_public_key, &statement, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asymmetric::generate_ed25519_keypair;

    #[test]
    fn a_key_from_a_seed_signs_and_verifies_and_is_the_same_every_time() {
        let secret = MlDsaSecretKey::from_seed([7u8; 32]);
        let public = secret.public_key().unwrap();
        assert_eq!(public.as_bytes().len(), MLDSA65_PUBLIC_KEY_BYTES);
        assert_eq!(MlDsaSecretKey::from_seed([7u8; 32]).public_key().unwrap(), public);
        let signature = secret.sign(b"pingolin.sig.v1.test\0message").unwrap();
        assert_eq!(signature.len(), MLDSA65_SIGNATURE_BYTES);
        assert!(public.verify(b"pingolin.sig.v1.test\0message", &signature));
        assert!(!public.verify(b"pingolin.sig.v1.test\0other", &signature));
        let mut spoilt = signature.clone();
        spoilt[100] ^= 1;
        assert!(!public.verify(b"pingolin.sig.v1.test\0message", &spoilt));
        assert!(!public.verify(b"pingolin.sig.v1.test\0message", &signature[..100]));
        let other = MlDsaSecretKey::from_seed([8u8; 32]).public_key().unwrap();
        assert!(!other.verify(b"pingolin.sig.v1.test\0message", &signature));
    }

    #[test]
    fn a_public_key_of_another_length_is_refused() {
        assert!(MlDsaPublicKey::from_bytes(&[0u8; MLDSA65_PUBLIC_KEY_BYTES - 1]).is_err());
        assert!(MlDsaPublicKey::from_bytes(&[0u8; MLDSA65_PUBLIC_KEY_BYTES + 1]).is_err());
    }

    #[test]
    fn the_account_key_derives_from_the_root_and_differs_per_root() {
        let a = derive_account_mldsa_secret(&[1u8; 32]).public_key().unwrap();
        assert_eq!(derive_account_mldsa_secret(&[1u8; 32]).public_key().unwrap(), a);
        assert_ne!(derive_account_mldsa_secret(&[2u8; 32]).public_key().unwrap(), a);
    }

    #[test]
    fn an_account_statement_vouches_only_for_its_own_keys() {
        use crate::pq::generate_xwing_keypair;
        let (ed_secret, ed_public) = generate_ed25519_keypair();
        let ml_secret = derive_account_mldsa_secret(&[5u8; 32]);
        let ml_public = ml_secret.public_key().unwrap();
        let (_, kem) = generate_xwing_keypair();
        let (user, sharing) = ([1u8; 16], [2u8; 32]);
        let statement = account_pq_keys_statement(&user, &sharing, &kem, &ml_public);
        assert!(statement.starts_with(ACCOUNT_PQ_KEYS_DOMAIN));
        assert_eq!(statement.len(), ACCOUNT_PQ_KEYS_DOMAIN.len() + 16 + 32 + 1216 + MLDSA65_PUBLIC_KEY_BYTES);
        let signature = hybrid_sign(&ed_secret, &ml_secret, &statement).unwrap();
        assert!(account_pq_keys_verify(&user, &sharing, &kem, &ml_public, &ed_public, &signature));

        assert!(!account_pq_keys_verify(&[9u8; 16], &sharing, &kem, &ml_public, &ed_public, &signature), "another account");
        assert!(!account_pq_keys_verify(&user, &[9u8; 32], &kem, &ml_public, &ed_public, &signature), "another identity");
        let (_, other_kem) = generate_xwing_keypair();
        assert!(!account_pq_keys_verify(&user, &sharing, &other_kem, &ml_public, &ed_public, &signature), "another X-Wing key");
        let (_, other_ed) = generate_ed25519_keypair();
        assert!(!account_pq_keys_verify(&user, &sharing, &kem, &ml_public, &other_ed, &signature), "another signer");
        // Someone else's ML-DSA key, with a statement only its holder could sign: not this account's.
        let other_ml = MlDsaSecretKey::from_seed([6u8; 32]);
        let other_statement = account_pq_keys_statement(&user, &sharing, &kem, &other_ml.public_key().unwrap());
        let forged = HybridSignature { ed25519: signature.ed25519, mldsa: other_ml.sign(&other_statement).unwrap() };
        assert!(!account_pq_keys_verify(&user, &sharing, &kem, &other_ml.public_key().unwrap(), &ed_public, &forged));
    }

    #[test]
    fn a_hybrid_signature_needs_both_halves() {
        let (ed_secret, ed_public) = generate_ed25519_keypair();
        let ml_secret = MlDsaSecretKey::from_seed([3u8; 32]);
        let ml_public = ml_secret.public_key().unwrap();
        let message = b"pingolin.sig.v1.test\0digest";
        let signature = hybrid_sign(&ed_secret, &ml_secret, message).unwrap();
        assert!(hybrid_verify(&ed_public, &ml_public, message, &signature));

        let mut spoilt_ed = signature.clone();
        spoilt_ed.ed25519[0] ^= 1;
        assert!(!hybrid_verify(&ed_public, &ml_public, message, &spoilt_ed), "a spoilt Ed25519 half");
        let mut spoilt_ml = signature.clone();
        spoilt_ml.mldsa[0] ^= 1;
        assert!(!hybrid_verify(&ed_public, &ml_public, message, &spoilt_ml), "a spoilt ML-DSA half");
        let stripped = HybridSignature { ed25519: signature.ed25519, mldsa: Vec::new() };
        assert!(!hybrid_verify(&ed_public, &ml_public, message, &stripped), "an ML-DSA half stripped");
        let other_ml = MlDsaSecretKey::from_seed([4u8; 32]).public_key().unwrap();
        assert!(!hybrid_verify(&ed_public, &other_ml, message, &signature), "another ML-DSA key");
        assert!(!hybrid_verify(&ed_public, &ml_public, b"pingolin.sig.v1.test\0other", &signature));
    }
}
