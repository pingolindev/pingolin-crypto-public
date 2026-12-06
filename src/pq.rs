// Copyright (c) 2026 Pingolin LLC
//
// This file is part of Pingolin Crypto.
//
// Pingolin Crypto is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Pingolin Crypto is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Pingolin Crypto. If not, see <https://www.gnu.org/licenses/>.

//! Sealing to an account with a post-quantum hybrid KEM.
//!
//! X-Wing (draft-connolly-cfrg-xwing-kem-06) combines ML-KEM-768 with X25519.
//! A seal stays closed while either of the two holds, so ciphertext recorded
//! today is still safe from someone who later has a quantum computer, as long
//! as ML-KEM holds. The KEM bytes are the same as libsodium's
//! `crypto_kem_xwing_*` (1.0.22), which the web apps use: tests/xwing_vectors.rs
//! checks this module against vectors libsodium produced.
//!
//! A seal is KEM + DEM. The X-Wing shared secret goes through BLAKE3
//! `derive_key` under the caller's context string, one per use (a circle key
//! wrap, a note key seal, ...), and XChaCha20-Poly1305 encrypts the payload
//! with the caller's associated data, which binds the seal to where it is
//! stored. Version 1 on the wire:
//!
//! ```text
//! 0x01 || KEM ciphertext (1120) || nonce (24) || AEAD ciphertext (payload + 16)
//! ```
//!
//! The secret key is X-Wing's 32-byte seed; the public key (1216 bytes) is
//! expanded from it, so storing the seed is enough.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use kem::{Decapsulate, Decapsulator};
use x_wing::{DecapsulationKey, EncapsulationKey, KeyExport};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// X-Wing public key size.
pub const XWING_PUBLIC_KEY_BYTES: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing secret key (seed) size.
pub const XWING_SECRET_KEY_BYTES: usize = x_wing::DECAPSULATION_KEY_SIZE;
/// X-Wing ciphertext size.
pub const XWING_CIPHERTEXT_BYTES: usize = x_wing::CIPHERTEXT_SIZE;
/// First byte of a version 1 seal.
pub const XWING_SEAL_VERSION: u8 = 1;
/// Bytes a seal adds to its payload: version, KEM ciphertext, nonce, tag.
pub const XWING_SEAL_OVERHEAD: usize = 1 + XWING_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES;

const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const ENCAPSULATION_RANDOMNESS_BYTES: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;
/// Same cap as `crate::symmetric`: an AEAD call buffers the whole input.
const MAX_PAYLOAD_SIZE: usize = 100 * 1024 * 1024;

/// An X-Wing secret key: the 32-byte seed the key pair expands from.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XWingSecretKey([u8; XWING_SECRET_KEY_BYTES]);

impl XWingSecretKey {
    /// A new secret key from the OS RNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; XWING_SECRET_KEY_BYTES];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        Self(seed)
    }

    /// The secret key a stored seed holds.
    pub fn from_bytes(seed: [u8; XWING_SECRET_KEY_BYTES]) -> Self {
        Self(seed)
    }

    /// The secret key in a slice; refuses any length but 32.
    pub fn try_from_slice(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed: [u8; XWING_SECRET_KEY_BYTES] =
            seed.try_into().map_err(|_| CryptoError::InvalidKeyLength {
                expected: XWING_SECRET_KEY_BYTES,
                actual: seed.len(),
            })?;
        Ok(Self(seed))
    }

    /// The seed, for storage under a key that protects it.
    pub fn as_bytes(&self) -> &[u8; XWING_SECRET_KEY_BYTES] {
        &self.0
    }

    /// The public key this seed expands to.
    pub fn public_key(&self) -> XWingPublicKey {
        let dk = DecapsulationKey::from(self.0);
        XWingPublicKey(dk.encapsulation_key().to_bytes().to_vec())
    }
}

/// An X-Wing public key (1216 bytes: the ML-KEM-768 key, then the X25519 key).
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey(Vec<u8>);

impl XWingPublicKey {
    /// A public key from its bytes. Checks the length and the ML-KEM part
    /// (FIPS 203's encapsulation key check), so a malformed key fails here
    /// and not halfway through a seal.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidKeyLength {
                expected: XWING_PUBLIC_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        EncapsulationKey::try_from(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self(bytes.to_vec()))
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn encapsulation_key(&self) -> Result<EncapsulationKey, CryptoError> {
        EncapsulationKey::try_from(self.0.as_slice()).map_err(|_| CryptoError::InvalidPublicKey)
    }
}

impl std::fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XWingPublicKey({}…)", hex::encode(&self.0[..8]))
    }
}

/// `derive_key` context for an account's post-quantum root.
pub const ACCOUNT_PQ_ROOT_CONTEXT: &str = "pingolin.account.pq_root.v1";
/// `derive_key` context for an account's X-Wing seed, under the root.
pub const ACCOUNT_XWING_SEED_CONTEXT: &str = "pingolin.account.xwing_seed.v1";

/// An account's post-quantum root, derived from its master key.
///
/// The account's post-quantum keys derive from this one 32-byte secret (the
/// X-Wing seed here; the apps derive their own keys under other contexts), so
/// a device that holds the root but not the master key, like a web app given
/// its keys by the account site, gets every one of them from one handover.
/// Every device that opens the master key derives the same root, so nothing
/// is stored or synced, and two devices can never publish two different
/// keys. A password change or a recovery-key reset keeps the master key and
/// so the root; an email reset makes a new master key, and with it a new
/// root, as it does for the other key pairs. Neither the master key nor the
/// root has a public counterpart, so nothing public leads back to them.
pub fn derive_account_pq_root(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(ACCOUNT_PQ_ROOT_CONTEXT, master_key))
}

/// An account's X-Wing secret key, derived from its post-quantum root
/// ([`derive_account_pq_root`]).
pub fn derive_account_xwing_secret(pq_root: &[u8; 32]) -> XWingSecretKey {
    XWingSecretKey(blake3::derive_key(ACCOUNT_XWING_SEED_CONTEXT, pq_root))
}

/// Domain of the statement an account signs over its X-Wing public key.
pub const ACCOUNT_KEM_KEY_DOMAIN: &[u8] = b"pingolin.sig.v1.account_kem_key\0";

/// The bytes an account signs with its signing key to publish its X-Wing key:
/// the domain, the user id, the account's X25519 sharing key, the X-Wing key.
///
/// The sharing key ties the X-Wing key to the same identity: an email reset
/// makes new keys of both kinds, and a signature made for the old pair does
/// not verify for the new one. No key version is included: a password change
/// keeps all three keys, and their signature with them.
pub fn account_kem_key_statement(
    user_id: &[u8; 16],
    sharing_public_key: &[u8; 32],
    kem_public_key: &XWingPublicKey,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(ACCOUNT_KEM_KEY_DOMAIN.len() + 16 + 32 + XWING_PUBLIC_KEY_BYTES);
    out.extend_from_slice(ACCOUNT_KEM_KEY_DOMAIN);
    out.extend_from_slice(user_id);
    out.extend_from_slice(sharing_public_key);
    out.extend_from_slice(kem_public_key.as_bytes());
    out
}

/// A new X-Wing key pair from the OS RNG.
pub fn generate_xwing_keypair() -> (XWingSecretKey, XWingPublicKey) {
    let secret = XWingSecretKey::generate();
    let public = secret.public_key();
    (secret, public)
}

/// Seal `payload` for the holder of `recipient`'s secret key.
///
/// `context` names the use and becomes the BLAKE3 `derive_key` context, so a
/// seal made for one use never opens as another. `aad` is authenticated, not
/// encrypted: put the identifiers the seal belongs to there (a circle id and
/// key version, a note id), never secrets.
pub fn seal_to_xwing(
    recipient: &XWingPublicKey,
    payload: &[u8],
    context: &str,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut randomness = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_BYTES]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *randomness);
    let mut nonce = [0u8; NONCE_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    seal_with(recipient, payload, context, aad, &randomness, &nonce)
}

/// Open a seal made by [`seal_to_xwing`] with the same `context` and `aad`.
pub fn open_from_xwing(
    secret: &XWingSecretKey,
    sealed: &[u8],
    context: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < XWING_SEAL_OVERHEAD || sealed[0] != XWING_SEAL_VERSION {
        return Err(CryptoError::Decryption);
    }
    let (kem_ct, rest) = sealed[1..].split_at(XWING_CIPHERTEXT_BYTES);
    let (nonce, aead_ct) = rest.split_at(NONCE_BYTES);
    let kem_ct: x_wing::Ciphertext = kem_ct.try_into().map_err(|_| CryptoError::Decryption)?;

    let dk = DecapsulationKey::from(secret.0);
    let mut shared = dk.decapsulate(&kem_ct);
    let key = Zeroizing::new(blake3::derive_key(context, shared.as_slice()));
    shared.zeroize();

    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    cipher
        .decrypt(nonce.into(), Payload { msg: aead_ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decryption)
}

/// [`seal_to_xwing`] with the encapsulation randomness and the nonce given.
/// For test vectors only: reusing either value breaks the seal.
#[doc(hidden)]
pub fn seal_to_xwing_with_randomness(
    recipient: &XWingPublicKey,
    payload: &[u8],
    context: &str,
    aad: &[u8],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, CryptoError> {
    seal_with(recipient, payload, context, aad, randomness, nonce)
}

fn seal_with(
    recipient: &XWingPublicKey,
    payload: &[u8],
    context: &str,
    aad: &[u8],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(CryptoError::Encryption);
    }
    let ek = recipient.encapsulation_key()?;
    let (kem_ct, mut shared) = ek.encapsulate_deterministic(&(*randomness).into());
    let key = Zeroizing::new(blake3::derive_key(context, shared.as_slice()));
    shared.zeroize();

    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let aead_ct = cipher
        .encrypt(nonce.into(), Payload { msg: payload, aad })
        .map_err(|_| CryptoError::Encryption)?;

    let mut out = Vec::with_capacity(XWING_SEAL_OVERHEAD + payload.len());
    out.push(XWING_SEAL_VERSION);
    out.extend_from_slice(kem_ct.as_slice());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&aead_ct);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: &str = "pingolin.test.xwing.v1";

    #[test]
    fn seal_opens_with_the_same_context_and_aad() {
        let (secret, public) = generate_xwing_keypair();
        let sealed = seal_to_xwing(&public, b"a circle key", CTX, b"circle 1, v3").unwrap();
        assert_eq!(sealed.len(), XWING_SEAL_OVERHEAD + 12);
        assert_eq!(sealed[0], XWING_SEAL_VERSION);
        let opened = open_from_xwing(&secret, &sealed, CTX, b"circle 1, v3").unwrap();
        assert_eq!(&opened[..], b"a circle key");
    }

    #[test]
    fn seal_refuses_another_context_aad_or_key() {
        let (secret, public) = generate_xwing_keypair();
        let (other, _) = generate_xwing_keypair();
        let sealed = seal_to_xwing(&public, b"k", CTX, b"aad").unwrap();
        assert!(open_from_xwing(&secret, &sealed, "pingolin.other.xwing.v1", b"aad").is_err());
        assert!(open_from_xwing(&secret, &sealed, CTX, b"other aad").is_err());
        assert!(open_from_xwing(&other, &sealed, CTX, b"aad").is_err());
    }

    #[test]
    fn a_changed_byte_anywhere_fails() {
        let (secret, public) = generate_xwing_keypair();
        let sealed = seal_to_xwing(&public, b"payload", CTX, b"").unwrap();
        for i in [
            0,
            1,
            600,
            XWING_CIPHERTEXT_BYTES,
            1 + XWING_CIPHERTEXT_BYTES + 3,
            sealed.len() - 1,
        ] {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            assert!(
                open_from_xwing(&secret, &bad, CTX, b"").is_err(),
                "byte {i}"
            );
        }
        assert!(open_from_xwing(&secret, &sealed[..sealed.len() - 1], CTX, b"").is_err());
        assert!(open_from_xwing(&secret, &sealed[..XWING_SEAL_OVERHEAD - 1], CTX, b"").is_err());
    }

    #[test]
    fn public_keys_are_checked() {
        let (secret, public) = generate_xwing_keypair();
        assert_eq!(public.as_bytes().len(), XWING_PUBLIC_KEY_BYTES);
        assert_eq!(
            XWingPublicKey::from_slice(public.as_bytes()).unwrap(),
            public
        );
        assert_eq!(secret.public_key(), public);
        assert!(XWingPublicKey::from_slice(&public.as_bytes()[..32]).is_err());
        // An ML-KEM coefficient of 0xfff is not reduced mod q: FIPS 203 says refuse.
        let mut bad = public.as_bytes().to_vec();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(matches!(
            XWingPublicKey::from_slice(&bad),
            Err(CryptoError::InvalidPublicKey)
        ));
    }
}
