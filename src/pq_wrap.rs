//! Track circle keys sealed to a member's X-Wing key (post-quantum).
//! The apps write one of these beside the classical wrap of the same key, or
//! alone for a recipient who reads seals alone, and readers open either.
//!
//! - The seal is [`crate::pq::seal_to_xwing`] of the 32-byte circle key, with
//!   context [`CIRCLE_KEY_WRAP_XWING_CONTEXT`] (a member, an invitation or a
//!   rotation) or [`PERSONAL_KEY_COPY_XWING_CONTEXT`] (the self copy), and the
//!   associated data [`circle_key_wrap_aad`]: the circle, the key version and
//!   the recipient, so a seal moved to another row does not open.
//! - The sender signs [`xwing_wrap_signature_digest`] with its Ed25519 key, as
//!   it signs a classical wrap, under the classical domain with `.xwing`
//!   appended. The digest covers the whole seal and the recipient's X-Wing key
//!   (the classical one leaves the recipient's key out), with u32 length
//!   prefixes, since a seal and a key are longer than 255 bytes.

use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::pq::{open_from_xwing, seal_to_xwing, XWingPublicKey, XWingSecretKey};

/// The context of a circle key sealed to a member, an invitee or, in a
/// rotation, each member.
pub const CIRCLE_KEY_WRAP_XWING_CONTEXT: &str = "pingolin.circle_key_wrap.xwing.v1";
/// The context of the self copy of a circle key.
pub const PERSONAL_KEY_COPY_XWING_CONTEXT: &str = "pingolin.personal_key_copy.xwing.v1";

/// Signature domains of X-Wing wraps: the classical ones with `.xwing` appended.
pub const DOMAIN_CIRCLE_MEMBER_WRAP_XWING: &str = "pingolin.sig.v1.circle_member_wrap.xwing";
pub const DOMAIN_CIRCLE_INVITE_WRAP_XWING: &str = "pingolin.sig.v1.circle_invite_wrap.xwing";
pub const DOMAIN_ROTATION_MEMBER_WRAP_XWING: &str = "pingolin.sig.v1.rotation_member_wrap.xwing";

const CIRCLE_KEY_AAD_LABEL: &[u8] = b"pingolin circle key\0";
/// The same keyed-hash context as classical wrap signatures.
const SIG_CONTEXT: &str = "pingolin.sig.v1.context_key";

/// The associated data of a circle key sealed to `recipient`:
/// `"pingolin circle key\0" || circle_id || u32le(key_version) || recipient`.
pub fn circle_key_wrap_aad(circle_id: &[u8; 16], key_version: u32, recipient: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CIRCLE_KEY_AAD_LABEL.len() + 16 + 4 + 16);
    aad.extend_from_slice(CIRCLE_KEY_AAD_LABEL);
    aad.extend_from_slice(circle_id);
    aad.extend_from_slice(&key_version.to_le_bytes());
    aad.extend_from_slice(recipient);
    aad
}

/// Seal `circle_key` (version `key_version` of `circle_id`) to `recipient`'s
/// X-Wing key. `context` is [`CIRCLE_KEY_WRAP_XWING_CONTEXT`] or
/// [`PERSONAL_KEY_COPY_XWING_CONTEXT`].
pub fn seal_circle_key(
    recipient_kem: &XWingPublicKey,
    circle_key: &[u8; 32],
    context: &str,
    circle_id: &[u8; 16],
    key_version: u32,
    recipient: &[u8; 16],
) -> Result<Vec<u8>, CryptoError> {
    let aad = circle_key_wrap_aad(circle_id, key_version, recipient);
    seal_to_xwing(recipient_kem, circle_key, context, &aad)
}

/// Open a circle key sealed by [`seal_circle_key`] with the same row's
/// identifiers. Anything but a 32-byte key is refused.
pub fn open_circle_key(
    secret: &XWingSecretKey,
    seal: &[u8],
    context: &str,
    circle_id: &[u8; 16],
    key_version: u32,
    recipient: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let aad = circle_key_wrap_aad(circle_id, key_version, recipient);
    let opened = open_from_xwing(secret, seal, context, &aad)?;
    let key: [u8; 32] = opened.as_slice().try_into().map_err(|_| CryptoError::Decryption)?;
    Ok(Zeroizing::new(key))
}

/// What the sender signs for an X-Wing wrap: BLAKE3 keyed by
/// `derive_key("pingolin.sig.v1.context_key", domain)` over u32le-length-prefixed
/// fields (sender, recipient, circle, place; an absent one is length 0), then
/// `u32le(key_version)`, then the seal and the recipient's X-Wing key, each
/// u32le-length-prefixed. Ed25519 signs these 32 bytes.
#[allow(clippy::too_many_arguments)]
pub fn xwing_wrap_signature_digest(
    domain: &str,
    sender: &[u8; 16],
    recipient: &[u8; 16],
    circle_id: Option<&[u8; 16]>,
    place_id: Option<&[u8; 16]>,
    key_version: u32,
    seal: &[u8],
    recipient_kem: &XWingPublicKey,
) -> [u8; 32] {
    fn push(out: &mut Vec<u8>, field: Option<&[u8]>) {
        let bytes = field.unwrap_or(&[]);
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    let kem = recipient_kem.as_bytes();
    let mut msg = Vec::with_capacity(4 * 6 + 16 * 4 + 4 + seal.len() + kem.len());
    push(&mut msg, Some(sender));
    push(&mut msg, Some(recipient));
    push(&mut msg, circle_id.map(|c| &c[..]));
    push(&mut msg, place_id.map(|p| &p[..]));
    msg.extend_from_slice(&key_version.to_le_bytes());
    push(&mut msg, Some(seal));
    push(&mut msg, Some(kem));
    let key = blake3::derive_key(SIG_CONTEXT, domain.as_bytes());
    *blake3::keyed_hash(&key, &msg).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::generate_xwing_keypair;

    const CIRCLE: [u8; 16] = [1; 16];
    const ALICE: [u8; 16] = [2; 16];
    const BOB: [u8; 16] = [3; 16];

    #[test]
    fn a_sealed_circle_key_opens_only_for_its_row() {
        let (secret, public) = generate_xwing_keypair();
        let key = [9u8; 32];
        let seal = seal_circle_key(&public, &key, CIRCLE_KEY_WRAP_XWING_CONTEXT, &CIRCLE, 7, &BOB).unwrap();
        let opened = open_circle_key(&secret, &seal, CIRCLE_KEY_WRAP_XWING_CONTEXT, &CIRCLE, 7, &BOB).unwrap();
        assert_eq!(*opened, key);
        for (context, circle, version, recipient) in [
            (PERSONAL_KEY_COPY_XWING_CONTEXT, CIRCLE, 7, BOB),
            (CIRCLE_KEY_WRAP_XWING_CONTEXT, [4; 16], 7, BOB),
            (CIRCLE_KEY_WRAP_XWING_CONTEXT, CIRCLE, 8, BOB),
            (CIRCLE_KEY_WRAP_XWING_CONTEXT, CIRCLE, 7, ALICE),
        ] {
            assert!(open_circle_key(&secret, &seal, context, &circle, version, &recipient).is_err());
        }
        let (other, _) = generate_xwing_keypair();
        assert!(open_circle_key(&other, &seal, CIRCLE_KEY_WRAP_XWING_CONTEXT, &CIRCLE, 7, &BOB).is_err());
    }

    #[test]
    fn the_digest_covers_every_field_and_the_recipients_key() {
        let (_, kem) = generate_xwing_keypair();
        let (_, other_kem) = generate_xwing_keypair();
        let seal = vec![5u8; 1193];
        let base = xwing_wrap_signature_digest(
            DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &BOB, Some(&CIRCLE), None, 7, &seal, &kem,
        );
        let mut changed_seal = seal.clone();
        changed_seal[600] ^= 1;
        for other in [
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_INVITE_WRAP_XWING, &ALICE, &BOB, Some(&CIRCLE), None, 7, &seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &BOB, &BOB, Some(&CIRCLE), None, 7, &seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &ALICE, Some(&CIRCLE), None, 7, &seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &BOB, None, Some(&CIRCLE), 7, &seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &BOB, Some(&CIRCLE), None, 8, &seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &BOB, Some(&CIRCLE), None, 7, &changed_seal, &kem),
            xwing_wrap_signature_digest(DOMAIN_CIRCLE_MEMBER_WRAP_XWING, &ALICE, &BOB, Some(&CIRCLE), None, 7, &seal, &other_kem),
        ] {
            assert_ne!(other, base);
        }
    }
}
