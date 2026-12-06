//! Note content keys sealed to a recipient's X-Wing key (post-quantum).
//! The format only: readers open these beside the
//! classical sealed box of the same key.
//!
//! - The seal is [`crate::pq::seal_to_xwing`] of an item's 32-byte content key, with context
//!   [`NOTE_CONTENT_KEY_XWING_CONTEXT`] and the associated data [`note_content_key_aad`]: the
//!   item, its content-key generation and the recipient, so a seal moved to another share or
//!   kept past a re-key does not open.
//! - The sharer signs [`note_share_xwing_signature_digest`] with its Ed25519 key, under the
//!   classical share domain with `.xwing` appended. It is the construction of Track's X-Wing
//!   wraps ([`crate::pq_wrap::xwing_wrap_signature_digest`]) with the item where the circle
//!   goes and no place: it covers the whole seal and the recipient's X-Wing key, with u32
//!   length prefixes.

use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::pq::{open_from_xwing, seal_to_xwing, XWingPublicKey, XWingSecretKey};
use crate::pq_wrap::xwing_wrap_signature_digest;

/// The context of an item's content key sealed to a share's recipient.
pub const NOTE_CONTENT_KEY_XWING_CONTEXT: &str = "pingolin.note_content_key.xwing.v1";
/// The signature domain of a share's X-Wing seal: the classical one with `.xwing` appended.
pub const DOMAIN_NOTE_SHARE_INVITE_XWING: &str = "pingolin.sig.v1.note_share_invite.xwing";

const NOTE_KEY_AAD_LABEL: &[u8] = b"pingolin note key\0";

/// The associated data of `item_id`'s content key (generation `generation`) sealed to
/// `recipient`: `"pingolin note key\0" || item_id || u32le(generation) || recipient`.
pub fn note_content_key_aad(item_id: &[u8; 16], generation: u32, recipient: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(NOTE_KEY_AAD_LABEL.len() + 16 + 4 + 16);
    aad.extend_from_slice(NOTE_KEY_AAD_LABEL);
    aad.extend_from_slice(item_id);
    aad.extend_from_slice(&generation.to_le_bytes());
    aad.extend_from_slice(recipient);
    aad
}

/// Seal `content_key` (generation `generation` of `item_id`) to `recipient`'s X-Wing key.
pub fn seal_note_content_key(
    recipient_kem: &XWingPublicKey,
    content_key: &[u8; 32],
    item_id: &[u8; 16],
    generation: u32,
    recipient: &[u8; 16],
) -> Result<Vec<u8>, CryptoError> {
    let aad = note_content_key_aad(item_id, generation, recipient);
    seal_to_xwing(recipient_kem, content_key, NOTE_CONTENT_KEY_XWING_CONTEXT, &aad)
}

/// Open a content key sealed by [`seal_note_content_key`] with the same share's
/// identifiers. Anything but a 32-byte key is refused.
pub fn open_note_content_key(
    secret: &XWingSecretKey,
    seal: &[u8],
    item_id: &[u8; 16],
    generation: u32,
    recipient: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let aad = note_content_key_aad(item_id, generation, recipient);
    let opened = open_from_xwing(secret, seal, NOTE_CONTENT_KEY_XWING_CONTEXT, &aad)?;
    let key: [u8; 32] = opened.as_slice().try_into().map_err(|_| CryptoError::Decryption)?;
    Ok(Zeroizing::new(key))
}

/// What the sharer signs for a share's X-Wing seal.
pub fn note_share_xwing_signature_digest(
    sender: &[u8; 16],
    recipient: &[u8; 16],
    item_id: &[u8; 16],
    generation: u32,
    seal: &[u8],
    recipient_kem: &XWingPublicKey,
) -> [u8; 32] {
    xwing_wrap_signature_digest(
        DOMAIN_NOTE_SHARE_INVITE_XWING,
        sender,
        recipient,
        Some(item_id),
        None,
        generation,
        seal,
        recipient_kem,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::generate_xwing_keypair;

    #[test]
    fn a_seal_opens_only_for_its_own_share() {
        let (secret, public) = generate_xwing_keypair();
        let key = [0x42; 32];
        let (item, recipient) = ([1; 16], [2; 16]);
        let seal = seal_note_content_key(&public, &key, &item, 3, &recipient).unwrap();
        assert_eq!(seal.len(), 1193);
        assert_eq!(*open_note_content_key(&secret, &seal, &item, 3, &recipient).unwrap(), key);
        assert!(open_note_content_key(&secret, &seal, &[9; 16], 3, &recipient).is_err(), "another item");
        assert!(open_note_content_key(&secret, &seal, &item, 4, &recipient).is_err(), "another generation");
        assert!(open_note_content_key(&secret, &seal, &item, 3, &[9; 16]).is_err(), "another recipient");
        let (other, _) = generate_xwing_keypair();
        assert!(open_note_content_key(&other, &seal, &item, 3, &recipient).is_err(), "another key");
    }

    #[test]
    fn the_digest_is_not_a_circle_wraps() {
        let (_, public) = generate_xwing_keypair();
        let seal = vec![1u8; 1193];
        let note = note_share_xwing_signature_digest(&[1; 16], &[2; 16], &[3; 16], 5, &seal, &public);
        let circle = crate::pq_wrap::xwing_wrap_signature_digest(
            crate::pq_wrap::DOMAIN_CIRCLE_MEMBER_WRAP_XWING,
            &[1; 16],
            &[2; 16],
            Some(&[3; 16]),
            None,
            5,
            &seal,
            &public,
        );
        assert_ne!(note, circle, "the domain keeps a share's signature from passing as a circle wrap's");
        assert_ne!(note, note_share_xwing_signature_digest(&[1; 16], &[2; 16], &[3; 16], 6, &seal, &public));
    }

    #[test]
    fn anything_but_a_32_byte_key_is_refused() {
        let (secret, public) = generate_xwing_keypair();
        let aad = note_content_key_aad(&[1; 16], 1, &[2; 16]);
        let seal = seal_to_xwing(&public, &[7; 31], NOTE_CONTENT_KEY_XWING_CONTEXT, &aad).unwrap();
        assert!(open_note_content_key(&secret, &seal, &[1; 16], 1, &[2; 16]).is_err());
    }
}
