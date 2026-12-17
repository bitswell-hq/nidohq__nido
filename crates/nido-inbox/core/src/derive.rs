//! Keys derived from the root key: HKDF-SHA256 with a distinct label per key.
//!
//! | Key | HKDF info |
//! |-----|-----------|
//! | Alias HPKE key pair (input keying material for RFC 9180 `DeriveKeyPair`) | `nido-inbox/v1/alias-hpke` ‖ mailbox id |
//! | Mailbox read token | `nido-inbox/v1/mailbox-read` ‖ mailbox id |
//! | Group state key (MLS groups, invites) | `nido-inbox/v1/groups-state` |
//! | Local state key | `nido-inbox/v1/state` |
//! | Name mailbox write token (see [`crate::name`]) | `nido-inbox/v1/name-write` ‖ mailbox id |
//! | Messaging state key (Olm account, sessions, contacts) | `nido-inbox/v1/messaging-state` |
//!
//! The salt is always [`PROTOCOL_LABEL`]. The mailbox id is 32 random bytes per
//! alias, so each alias gets independent keys and the relay learns nothing
//! that links two aliases.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::keys::RootKey;
use crate::mailbox::{MailboxId, Token};
use crate::seal::{AliasKeyPair, HpkeSealer};
use crate::PROTOCOL_LABEL;

fn expand(root: &RootKey, label: &str, context: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL_LABEL.as_bytes()), root.as_bytes());
    let info = format!("{PROTOCOL_LABEL}/{label}");
    let mut okm = [0u8; 32];
    hk.expand_multi_info(&[info.as_bytes(), context], &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    okm
}

/// The HPKE key pair mail to this alias is sealed to.
pub fn alias_keypair(root: &RootKey, mailbox: &MailboxId) -> AliasKeyPair {
    let mut ikm = expand(root, "alias-hpke", mailbox.as_bytes());
    let pair = HpkeSealer::derive_keypair(&ikm);
    zeroize::Zeroize::zeroize(&mut ikm);
    pair
}

/// The token that reads and acknowledges this alias's mailbox.
pub fn mailbox_read_token(root: &RootKey, mailbox: &MailboxId) -> Token {
    Token::from_bytes(expand(root, "mailbox-read", mailbox.as_bytes()))
}

/// A 32-byte key for `label` and `context`, for modules that own their label
/// (`name-write`).
pub(crate) fn expand_for(root: &RootKey, label: &str, context: &[u8]) -> [u8; 32] {
    expand(root, label, context)
}

/// The key the group state (MLS keys and groups, invites) is sealed with.
pub fn groups_state_key(root: &RootKey) -> [u8; 32] {
    expand(root, "groups-state", &[])
}

/// The key the local state file is sealed with.
pub(crate) fn state_key(root: &RootKey) -> [u8; 32] {
    expand(root, "state", &[])
}

/// The key the messaging state (the Olm account, its sessions and the
/// contact list) is sealed with.
pub fn messaging_state_key(root: &RootKey) -> [u8; 32] {
    expand(root, "messaging-state", &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;

    #[test]
    fn derivations_are_deterministic_and_separated() {
        let mut rng = rng_from_seed([1; 32]);
        let root = RootKey::generate(&mut rng);
        let a = MailboxId::generate(&mut rng);
        let b = MailboxId::generate(&mut rng);

        assert_eq!(
            alias_keypair(&root, &a).public,
            alias_keypair(&root, &a).public
        );
        assert_ne!(
            alias_keypair(&root, &a).public,
            alias_keypair(&root, &b).public
        );
        assert_ne!(
            mailbox_read_token(&root, &a).as_bytes(),
            mailbox_read_token(&root, &b).as_bytes()
        );
        // Different labels over the same context give different keys.
        assert_ne!(
            &expand(&root, "alias-hpke", a.as_bytes()),
            mailbox_read_token(&root, &a).as_bytes()
        );

        assert_ne!(state_key(&root), messaging_state_key(&root));
        assert_ne!(state_key(&root), groups_state_key(&root));

        let other_root = RootKey::generate(&mut rng);
        assert_ne!(
            alias_keypair(&root, &a).public,
            alias_keypair(&other_root, &a).public
        );
    }
}
