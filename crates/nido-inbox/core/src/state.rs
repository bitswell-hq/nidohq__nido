//! The client's local state, pickled: serialised and sealed under a key
//! derived from the root key, so the file on disk reveals neither the aliases
//! nor which mailboxes they feed.
//!
//! On-disk form: `nonce (24 bytes) ‖ XChaCha20-Poly1305(state JSON)` with
//! associated data `nido-inbox/v1/state`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::alias::AliasRecord;
use crate::derive::state_key;
use crate::keys::RootKey;
use crate::name::NameMailbox;
use crate::rng::{random_array, CryptoRng};
use crate::{Error, Result, PROTOCOL_LABEL};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxState {
    pub aliases: Vec<AliasRecord>,
    /// Mailboxes published next to Nido names. Omitted while empty, so state
    /// written before names existed reads and writes the same bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<NameMailbox>,
}

fn aad() -> String {
    format!("{PROTOCOL_LABEL}/state")
}

fn cipher(root: &RootKey) -> XChaCha20Poly1305 {
    let mut key = state_key(root);
    let c = XChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
    key.zeroize();
    c
}

/// Seal `state` under the root key.
pub fn pickle(root: &RootKey, state: &InboxState, rng: &mut impl CryptoRng) -> Result<Vec<u8>> {
    let mut json = serde_json::to_vec(state).map_err(|_| Error::Encrypt)?;
    let nonce: [u8; 24] = random_array(rng);
    let aad = aad();
    let ct = cipher(root)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &json,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Encrypt)?;
    json.zeroize();
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a pickled state.
pub fn unpickle(root: &RootKey, bytes: &[u8]) -> Result<InboxState> {
    if bytes.len() < 24 {
        return Err(Error::Malformed("pickled state"));
    }
    let (nonce, ct) = bytes.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().expect("24 bytes");
    let aad = aad();
    let mut json = cipher(root)
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let state = serde_json::from_slice(&json).map_err(|_| Error::Malformed("state JSON"));
    json.zeroize();
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alias::{AliasAddress, AliasStatus};
    use crate::mailbox::MailboxId;
    use crate::rng::rng_from_seed;

    #[test]
    fn pickled_state_round_trips_and_hides_aliases() {
        let mut rng = rng_from_seed([1; 32]);
        let root = RootKey::generate(&mut rng);
        let state = InboxState {
            aliases: vec![AliasRecord {
                address: AliasAddress::parse("quiet-otter-42@mail.nido.fyi", "mail.nido.fyi")
                    .unwrap(),
                mailbox_id: MailboxId::generate(&mut rng),
                label: Some("shop".into()),
                created_at: 1,
                status: AliasStatus::Active,
                read_up_to: 0,
            }],
            names: vec![],
        };
        let bytes = pickle(&root, &state, &mut rng).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"otter"));
        assert_eq!(unpickle(&root, &bytes).unwrap(), state);

        let other = RootKey::generate(&mut rng);
        assert_eq!(unpickle(&other, &bytes), Err(Error::Decrypt));
    }
}
