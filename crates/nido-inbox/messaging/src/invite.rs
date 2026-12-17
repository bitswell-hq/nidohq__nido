//! Invite links: a one-use contact card with a deadline, as a link someone
//! can open once to become your contact.
//!
//! The relay enforces both limits on the card's intro mailbox: it takes one
//! write, and none at or after the deadline. A second person opening the link
//! is refused by the relay at once, even if the inviter has not read the
//! first answer yet; so is anyone opening it late. The joiner also checks
//! the deadline before writing.
//!
//! Text form: `nido-invite1:` followed by unpadded base64url of
//!
//! ```text
//! 8       deadline, unix seconds, big-endian
//! u16 len ‖ the inviter's name (UTF-8, may be empty)
//! ...     the contact card's bytes (as in `nido-card1:`)
//! ```
//!
//! Like a card, an invite carries secrets (the intro write token and key):
//! send it to one person, not a public post.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::card::{ContactCard, CARD_PREFIX};
use crate::{Error, Result};

pub const INVITE_PREFIX: &str = "nido-invite1:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub card: ContactCard,
    /// No one can use the link at or after this time (unix seconds).
    pub expires_at: u64,
    /// The name the inviter goes by, offered as the contact's name.
    pub from: Option<String>,
}

impl Invite {
    pub fn to_text(&self) -> String {
        let card = self.card.to_text();
        let card = URL_SAFE_NO_PAD
            .decode(&card[CARD_PREFIX.len()..])
            .expect("a card's own text decodes");
        let from = self.from.as_deref().unwrap_or("").as_bytes();
        let mut b = Vec::with_capacity(card.len() + from.len() + 10);
        b.extend_from_slice(&self.expires_at.to_be_bytes());
        let len = u16::try_from(from.len()).expect("names are short");
        b.extend_from_slice(&len.to_be_bytes());
        b.extend_from_slice(from);
        b.extend_from_slice(&card);
        format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(b))
    }

    /// Parse an invite link, ignoring whitespace (a link pasted from a chat
    /// window often wraps).
    pub fn parse(text: &str) -> Result<Self> {
        let compact: String = text.split_whitespace().collect();
        let body = compact
            .strip_prefix(INVITE_PREFIX)
            .ok_or(Error::BadCard("missing the nido-invite1: prefix"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| Error::BadCard("not base64url"))?;
        if bytes.len() < 10 {
            return Err(Error::BadCard("truncated"));
        }
        let expires_at = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        let len = u16::from_be_bytes(bytes[8..10].try_into().expect("2 bytes")) as usize;
        let rest = &bytes[10..];
        if rest.len() < len {
            return Err(Error::BadCard("truncated"));
        }
        let from =
            std::str::from_utf8(&rest[..len]).map_err(|_| Error::BadCard("name is not UTF-8"))?;
        let card = ContactCard::parse(&format!(
            "{CARD_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&rest[len..])
        ))?;
        Ok(Self {
            card,
            expires_at,
            from: (!from.is_empty()).then(|| from.to_string()),
        })
    }

    pub fn expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::BoxKey;
    use nido_inbox_core::mailbox::{MailboxId, Token};
    use nido_inbox_core::rng::rng_from_seed;

    fn invite(from: Option<&str>) -> Invite {
        let mut rng = rng_from_seed([4; 32]);
        Invite {
            card: ContactCard {
                identity_key: vec![1; 32],
                one_time_key: vec![2; 32],
                relay: "http://127.0.0.1:8790".into(),
                intro_mailbox: MailboxId::generate(&mut rng),
                intro_write: Token::generate(&mut rng),
                intro_key: BoxKey::generate(&mut rng),
                reply_read_hash: Token::generate(&mut rng).hash(),
            },
            expires_at: 1_797_500_000,
            from: from.map(str::to_string),
        }
    }

    #[test]
    fn text_round_trips_with_and_without_a_name() {
        for from in [Some("alice"), None] {
            let i = invite(from);
            let text = i.to_text();
            assert!(text.starts_with(INVITE_PREFIX));
            assert_eq!(Invite::parse(&text).unwrap(), i);
            let wrapped: String = text
                .as_bytes()
                .chunks(30)
                .map(|l| format!("{}\n", std::str::from_utf8(l).unwrap()))
                .collect();
            assert_eq!(Invite::parse(&wrapped).unwrap(), i);
        }
    }

    #[test]
    fn junk_and_cards_are_not_invites() {
        let i = invite(Some("alice"));
        assert!(Invite::parse(&i.card.to_text()).is_err());
        let text = i.to_text();
        assert!(Invite::parse(&text[..20]).is_err());
        assert!(Invite::parse(&format!("{text}AAAA")).is_err());
        assert!(i.expired(i.expires_at) && !i.expired(i.expires_at - 1));
    }
}
