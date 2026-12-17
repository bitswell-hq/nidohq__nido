//! Contact cards: what Bob hands Alice, by paste or QR, so she can write to
//! him. A card is single-use: its one-time key and intro mailbox die with the
//! first hello.
//!
//! Text form: `nido-card1:` followed by unpadded base64url of
//!
//! ```text
//! u16 len ‖ identity key
//! u16 len ‖ one-time key
//! 32      intro mailbox id
//! 32      intro mailbox write token
//! 32      intro mailbox key
//! 32      SHA-256 of the read token Bob will use on the mailbox Alice writes to
//! u16 len ‖ relay URL (UTF-8)
//! ```
//!
//! The last hash lets Alice register Bob's mailbox on the relay without ever
//! holding the token that reads or deletes it.
//!
//! A card carries secrets (the intro write token and key): it belongs in a
//! direct paste or a QR shown in person, not a public post.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nido_inbox_core::mailbox::{MailboxId, Token, TokenHash};

use crate::crypto::BoxKey;
use crate::{Error, Result};

pub const CARD_PREFIX: &str = "nido-card1:";

#[derive(Clone, Debug)]
pub struct ContactCard {
    pub identity_key: Vec<u8>,
    pub one_time_key: Vec<u8>,
    pub relay: String,
    pub intro_mailbox: MailboxId,
    pub intro_write: Token,
    pub intro_key: BoxKey,
    pub reply_read_hash: TokenHash,
}

// Token has no PartialEq of its own (it is a secret); cards compare by bytes.
impl PartialEq for ContactCard {
    fn eq(&self, other: &Self) -> bool {
        self.identity_key == other.identity_key
            && self.one_time_key == other.one_time_key
            && self.relay == other.relay
            && self.intro_mailbox == other.intro_mailbox
            && self.intro_write.as_bytes() == other.intro_write.as_bytes()
            && self.intro_key == other.intro_key
            && self.reply_read_hash == other.reply_read_hash
    }
}

impl Eq for ContactCard {}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).expect("card fields are under 64 KiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(Error::BadCard("truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    fn sized(&mut self) -> Result<&'a [u8]> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"));
        self.take(len as usize)
    }
}

impl ContactCard {
    pub fn to_text(&self) -> String {
        let mut b = Vec::with_capacity(256);
        put_bytes(&mut b, &self.identity_key);
        put_bytes(&mut b, &self.one_time_key);
        b.extend_from_slice(self.intro_mailbox.as_bytes());
        b.extend_from_slice(self.intro_write.as_bytes());
        b.extend_from_slice(self.intro_key.as_bytes());
        b.extend_from_slice(&hex::decode(self.reply_read_hash.to_hex()).expect("hex from to_hex"));
        put_bytes(&mut b, self.relay.as_bytes());
        format!("{CARD_PREFIX}{}", URL_SAFE_NO_PAD.encode(b))
    }

    /// Parse a card, tolerating surrounding whitespace and line breaks (a
    /// card pasted from a chat window often wraps).
    pub fn parse(text: &str) -> Result<Self> {
        let compact: String = text.split_whitespace().collect();
        let body = compact
            .strip_prefix(CARD_PREFIX)
            .ok_or(Error::BadCard("missing the nido-card1: prefix"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| Error::BadCard("not base64url"))?;
        let mut r = Reader(&bytes);
        let identity_key = r.sized()?.to_vec();
        let one_time_key = r.sized()?.to_vec();
        let intro_mailbox = MailboxId::from_bytes(r.array()?);
        let intro_write = Token::from_bytes(r.array()?);
        let intro_key = BoxKey::from_bytes(r.array()?);
        let reply_read_hash = TokenHash::from_hex(&hex::encode(r.array()?))
            .map_err(|_| Error::BadCard("reply hash"))?;
        let relay = String::from_utf8(r.sized()?.to_vec())
            .map_err(|_| Error::BadCard("relay is not UTF-8"))?;
        if !r.0.is_empty() {
            return Err(Error::BadCard("trailing bytes"));
        }
        if identity_key.is_empty() || one_time_key.is_empty() {
            return Err(Error::BadCard("missing a key"));
        }
        Ok(Self {
            identity_key,
            one_time_key,
            relay,
            intro_mailbox,
            intro_write,
            intro_key,
            reply_read_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nido_inbox_core::rng::rng_from_seed;

    fn card() -> ContactCard {
        let mut rng = rng_from_seed([9; 32]);
        ContactCard {
            identity_key: vec![1; 32],
            one_time_key: vec![2; 32],
            relay: "http://127.0.0.1:8790".into(),
            intro_mailbox: MailboxId::generate(&mut rng),
            intro_write: Token::generate(&mut rng),
            intro_key: BoxKey::generate(&mut rng),
            reply_read_hash: Token::generate(&mut rng).hash(),
        }
    }

    #[test]
    fn text_round_trips_and_survives_wrapping() {
        let c = card();
        let text = c.to_text();
        assert!(text.starts_with(CARD_PREFIX));
        assert_eq!(ContactCard::parse(&text).unwrap(), c);
        let wrapped: String = text
            .as_bytes()
            .chunks(40)
            .map(|l| format!("  {}\n", std::str::from_utf8(l).unwrap()))
            .collect();
        assert_eq!(ContactCard::parse(&wrapped).unwrap(), c);
    }

    #[test]
    fn junk_is_refused() {
        let text = card().to_text();
        assert!(ContactCard::parse("hello").is_err());
        assert!(ContactCard::parse(&text[..text.len() - 4]).is_err());
        assert!(ContactCard::parse(&format!("{text}AAAA")).is_err());
    }
}
