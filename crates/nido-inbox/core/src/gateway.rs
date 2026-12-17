//! The email gateway's decisions, shared by the Cloudflare Worker (through the
//! WebAssembly build) and the native offline gateway.
//!
//! For each inbound message: normalise the envelope recipient, look up its
//! route, refuse unknown or revoked aliases, check the message is mail and not
//! too large, then seal the raw message to the alias's public key. The
//! plaintext never leaves this call; only the sealed envelope is returned.
//!
//! Unknown and revoked aliases get the same rejection, so a sender cannot tell
//! an alias that never existed from one that was switched off.

use hmac::{KeyInit, Mac};
use sha2::Sha256;

use crate::alias::{AliasAddress, AliasStatus, Route, RouteTable};
use crate::mailbox::{MailboxId, Token};
use crate::rng::CryptoRng;
use crate::seal::{HpkeSealer, MailSealer};
use crate::{Error, Result, PROTOCOL_LABEL};

/// The largest raw message the gateway seals. Leaves room for the envelope
/// under the relay's blob limit.
pub const MAX_MAIL_BYTES: usize = 1_500_000;

/// Why a message bounced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// Not on our mail domain, unknown, or revoked: all look the same outside.
    NoSuchAddress,
    TooLarge,
    NotMail,
}

impl Rejection {
    /// The reason handed to the sending server.
    pub fn smtp_reason(self) -> &'static str {
        match self {
            Rejection::NoSuchAddress => "5.1.1 Address does not exist",
            Rejection::TooLarge => "5.3.4 Message too big for this address",
            Rejection::NotMail => "5.6.0 Message could not be parsed",
        }
    }

    pub fn from_error(e: &Error) -> Self {
        match e {
            Error::TooLarge { .. } => Rejection::TooLarge,
            Error::Malformed(_) => Rejection::NotMail,
            _ => Rejection::NoSuchAddress,
        }
    }
}

/// What to do with one inbound message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Deliver {
        mailbox_id: MailboxId,
        envelope: Vec<u8>,
    },
    Reject(Rejection),
}

/// Minimal RFC 5322 shape check: a header block (first line a `Name: value`
/// field) followed by a blank line. The gateway does no content scanning.
pub fn check_message(raw: &[u8]) -> Result<()> {
    if raw.len() > MAX_MAIL_BYTES {
        return Err(Error::TooLarge {
            size: raw.len(),
            limit: MAX_MAIL_BYTES,
        });
    }
    let has_separator =
        raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.windows(2).any(|w| w == b"\n\n");
    let first_line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
    let first_is_field = first_line
        .iter()
        .position(|b| *b == b':')
        .is_some_and(|i| i > 0 && first_line[..i].iter().all(|b| b.is_ascii_graphic()));
    if has_separator && first_is_field {
        Ok(())
    } else {
        Err(Error::Malformed("message: no RFC 5322 header block"))
    }
}

/// Seal `raw` for `address` when `route` is active.
pub fn seal_for_route(
    address: &AliasAddress,
    route: &Route,
    raw: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>> {
    if route.status != AliasStatus::Active {
        return Err(Error::AliasRevoked);
    }
    check_message(raw)?;
    HpkeSealer.seal(&route.public_key, &address.aad(), raw, rng)
}

/// The whole gateway decision for one message.
pub fn process(
    recipient: &str,
    mail_domain: &str,
    raw: &[u8],
    routes: &impl RouteTable,
    rng: &mut impl CryptoRng,
) -> Outcome {
    let result = AliasAddress::parse(recipient, mail_domain).and_then(|address| {
        let route = routes.lookup(address.local()).ok_or(Error::UnknownAlias)?;
        let envelope = seal_for_route(&address, &route, raw, rng)?;
        Ok((route.mailbox_id, envelope))
    });
    match result {
        Ok((mailbox_id, envelope)) => Outcome::Deliver {
            mailbox_id,
            envelope,
        },
        Err(e) => Outcome::Reject(Rejection::from_error(&e)),
    }
}

/// The gateway's write token for a mailbox: HMAC-SHA256 under the gateway's
/// secret key. The routing table never stores write tokens; the gateway
/// recomputes them, and the relay holds only their hashes.
pub fn mailbox_write_token(gateway_key: &[u8], mailbox: &MailboxId) -> Token {
    let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(gateway_key)
        .expect("HMAC takes any key length");
    mac.update(format!("{PROTOCOL_LABEL}/gateway-write").as_bytes());
    mac.update(mailbox.as_bytes());
    Token::from_bytes(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alias::MemoryRouteTable;
    use crate::derive::alias_keypair;
    use crate::keys::RootKey;
    use crate::rng::rng_from_seed;

    const DOMAIN: &str = "mail.nido.fyi";
    const MAIL: &[u8] = b"From: shop@example.com\r\nTo: quiet-otter-42@mail.nido.fyi\r\nSubject: Your receipt\r\n\r\nThanks for your order.\r\n";

    fn table(root: &RootKey) -> (MemoryRouteTable, MailboxId) {
        let mailbox = MailboxId::from_bytes([3; 32]);
        let mut t = MemoryRouteTable::default();
        t.insert(
            "quiet-otter-42",
            Route {
                mailbox_id: mailbox,
                public_key: alias_keypair(root, &mailbox).public,
                status: AliasStatus::Active,
            },
        )
        .unwrap();
        (t, mailbox)
    }

    #[test]
    fn delivers_sealed_mail_that_only_the_alias_opens() {
        let mut rng = rng_from_seed([1; 32]);
        let root = RootKey::generate(&mut rng);
        let (t, mailbox) = table(&root);
        let Outcome::Deliver {
            mailbox_id,
            envelope,
        } = process("Quiet-Otter-42@mail.nido.fyi", DOMAIN, MAIL, &t, &mut rng)
        else {
            panic!("expected delivery");
        };
        assert_eq!(mailbox_id, mailbox);
        assert!(!envelope.windows(7).any(|w| w == b"receipt"));
        let address = AliasAddress::parse("quiet-otter-42@mail.nido.fyi", DOMAIN).unwrap();
        let opened = HpkeSealer
            .open(
                &alias_keypair(&root, &mailbox).secret,
                &address.aad(),
                &envelope,
            )
            .unwrap();
        assert_eq!(opened, MAIL);
    }

    #[test]
    fn unknown_revoked_and_foreign_all_bounce_alike() {
        let mut rng = rng_from_seed([2; 32]);
        let root = RootKey::generate(&mut rng);
        let (mut t, _) = table(&root);
        let bounce = Outcome::Reject(Rejection::NoSuchAddress);
        assert_eq!(
            process("nobody-here-11@mail.nido.fyi", DOMAIN, MAIL, &t, &mut rng),
            bounce
        );
        assert_eq!(
            process("quiet-otter-42@nido.fyi", DOMAIN, MAIL, &t, &mut rng),
            bounce
        );
        t.revoke("quiet-otter-42").unwrap();
        assert_eq!(
            process("quiet-otter-42@mail.nido.fyi", DOMAIN, MAIL, &t, &mut rng),
            bounce
        );
    }

    #[test]
    fn non_mail_and_oversized_bounce() {
        let mut rng = rng_from_seed([3; 32]);
        let root = RootKey::generate(&mut rng);
        let (t, _) = table(&root);
        let to = "quiet-otter-42@mail.nido.fyi";
        assert_eq!(
            process(to, DOMAIN, b"just some bytes", &t, &mut rng),
            Outcome::Reject(Rejection::NotMail)
        );
        let mut big = MAIL.to_vec();
        big.resize(MAX_MAIL_BYTES + 1, b'x');
        assert_eq!(
            process(to, DOMAIN, &big, &t, &mut rng),
            Outcome::Reject(Rejection::TooLarge)
        );
    }

    #[test]
    fn write_tokens_are_per_mailbox_and_per_key() {
        let a = MailboxId::from_bytes([1; 32]);
        let b = MailboxId::from_bytes([2; 32]);
        let t1 = mailbox_write_token(b"gateway key one", &a);
        assert_eq!(
            t1.as_bytes(),
            mailbox_write_token(b"gateway key one", &a).as_bytes()
        );
        assert_ne!(
            t1.as_bytes(),
            mailbox_write_token(b"gateway key one", &b).as_bytes()
        );
        assert_ne!(
            t1.as_bytes(),
            mailbox_write_token(b"gateway key two", &a).as_bytes()
        );
    }
}
