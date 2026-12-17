//! `nido-inbox check-gateway`: one end-to-end suite for any gateway: the
//! Worker under `wrangler dev`, the deployed Worker, or the offline gateway.
//!
//! It makes a throwaway root key (never saved), creates three aliases, sends
//! ten messages, checks that every stored blob is sealed and opens only with
//! its alias key, checks the relay's tokens, revokes one alias and checks that
//! it bounces exactly like an alias that never existed, then revokes the rest.

use std::path::Path;

use nido_inbox_core::alias::AliasAddress;
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::keys::RootKey;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token, TokenHash};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::{is_envelope, HpkeSealer, MailSealer};
use nido_inbox_core::Error;
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;

use crate::home::Res;
use crate::send::{envelope_from, send, Sent, Via};

pub struct CheckArgs<'a> {
    pub gateway: &'a str,
    pub relay: &'a str,
    pub mail_domain: &'a str,
    pub admin_token: &'a str,
    pub via: Via,
    pub eml_dir: Option<&'a Path>,
}

struct Report {
    failures: usize,
}

impl Report {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            println!("ok    {what}");
        } else {
            println!("FAIL  {what}");
            self.failures += 1;
        }
    }
}

fn generated_messages(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            format!(
                "From: Check Sender {i} <sender{i}@example.com>\r\n\
                 To: someone@example.com\r\n\
                 Subject: gateway check {i}\r\n\
                 Message-ID: <check-{i}@example.com>\r\n\
                 Date: Thu, 17 Dec 2026 08:00:{i:02} +0000\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 \r\n\
                 Plaintext marker GATEWAY-CHECK-{i}.\r\n"
            )
            .into_bytes()
        })
        .collect()
}

fn load_messages(dir: &Path) -> Res<Vec<Vec<u8>>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("reading {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "eml"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| std::fs::read(p).map_err(|e| format!("reading {}: {e}", p.display())))
        .collect()
}

/// A line of plaintext that must never appear in what the relay stores.
fn marker(raw: &[u8]) -> Vec<u8> {
    let subject = mail_parser::MessageParser::default()
        .parse(raw)
        .and_then(|m| m.subject().map(str::to_string))
        .unwrap_or_default();
    if subject.len() >= 6 {
        subject.into_bytes()
    } else {
        b"Subject:".to_vec()
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn run(a: &CheckArgs) -> Res<()> {
    let mut r = Report { failures: 0 };
    let mut rng = os_rng().map_err(|e| e.to_string())?;
    let admin = GatewayAdmin::new(a.gateway, a.admin_token);
    let relay = HttpMailbox::new(a.relay);

    let health = relay.health().map_err(|e| format!("relay health: {e}"))?;
    r.check(health.ok, &format!("relay at {} is healthy", a.relay));
    let gw_health = HttpMailbox::new(a.gateway)
        .health()
        .map_err(|e| format!("gateway health: {e}"))?;
    r.check(
        gw_health.ok && gw_health.mail_domain.as_deref() == Some(a.mail_domain),
        &format!("gateway at {} serves {}", a.gateway, a.mail_domain),
    );

    let messages = match a.eml_dir {
        Some(dir) => load_messages(dir)?,
        None => generated_messages(10),
    };
    r.check(
        messages.len() >= 10,
        &format!("{} messages to send", messages.len()),
    );

    let root = RootKey::generate(&mut rng);
    let intruder = GatewayAdmin::new(a.gateway, &Token::generate(&mut rng).to_hex());
    let probe = AliasAddress::generate(&mut rng, a.mail_domain);
    let refused = intruder.create_alias(&CreateAlias {
        local: probe.local().into(),
        mailbox_id: MailboxId::generate(&mut rng).to_hex(),
        public_key: alias_keypair(&root, &MailboxId::generate(&mut rng))
            .public
            .to_hex(),
    });
    r.check(
        matches!(refused, Err(Error::Unauthorized)),
        "a wrong admin token cannot create an alias",
    );

    let mut aliases: Vec<(AliasAddress, MailboxId)> = Vec::new();
    while aliases.len() < 3 {
        let address = AliasAddress::generate(&mut rng, a.mail_domain);
        let mailbox = MailboxId::generate(&mut rng);
        let created = match admin.create_alias(&CreateAlias {
            local: address.local().into(),
            mailbox_id: mailbox.to_hex(),
            public_key: alias_keypair(&root, &mailbox).public.to_hex(),
        }) {
            Err(Error::Conflict) => continue, // that name is taken; draw again
            other => other.map_err(|e| format!("creating {address}: {e}"))?,
        };
        let write = TokenHash::from_hex(&created.write_token_hash).map_err(|e| e.to_string())?;
        relay
            .create(
                &mailbox,
                &mailbox_read_token(&root, &mailbox).hash(),
                &write,
            )
            .map_err(|e| format!("registering mailbox for {address}: {e}"))?;
        println!("      created {address}");
        aliases.push((address, mailbox));
    }

    let mut delivered = 0;
    for (i, raw) in messages.iter().enumerate() {
        let (address, _) = &aliases[i % aliases.len()];
        match send(
            a.gateway,
            a.via,
            &envelope_from(raw),
            &address.to_string(),
            raw,
            Some(a.admin_token),
        )? {
            Sent::Delivered => delivered += 1,
            Sent::Rejected(reason) => println!("      message {i} rejected: {reason}"),
        }
    }
    r.check(
        delivered == messages.len(),
        &format!("{delivered}/{} messages accepted", messages.len()),
    );

    let mut sealed = 0;
    let mut opened_exact = 0;
    let mut leaked = 0;
    for (i, (address, mailbox)) in aliases.iter().enumerate() {
        let read = mailbox_read_token(&root, mailbox);
        let pair = alias_keypair(&root, mailbox);
        let stored = relay
            .fetch_since(mailbox, &read, 0)
            .map_err(|e| format!("fetching {address}: {e}"))?;
        let sent: Vec<&Vec<u8>> = messages
            .iter()
            .enumerate()
            .filter(|(j, _)| j % aliases.len() == i)
            .map(|(_, m)| m)
            .collect();
        for (m, original) in stored.iter().zip(&sent) {
            if is_envelope(&m.blob) {
                sealed += 1;
            }
            if contains(&m.blob, &marker(original)) {
                leaked += 1;
            }
            if HpkeSealer
                .open(&pair.secret, &address.aad(), &m.blob)
                .is_ok_and(|p| &p == *original)
            {
                opened_exact += 1;
            }
            // The envelope does not open for another alias.
            let (other_addr, other_mb) = &aliases[(i + 1) % aliases.len()];
            if HpkeSealer
                .open(
                    &alias_keypair(&root, other_mb).secret,
                    &other_addr.aad(),
                    &m.blob,
                )
                .is_ok()
            {
                leaked += 1;
            }
        }
    }
    r.check(
        sealed == messages.len(),
        &format!(
            "{sealed}/{} stored blobs are sealed envelopes",
            messages.len()
        ),
    );
    r.check(
        leaked == 0,
        "no stored blob contains its subject, and none opens for another alias",
    );
    r.check(
        opened_exact == messages.len(),
        &format!(
            "{opened_exact}/{} open with their alias key to the exact message sent",
            messages.len()
        ),
    );

    let (_, mb0) = &aliases[0];
    let (_, mb1) = &aliases[1];
    let other_read = mailbox_read_token(&root, mb1);
    r.check(
        matches!(
            relay.fetch_since(mb0, &other_read, 0),
            Err(Error::Unauthorized)
        ),
        "one mailbox's read token cannot read another",
    );
    r.check(
        matches!(
            relay.put(mb0, &mailbox_read_token(&root, mb0), b"forged"),
            Err(Error::Unauthorized)
        ),
        "a read token cannot write",
    );

    let acked = relay
        .ack(mb1, &other_read, u64::MAX)
        .map_err(|e| e.to_string())?;
    let left = relay
        .fetch_since(mb1, &other_read, 0)
        .map_err(|e| e.to_string())?;
    r.check(
        acked > 0 && left.is_empty(),
        &format!("ACK deletes ({acked} removed, {} left)", left.len()),
    );

    let (revoked, _) = &aliases[0];
    admin
        .revoke_alias(revoked.local())
        .map_err(|e| format!("revoking {revoked}: {e}"))?;
    let bounce = send(
        a.gateway,
        a.via,
        "late@example.com",
        &revoked.to_string(),
        &messages[0],
        Some(a.admin_token),
    )?;
    r.check(
        matches!(&bounce, Sent::Rejected(reason) if reason.starts_with("5.1.1")),
        &format!("revoked {revoked} bounces ({bounce:?})"),
    );
    let unknown = AliasAddress::generate(&mut rng, a.mail_domain);
    let unknown_bounce = send(
        a.gateway,
        a.via,
        "late@example.com",
        &unknown.to_string(),
        &messages[0],
        Some(a.admin_token),
    )?;
    r.check(
        unknown_bounce == bounce,
        "an unknown alias bounces exactly like a revoked one",
    );
    let recreated = admin.create_alias(&CreateAlias {
        local: revoked.local().into(),
        mailbox_id: MailboxId::generate(&mut rng).to_hex(),
        public_key: alias_keypair(&root, &MailboxId::generate(&mut rng))
            .public
            .to_hex(),
    });
    r.check(
        matches!(recreated, Err(Error::Conflict)),
        "a revoked alias cannot be issued again",
    );

    for (address, _) in &aliases[1..] {
        admin
            .revoke_alias(address.local())
            .map_err(|e| format!("cleaning up {address}: {e}"))?;
    }
    println!("      revoked the check's aliases");

    if r.failures == 0 {
        println!("gateway check passed");
        Ok(())
    } else {
        Err(format!("gateway check: {} failure(s)", r.failures))
    }
}
