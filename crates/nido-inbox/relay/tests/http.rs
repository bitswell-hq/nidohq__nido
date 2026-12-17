//! The relay over real HTTP: mailbox operations, tokens, retention, and the
//! gateway mode's alias and delivery endpoints.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use nido_inbox_core::alias::AliasAddress;
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::grant::MockGrantChecker;
use nido_inbox_core::keys::RootKey;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::relay::RETENTION_SECS;
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_core::seal::{HpkeSealer, MailSealer};
use nido_inbox_core::Error;
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;
use nido_inbox_relay::server::{spawn, Clock, GatewayConfig, Relay, RunningRelay};

const DOMAIN: &str = "mail.nido.fyi";

fn start(gateway: Option<GatewayConfig>) -> (RunningRelay, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(1_800_000_000));
    let n = now.clone();
    let clock: Clock = Arc::new(move || n.load(Ordering::SeqCst));
    let relay = Relay::new(None, gateway, clock).unwrap();
    (spawn("127.0.0.1:0", relay).unwrap(), now)
}

#[test]
fn put_fetch_since_ack_and_tokens_over_http() {
    let (relay, now) = start(None);
    let client = HttpMailbox::new(&relay.url);
    assert!(client.health().unwrap().ok);

    let mut rng = rng_from_seed([1; 32]);
    let id = MailboxId::generate(&mut rng);
    let read = Token::generate(&mut rng);
    let write = Token::generate(&mut rng);
    client.create(&id, &read.hash(), &write.hash()).unwrap();
    // Idempotent for the owner, refused for anyone else.
    client.create(&id, &read.hash(), &write.hash()).unwrap();
    let stranger = Token::generate(&mut rng);
    assert_eq!(
        client.create(&id, &stranger.hash(), &stranger.hash()),
        Err(Error::Conflict)
    );

    for i in 1..=3u64 {
        assert_eq!(
            client
                .put(&id, &write, format!("blob {i}").as_bytes())
                .unwrap(),
            i
        );
    }
    assert_eq!(client.put(&id, &read, b"x"), Err(Error::Unauthorized));
    assert_eq!(client.put(&id, &stranger, b"x"), Err(Error::Unauthorized));
    assert_eq!(client.fetch_since(&id, &write, 0), Err(Error::Unauthorized));

    let all = client.fetch_since(&id, &read, 0).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[2].blob, b"blob 3");
    assert_eq!(client.fetch_since(&id, &read, 2).unwrap().len(), 1);

    assert_eq!(client.ack(&id, &read, 2).unwrap(), 2);
    assert_eq!(client.fetch_since(&id, &read, 0).unwrap().len(), 1);

    // Unacknowledged mail is gone after 45 days.
    now.fetch_add(RETENTION_SECS, Ordering::SeqCst);
    assert!(client.fetch_since(&id, &read, 0).unwrap().is_empty());

    let missing = MailboxId::from_bytes([0xee; 32]);
    assert_eq!(client.fetch_since(&missing, &read, 0), Err(Error::NotFound));
    relay.stop();
}

#[test]
fn deleting_a_mailbox_over_http_stops_delivery() {
    let (relay, _) = start(None);
    let client = HttpMailbox::new(&relay.url);
    let mut rng = rng_from_seed([3; 32]);
    let id = MailboxId::generate(&mut rng);
    let read = Token::generate(&mut rng);
    let write = Token::generate(&mut rng);
    client.create(&id, &read.hash(), &write.hash()).unwrap();
    client.put(&id, &write, b"before").unwrap();

    assert_eq!(client.delete(&id, &write), Err(Error::Unauthorized));
    assert_eq!(client.delete(&id, &read).unwrap(), 1);
    assert_eq!(client.put(&id, &write, b"after"), Err(Error::NotFound));
    assert_eq!(client.fetch_since(&id, &read, 0), Err(Error::NotFound));
    relay.stop();
}

#[test]
fn gateway_mode_seals_ten_messages_and_bounces_a_revoked_alias() {
    let mut rng = rng_from_seed([2; 32]);
    let admin = Token::generate(&mut rng);
    let (relay, _) = start(Some(GatewayConfig {
        mail_domain: DOMAIN.into(),
        gateway_key: b"test gateway key".to_vec(),
        admin: Box::new(MockGrantChecker::new(&admin)),
    }));
    let gw = GatewayAdmin::new(&relay.url, &admin.to_hex());
    let mailboxes = HttpMailbox::new(&relay.url);
    let root = RootKey::generate(&mut rng);

    let mut aliases = Vec::new();
    for _ in 0..3 {
        let address = AliasAddress::generate(&mut rng, DOMAIN);
        let mailbox = MailboxId::generate(&mut rng);
        let created = gw
            .create_alias(&CreateAlias {
                local: address.local().into(),
                mailbox_id: mailbox.to_hex(),
                public_key: alias_keypair(&root, &mailbox).public.to_hex(),
            })
            .unwrap();
        assert_eq!(created.address, address.to_string());
        let read = mailbox_read_token(&root, &mailbox);
        let write_hash =
            nido_inbox_core::mailbox::TokenHash::from_hex(&created.write_token_hash).unwrap();
        mailboxes
            .create(&mailbox, &read.hash(), &write_hash)
            .unwrap();
        aliases.push((address, mailbox));
    }

    // A wrong admin token changes nothing.
    let intruder = GatewayAdmin::new(&relay.url, &Token::generate(&mut rng).to_hex());
    assert_eq!(
        intruder.revoke_alias(aliases[0].0.local()),
        Err(Error::Unauthorized)
    );

    for i in 0..10 {
        let (address, _) = &aliases[i % 3];
        let mail = format!(
            "From: sender{i}@example.com\r\nTo: {address}\r\nSubject: note {i}\r\n\r\nbody {i}\r\n"
        );
        let r = gw.deliver(&address.to_string(), mail.as_bytes()).unwrap();
        assert_eq!(r.outcome, "delivered", "{r:?}");
    }

    // Every stored blob is sealed and opens only with the alias key.
    let mut opened = 0;
    for (address, mailbox) in &aliases {
        let read = mailbox_read_token(&root, mailbox);
        let pair = alias_keypair(&root, mailbox);
        for m in mailboxes.fetch_since(mailbox, &read, 0).unwrap() {
            assert!(!m.blob.windows(7).any(|w| w == b"Subject"));
            let plain = HpkeSealer
                .open(&pair.secret, &address.aad(), &m.blob)
                .unwrap();
            assert!(String::from_utf8(plain).unwrap().contains("Subject: note"));
            opened += 1;
        }
    }
    assert_eq!(opened, 10);

    let (revoked, _) = &aliases[0];
    gw.revoke_alias(revoked.local()).unwrap();
    let r = gw
        .deliver(
            &revoked.to_string(),
            b"From: a@b.c\r\nSubject: late\r\n\r\nx\r\n",
        )
        .unwrap();
    assert_eq!(r.outcome, "rejected");
    assert_eq!(r.reason.as_deref(), Some("5.1.1 Address does not exist"));
    let unknown = gw
        .deliver(
            "nobody-here-10@mail.nido.fyi",
            b"From: a@b.c\r\nSubject: x\r\n\r\nx\r\n",
        )
        .unwrap();
    assert_eq!(unknown, r);
    relay.stop();
}

#[test]
fn write_limits_over_http_refuse_a_second_put_and_a_late_one() {
    let (relay, now) = start(None);
    let client = HttpMailbox::new(&relay.url);
    let mut rng = rng_from_seed([7; 32]);
    let (id, read, write) = (
        MailboxId::generate(&mut rng),
        Token::generate(&mut rng),
        Token::generate(&mut rng),
    );
    client.create(&id, &read.hash(), &write.hash()).unwrap();
    let t = now.load(Ordering::SeqCst);
    assert_eq!(
        client.limit_writes(&id, &write, Some(1), Some(t + 100)),
        Err(Error::Unauthorized)
    );
    client
        .limit_writes(&id, &read, Some(1), Some(t + 100))
        .unwrap();
    assert_eq!(client.put(&id, &write, b"once"), Ok(1));
    assert_eq!(client.put(&id, &write, b"twice"), Err(Error::UsedUp));

    let (late, late_read, late_write) = (
        MailboxId::generate(&mut rng),
        Token::generate(&mut rng),
        Token::generate(&mut rng),
    );
    client
        .create(&late, &late_read.hash(), &late_write.hash())
        .unwrap();
    client
        .limit_writes(&late, &late_read, None, Some(t + 100))
        .unwrap();
    now.store(t + 100, Ordering::SeqCst);
    assert_eq!(client.put(&late, &late_write, b"late"), Err(Error::Expired));
    assert_eq!(client.fetch_since(&id, &read, 0).unwrap().len(), 1);
    relay.stop();
}
