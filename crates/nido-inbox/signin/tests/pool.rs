//! A pool entry handed out the way the provider does it (create the alias at
//! the gateway, register its mailbox with the relay), then mail to it opened
//! on the device; revoking the alias bounces the next message.

use std::sync::Arc;

use nido_inbox_core::grant::MockGrantChecker;
use nido_inbox_core::keys::RootKey;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token, TokenHash};
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;
use nido_inbox_relay::server::{spawn, GatewayConfig, Relay};
use nido_inbox_signin::{new_pool, read_inbox, PoolEntry};

const DOMAIN: &str = "mail.nido.fyi";

fn hand_out(admin: &GatewayAdmin, relay: &HttpMailbox, entry: &PoolEntry, local: &str) {
    let created = admin
        .create_alias(&CreateAlias {
            local: local.to_string(),
            mailbox_id: entry.mailbox_id.clone(),
            public_key: entry.public_key.clone(),
        })
        .unwrap();
    relay
        .create(
            &MailboxId::from_hex(&entry.mailbox_id).unwrap(),
            &TokenHash::from_hex(&entry.read_token_hash).unwrap(),
            &TokenHash::from_hex(&created.write_token_hash).unwrap(),
        )
        .unwrap();
}

#[test]
fn handed_out_aliases_deliver_sealed_mail_the_device_opens() {
    let mut rng = rng_from_seed([7; 32]);
    let admin_token = Token::generate(&mut rng);
    let gateway = GatewayConfig {
        mail_domain: DOMAIN.into(),
        gateway_key: b"test gateway key".to_vec(),
        admin: Box::new(MockGrantChecker::new(&admin_token)),
    };
    let relay = Relay::new(None, Some(gateway), Arc::new(|| 1_800_000_000)).unwrap();
    let running = spawn("127.0.0.1:0", relay).unwrap();
    let admin = GatewayAdmin::new(&running.url, &admin_token.to_hex());
    let mailbox = HttpMailbox::new(&running.url);

    let root = RootKey::generate(&mut rng);
    let (records, pool) = new_pool(&root, 3, DOMAIN, 1, &mut rng);
    // Entry 0 becomes the name address, entry 1 a hidden alias; entry 2 stays
    // in the pool and is skipped by the reader.
    hand_out(&admin, &mailbox, &pool.entries[0], "alice");
    hand_out(&admin, &mailbox, &pool.entries[1], &pool.entries[1].local);
    let alias = format!("{}@{DOMAIN}", pool.entries[1].local);

    let welcome = format!(
        "From: Demo Notes <hello@demo-notes.example>\r\nTo: {alias}\r\nSubject: Welcome to Demo Notes\r\n\r\nYour notes are ready.\r\n"
    );
    let r = admin.deliver(&alias, welcome.as_bytes()).unwrap();
    assert_eq!(r.outcome, "delivered");
    let r = admin
        .deliver(
            "alice@mail.nido.fyi",
            b"From: bob@example.com\r\nSubject: Hi Alice\r\n\r\nhello\r\n",
        )
        .unwrap();
    assert_eq!(r.outcome, "delivered");

    let mail = read_inbox(&root, &records, Some("alice@mail.nido.fyi"), &mailbox).unwrap();
    assert_eq!(mail.len(), 2);
    let by_subject = |s: &str| {
        mail.iter()
            .find(|m| m.subject.as_deref() == Some(s))
            .unwrap()
    };
    let w = by_subject("Welcome to Demo Notes");
    assert_eq!(w.sealed_for, alias);
    assert_eq!(w.body, "Your notes are ready.");
    assert!(!w.sealed_has_plaintext);
    assert_eq!(by_subject("Hi Alice").sealed_for, "alice@mail.nido.fyi");

    // What the relay holds is ciphertext only.
    let first = &records[1];
    let token = nido_inbox_core::derive::mailbox_read_token(&root, &first.mailbox_id);
    let stored = mailbox.fetch_since(&first.mailbox_id, &token, 0).unwrap();
    assert!(!stored[0].blob.windows(7).any(|w| w == b"Welcome"));

    admin.revoke_alias(&pool.entries[1].local).unwrap();
    let r = admin.deliver(&alias, welcome.as_bytes()).unwrap();
    assert_eq!(r.outcome, "rejected");
    assert_eq!(r.reason.as_deref(), Some("5.1.1 Address does not exist"));
    running.stop();
}
