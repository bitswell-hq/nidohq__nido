//! AliasInbox against the relay in gateway mode: create an alias, receive a
//! mail through the gateway's delivery path, read it, revoke the alias, and
//! reopen the inbox.

use nido_inbox_core::grant::MockGrantChecker;
use nido_inbox_core::mailbox::Token;
use nido_inbox_core::rng::os_rng;
use nido_inbox_ffi::{stored_prf_salt, AliasInbox, InboxConfig};
use nido_inbox_relay::client::GatewayAdmin;
use nido_inbox_relay::server::{spawn, system_clock, GatewayConfig, Relay};

const MAIL: &[u8] = b"From: Shop <news@shop.example>\r\nTo: x@mail.nido.fyi\r\nSubject: Your receipt\r\n\r\nThanks for your order.\r\n";

#[test]
fn create_receive_read_revoke_reopen() {
    let mut rng = os_rng().unwrap();
    let admin = Token::generate(&mut rng);
    let relay = spawn(
        "127.0.0.1:0",
        Relay::new(
            None,
            Some(GatewayConfig {
                mail_domain: "mail.nido.fyi".into(),
                gateway_key: Token::generate(&mut rng).as_bytes().to_vec(),
                admin: Box::new(MockGrantChecker::new(&admin)),
            }),
            system_clock(),
        )
        .unwrap(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("inbox").to_string_lossy().into_owned();
    let config = InboxConfig {
        gateway_url: relay.url.clone(),
        relay_url: relay.url.clone(),
        mail_domain: "mail.nido.fyi".into(),
        admin_token: admin.to_hex(),
    };

    let inbox = AliasInbox::create_with_test_key(data_dir.clone(), config).unwrap();
    assert!(inbox.take_recovery_key().is_some());
    assert!(inbox.take_recovery_key().is_none(), "shown once");
    let address = inbox.create_alias(Some("shop".into())).unwrap();
    assert!(address.ends_with("@mail.nido.fyi"));

    let gateway = GatewayAdmin::new(&relay.url, &admin.to_hex());
    assert_eq!(
        gateway.deliver(&address, MAIL).unwrap().outcome,
        "delivered"
    );
    let mail = inbox.fetch_mail(true).unwrap();
    assert_eq!(mail.len(), 1);
    assert_eq!(mail[0].subject, "Your receipt");
    assert_eq!(mail[0].from, "Shop <news@shop.example>");
    assert_eq!(mail[0].body, "Thanks for your order.");
    assert!(inbox.fetch_mail(false).unwrap().is_empty(), "acknowledged");

    inbox.revoke_alias(address.clone()).unwrap();
    assert_eq!(gateway.deliver(&address, MAIL).unwrap().outcome, "rejected");
    drop(inbox);

    let again = AliasInbox::unlock_with_test_key(data_dir.clone()).unwrap();
    let aliases = again.aliases();
    assert_eq!(aliases.len(), 1);
    assert!(!aliases[0].active);
    assert_eq!(aliases[0].label.as_deref(), Some("shop"));
    assert!(stored_prf_salt(data_dir.clone()).unwrap().is_some());
    assert!(
        AliasInbox::unlock(data_dir, vec![7; 32]).is_err(),
        "wrong passkey"
    );
    relay.stop();
}
