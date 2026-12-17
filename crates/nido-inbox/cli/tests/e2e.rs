//! The CLI end to end, no human input: an offline gateway (the relay in
//! gateway mode) on a random port, a fresh inbox unlocked by the labelled
//! test key, two aliases, mail in, mail read, an alias revoked, the passkey
//! "lost" and the inbox recovered with the recovery key.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nido_inbox_core::grant::MockGrantChecker;
use nido_inbox_core::mailbox::Token;
use nido_inbox_core::rng::os_rng;
use nido_inbox_relay::server::{spawn, system_clock, GatewayConfig, Relay};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/eml")
}

struct Cli {
    home: PathBuf,
}

impl Cli {
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_nido-inbox"))
            .arg("--home")
            .arg(&self.home)
            .args(args)
            .output()
            .expect("run nido-inbox")
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "nido-inbox {args:?} failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    }
}

#[test]
fn create_receive_read_revoke_recover() {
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

    let dir = std::env::temp_dir().join(format!(
        "nido-inbox-e2e-{}",
        Token::generate(&mut rng).to_hex()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let admin_file = dir.join("admin-token");
    std::fs::write(&admin_file, admin.to_hex()).unwrap();
    let recovery_file = dir.join("recovery-key");
    let cli = Cli {
        home: dir.join("home"),
    };

    let out = cli.ok(&[
        "init",
        "--gateway",
        &relay.url,
        "--test-key",
        "--admin-token-file",
        admin_file.to_str().unwrap(),
        "--recovery-key-out",
        recovery_file.to_str().unwrap(),
    ]);
    assert!(out.contains("inbox created"));

    let shop = cli
        .ok(&["alias", "create", "--label", "shop"])
        .trim()
        .to_string();
    let news = cli
        .ok(&["alias", "create", "--label", "news"])
        .trim()
        .to_string();
    assert!(
        shop.ends_with("@mail.nido.fyi") && shop.split('-').count() == 3,
        "{shop}"
    );
    let list = cli.ok(&["alias", "list"]);
    assert!(list.contains(&shop) && list.contains(&news) && list.contains("shop"));

    let f = fixtures();
    let receipt = f.join("01-plain.eml");
    let boarding = f.join("05-html-alternative.eml");
    std::env::set_var("NIDO_INBOX_ADMIN_TOKEN", admin.to_hex());
    cli.ok(&[
        "send",
        "--via",
        "replay",
        "--to",
        &shop,
        receipt.to_str().unwrap(),
    ]);
    cli.ok(&[
        "send",
        "--via",
        "replay",
        "--to",
        &news,
        boarding.to_str().unwrap(),
    ]);

    let inbox = cli.ok(&["inbox", "--show-ciphertext"]);
    assert!(inbox.contains("Your order #1042 has shipped"), "{inbox}");
    assert!(inbox.contains("Boarding pass for flight NX 204"), "{inbox}");
    assert!(inbox.contains("sealed: yes"), "{inbox}");

    // Revoke: new mail bounces, old mail stays.
    cli.ok(&["alias", "revoke", &shop]);
    let bounced = cli.run(&[
        "send",
        "--via",
        "replay",
        "--to",
        &shop,
        receipt.to_str().unwrap(),
    ]);
    assert!(!bounced.status.success());
    assert!(String::from_utf8_lossy(&bounced.stdout).contains("5.1.1 Address does not exist"));
    assert!(cli.ok(&["alias", "list"]).contains("revoked"));
    assert!(cli.ok(&["inbox"]).contains("Your order #1042 has shipped"));

    // Lose the passkey: a wrong recovery key fails cleanly, the right one
    // re-wraps the root and the old mail is still readable.
    let wrong = cli.run(&["recover", "--recovery-key", &"0".repeat(64), "--test-key"]);
    assert!(!wrong.status.success());
    let key = std::fs::read_to_string(&recovery_file).unwrap();
    cli.ok(&["recover", "--recovery-key", key.trim(), "--test-key"]);
    let after = cli.ok(&["inbox", "--ack"]);
    assert!(after.contains("Your order #1042 has shipped") && after.contains("acknowledged"));
    assert!(cli.ok(&["inbox"]).contains("no mail"));

    relay.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A mailbox published next to a Nido name: the owner publishes a record, a
/// sender with no inbox of their own writes to it from the record alone (as
/// they would after looking the name up on chain), and the owner reads it.
#[test]
fn publish_a_name_and_receive_mail_by_name() {
    use nido_inbox_core::mailbox::{MailboxClient, MailboxId};
    use nido_inbox_core::name::NameRecord;
    use nido_inbox_relay::client::HttpMailbox;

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
    let dir = std::env::temp_dir().join(format!(
        "nido-inbox-e2e-name-{}",
        Token::generate(&mut rng).to_hex()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let owner = Cli {
        home: dir.join("owner"),
    };
    let sender = Cli {
        home: dir.join("sender-has-no-inbox"),
    };
    owner.ok(&[
        "init",
        "--gateway",
        &relay.url,
        "--test-key",
        "--recovery-key-out",
        dir.join("recovery").to_str().unwrap(),
    ]);

    assert!(!owner.run(&["name", "publish", "Willem"]).status.success());
    let hex_record = owner.ok(&["name", "publish", "willem", "--hex"]);
    let again = owner.ok(&["name", "publish", "willem", "--hex"]);
    assert_eq!(hex_record, again, "publishing again shows the same record");
    let record = NameRecord::from_bytes(&hex::decode(hex_record.trim()).unwrap()).unwrap();
    assert_eq!(record.name, "willem");
    assert_eq!(record.relay, relay.url);
    assert!(owner.ok(&["name", "list"]).contains("willem"));

    let out = sender.ok(&[
        "name",
        "send",
        "--record",
        hex_record.trim(),
        "--from",
        "a friend",
        "--subject",
        "found you by name",
        "--text",
        "No card needed.",
    ]);
    assert!(out.contains("delivered to willem: message #1"), "{out}");
    assert!(!sender.home.exists(), "sending needs no inbox");

    // The published write token writes; it does not read.
    let relay_client = HttpMailbox::new(&relay.url);
    assert!(relay_client
        .fetch_since(&record.mailbox, record.write_token.as_ref().unwrap(), 0)
        .is_err());

    // A record edited to another name seals to the same key with a different
    // name bound in: it is delivered but does not open.
    let mut other = record.clone();
    other.name = "someone".into();
    sender.ok(&[
        "name",
        "send",
        "--record",
        &String::from_utf8(other.to_bytes()).unwrap(),
        "--text",
        "x",
    ]);

    let inbox = owner.ok(&["inbox", "--show-ciphertext", "--ack"]);
    assert!(inbox.contains("== name willem (2 message(s))"), "{inbox}");
    assert!(inbox.contains("Subject: found you by name"), "{inbox}");
    assert!(inbox.contains("| No card needed."), "{inbox}");
    assert!(
        inbox.contains("subject visible in what the relay holds: no"),
        "{inbox}"
    );
    assert!(inbox.contains("could not open"), "{inbox}");
    assert!(inbox.contains("the relay deleted 2 message(s)"), "{inbox}");
    assert!(owner.ok(&["inbox"]).contains("no mail"));

    // A record for a mailbox the relay does not know is refused on delivery.
    let mut unknown = record;
    unknown.mailbox = MailboxId::generate(&mut rng);
    assert!(!sender
        .run(&[
            "name",
            "send",
            "--record",
            &String::from_utf8(unknown.to_bytes()).unwrap(),
            "--text",
            "x",
        ])
        .status
        .success());
    std::fs::remove_dir_all(&dir).ok();
}

/// A gated name: the record publishes no write token, each contact gets a
/// token of their own, the relay takes a write only while that token is
/// granted (here a stand-in for the contract's ledger entries), and revoking
/// one contact's grant stops their delivery and nobody else's.
#[test]
fn a_gated_name_takes_mail_only_from_granted_writers() {
    use nido_inbox_core::mailbox::MailboxId;
    use nido_inbox_core::name::NameRecord;
    use nido_inbox_relay::grants::MemoryGrants;

    const GRANTS: &str = "CA5WWZA4DQPGP7QZC4SEV6RLORMCNLEFUOR3JZ2EWNNZBIKTVLX4JG6Q";
    let mut rng = os_rng().unwrap();
    let chain = MemoryGrants::default();
    let ledger = chain.0.clone();
    let relay = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock())
            .unwrap()
            .with_grants(Box::new(chain)),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nido-inbox-e2e-gated-{}",
        Token::generate(&mut rng).to_hex()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let owner = Cli {
        home: dir.join("owner"),
    };
    let sender = Cli {
        home: dir.join("sender"),
    };
    owner.ok(&[
        "init",
        "--gateway",
        &relay.url,
        "--test-key",
        "--recovery-key-out",
        dir.join("recovery").to_str().unwrap(),
    ]);
    let record = owner.ok(&["name", "publish", "willem", "--grants", GRANTS]);
    let parsed = NameRecord::from_bytes(record.trim().as_bytes()).unwrap();
    assert!(parsed.write_token.is_none() && parsed.grants.as_deref() == Some(GRANTS));
    assert!(!owner.run(&["name", "publish", "willem"]).status.success());

    let grant = |label: &str| -> serde_json::Value {
        serde_json::from_str(&owner.ok(&["name", "grant", "willem", "--label", label])).unwrap()
    };
    let (alice, bob) = (grant("alice"), grant("bob"));
    let mailbox = MailboxId::from_hex(alice["mailbox"].as_str().unwrap()).unwrap();
    let send = |who: &serde_json::Value, text: &str| {
        sender.run(&[
            "name",
            "send",
            "--record",
            record.trim(),
            "--token",
            who["token"].as_str().unwrap(),
            "--text",
            text,
        ])
    };
    // Handed a token but not yet granted on chain: refused.
    assert!(!send(&alice, "too early").status.success());
    assert!(!sender
        .run(&["name", "send", "--record", record.trim(), "--text", "x"])
        .status
        .success());
    for w in [&alice, &bob] {
        ledger.lock().unwrap().push((
            GRANTS.into(),
            mailbox,
            w["token_hash"].as_str().unwrap().into(),
        ));
    }
    assert!(send(&alice, "from alice").status.success());
    assert!(send(&bob, "from bob").status.success());
    // Revoke alice's grant: her next message is refused, bob's still lands.
    ledger
        .lock()
        .unwrap()
        .retain(|(_, _, h)| h != alice["token_hash"].as_str().unwrap());
    assert!(!send(&alice, "after revoke").status.success());
    assert!(send(&bob, "bob again").status.success());

    let inbox = owner.ok(&["inbox"]);
    assert!(inbox.contains("== name willem (3 message(s))"), "{inbox}");
    assert!(inbox.contains("| from alice") && !inbox.contains("after revoke"));
    let list = owner.ok(&["name", "list"]);
    assert!(list.contains("gated") && list.contains("alice") && list.contains("bob"));
    std::fs::remove_dir_all(&dir).ok();
}
