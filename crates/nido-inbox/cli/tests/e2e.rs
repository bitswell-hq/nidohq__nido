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
