//! Invite links from the command line: Alice makes a one-use link, Bob
//! opens it and they can talk; Carol opening the same link is refused by
//! the relay even before Alice has read Bob's answer; a link opened after
//! its deadline is refused too.

use std::path::PathBuf;
use std::process::{Command, Output};

use nido_inbox_core::mailbox::Token;
use nido_inbox_core::rng::os_rng;
use nido_inbox_relay::server::{spawn, system_clock, Relay};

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
        println!("$ nido-inbox {}\n{stdout}", args.join(" "));
        stdout
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            !out.status.success(),
            "nido-inbox {args:?} should have failed"
        );
        println!("$ nido-inbox {} (refused)\n{stderr}", args.join(" "));
        stderr
    }
}

#[test]
fn an_invite_link_works_once_and_not_after_its_deadline() {
    let relay = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).unwrap(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nido-inbox-invites-{}",
        Token::generate(&mut os_rng().unwrap()).to_hex()
    ));
    let [alice, bob, carol, dave] = ["alice", "bob", "carol", "dave"].map(|who| {
        let cli = Cli {
            home: dir.join(who),
        };
        let recovery = dir.join(format!("{who}.recovery"));
        cli.ok(&[
            "init",
            "--gateway",
            &relay.url,
            "--test-key",
            "--recovery-key-out",
            recovery.to_str().unwrap(),
        ]);
        cli
    });
    alice.ok(&["msg", "name", "alice"]);
    bob.ok(&["msg", "name", "bob"]);

    let link = alice.ok(&["msg", "invite", "--expires-in-secs", "3600"]);
    let link = link.trim();
    assert!(link.starts_with("nido-invite1:"), "{link}");

    // Bob opens it: the link names Alice, so she is his contact "alice".
    assert!(bob.ok(&["msg", "accept", link]).contains("added alice"));
    // Carol opens the same link before Alice has read anything: the relay
    // has already taken the one write it allows.
    let refused = carol.fails(&["msg", "accept", link]);
    assert!(
        refused.contains("invite link was already used"),
        "{refused}"
    );
    assert!(carol.ok(&["msg", "contacts"]).contains("no contacts"));

    // The first contact is seeded: Alice sees Bob and they talk.
    let got = alice.ok(&["msg", "read"]);
    assert!(got.contains("new contact: bob"), "{got}");
    alice.ok(&["msg", "send", "bob", "welcome to Nido"]);
    assert!(bob.ok(&["msg", "read"]).contains("[alice] welcome to Nido"));
    bob.ok(&["msg", "send", "alice", "thanks for the invite"]);
    assert!(alice
        .ok(&["msg", "read"])
        .contains("[bob] thanks for the invite"));
    // Still refused after Alice has read: the intro mailbox is gone.
    assert!(carol
        .fails(&["msg", "accept", link])
        .contains("invite link was already used"));

    // A link past its deadline is refused.
    let short = alice.ok(&["msg", "invite", "--expires-in-secs", "1"]);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let refused = dave.fails(&["msg", "accept", short.trim()]);
    assert!(refused.contains("expired"), "{refused}");
    assert!(dave.ok(&["msg", "contacts"]).contains("no contacts"));
    // Alice's next read drops the expired invite.
    alice.ok(&["msg", "read"]);

    relay.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
