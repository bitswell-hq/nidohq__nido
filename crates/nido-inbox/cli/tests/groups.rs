//! Group chat from the command line: three people, each with their own
//! inbox home, in one MLS group on a local relay. Alice creates the group
//! and an invite link, Bob and Carol join through it, all three talk, Alice
//! removes Carol, and Carol can no longer read the group.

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
        assert!(
            !out.status.success(),
            "nido-inbox {args:?} should have failed"
        );
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        println!("$ nido-inbox {} (fails)\n{stderr}", args.join(" "));
        stderr
    }
}

#[test]
fn three_members_create_invite_add_talk_remove() {
    let relay = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).unwrap(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nido-inbox-groups-{}",
        Token::generate(&mut os_rng().unwrap()).to_hex()
    ));
    let [alice, bob, carol] = ["alice", "bob", "carol"].map(|who| {
        let cli = Cli {
            home: dir.join(who),
        };
        cli.ok(&[
            "init",
            "--gateway",
            &relay.url,
            "--test-key",
            "--recovery-key-out",
            dir.join(format!("{who}.recovery")).to_str().unwrap(),
        ]);
        cli
    });

    alice.ok(&["group", "create", "climbing", "--as", "alice"]);
    let link = alice.ok(&["group", "invite", "climbing", "--expires-in-hours", "1"]);
    let link = link.trim();
    assert!(link.starts_with("nido-group:"), "{link}");

    bob.ok(&["group", "join", link, "--as", "bob"]);
    carol.ok(&["group", "join", link, "--as", "carol"]);
    assert!(bob
        .ok(&["group", "read", "climbing"])
        .contains("waiting for a member to admit you"));

    let added = alice.ok(&["group", "add", "climbing"]);
    assert!(added.contains("added to climbing: bob, carol"), "{added}");

    let joined = bob.ok(&["group", "read", "climbing"]);
    assert!(
        joined.contains("joined; members: alice, bob, carol"),
        "{joined}"
    );
    assert!(carol
        .ok(&["group", "read", "climbing"])
        .contains("joined; members: alice, bob, carol"));

    alice.ok(&["group", "send", "climbing", "hi all, Saturday at 9?"]);
    let got = bob.ok(&["group", "send", "climbing", "works for me"]);
    assert!(
        got.contains("[climbing] alice: hi all, Saturday at 9?"),
        "{got}"
    );
    let got = carol.ok(&["group", "read", "climbing"]);
    assert!(
        got.contains("alice: hi all, Saturday at 9?") && got.contains("bob: works for me"),
        "{got}"
    );
    let got = alice.ok(&["group", "read", "climbing"]);
    assert!(got.contains("bob: works for me"), "{got}");

    // Alice removes Carol; the group moves on without her.
    alice.ok(&["group", "remove", "climbing", "carol"]);
    alice.ok(&[
        "group",
        "send",
        "climbing",
        "carol is out; new plan is Sunday",
    ]);
    let got = bob.ok(&["group", "read", "climbing"]);
    assert!(got.contains("removed: carol"), "{got}");
    assert!(
        got.contains("alice: carol is out; new plan is Sunday"),
        "{got}"
    );
    assert_eq!(
        bob.ok(&["group", "members", "climbing"]).trim(),
        "alice\nbob"
    );

    // Carol can no longer read: she learns she was removed and nothing after.
    let got = carol.ok(&["group", "read", "climbing"]);
    assert!(got.contains("you were removed from this group"), "{got}");
    assert!(!got.contains("Sunday"), "{got}");
    bob.ok(&["group", "send", "climbing", "Sunday works"]);
    let got = carol.ok(&["group", "read", "climbing"]);
    assert!(!got.contains("Sunday"), "{got}");
    assert!(carol
        .fails(&["group", "send", "climbing", "hello?"])
        .contains("removed"));
    assert!(carol.ok(&["group", "list"]).contains("removed"));
    assert!(alice
        .ok(&["group", "read", "climbing"])
        .contains("bob: Sunday works"));

    // The state on disk is sealed: no group name or message text in it.
    for who in ["alice", "bob", "carol"] {
        let sealed = std::fs::read(dir.join(who).join("groups.sealed")).unwrap();
        for needle in [&b"climbing"[..], b"Sunday", b"alice"] {
            assert!(!sealed.windows(needle.len()).any(|w| w == needle), "{who}");
        }
    }

    // Only the creator adds or removes.
    assert!(bob
        .fails(&["group", "remove", "climbing", "alice"])
        .contains("only"));
    relay.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
