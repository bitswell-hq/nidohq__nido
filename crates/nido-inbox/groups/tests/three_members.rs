//! Three members in an MLS group over the inbox relay's real HTTP server:
//! invite, join, add, talk, remove, and what the relay holds.

use std::time::{SystemTime, UNIX_EPOCH};

use nido_inbox_core::mailbox::{MailboxClient, Token};
use nido_inbox_core::rng::os_rng;
use nido_inbox_groups::{Book, Event, SealedFile};
use nido_inbox_relay::client::HttpMailbox;
use nido_inbox_relay::server::{spawn, system_clock, Relay, RunningRelay};

fn relay() -> (RunningRelay, HttpMailbox) {
    let running = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).unwrap(),
    )
    .unwrap();
    let client = HttpMailbox::new(&running.url);
    (running, client)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn text(from: &str, t: &str) -> Event {
    Event::Text {
        from: from.into(),
        text: t.into(),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Alice's group "climb" with Bob and Carol in it.
fn three(relay: &RunningRelay, client: &HttpMailbox) -> (Book, Book, Book) {
    let (mut alice, mut bob, mut carol) = (Book::new(), Book::new(), Book::new());
    alice.create("climb", "alice", &relay.url, client).unwrap();
    let link = alice
        .invite("climb", now(), now() + 3600, None, client)
        .unwrap();
    assert!(link.starts_with("nido-group:"));
    bob.join(&link, "bob", None, now(), client).unwrap();
    carol.join(&link, "carol", None, now(), client).unwrap();
    assert_eq!(bob.read("climb", client).unwrap(), vec![Event::Waiting]);

    let admitted = alice.add("climb", client).unwrap();
    assert_eq!(admitted.added, vec!["bob", "carol"]);
    assert!(admitted.refused.is_empty());
    let joined = Event::Joined {
        members: vec!["alice".into(), "bob".into(), "carol".into()],
    };
    assert_eq!(bob.read("climb", client).unwrap(), vec![joined.clone()]);
    assert_eq!(carol.read("climb", client).unwrap(), vec![joined]);
    (alice, bob, carol)
}

#[test]
fn three_members_talk_and_a_removed_one_cannot_read() {
    let (r, client) = relay();
    let (mut alice, mut bob, mut carol) = three(&r, &client);

    alice.send("climb", "hi all", &client).unwrap();
    // Sending reads the room first: Bob sees Alice's message on the way.
    assert_eq!(
        bob.send("climb", "hi from bob", &client).unwrap(),
        vec![text("alice", "hi all")]
    );
    assert_eq!(
        carol.read("climb", &client).unwrap(),
        vec![text("alice", "hi all"), text("bob", "hi from bob")]
    );
    assert!(bob.read("climb", &client).unwrap().is_empty());
    assert_eq!(
        alice.read("climb", &client).unwrap(),
        vec![text("bob", "hi from bob")]
    );

    // What the relay holds in the room: no group id, no text.
    let (room, read) = alice.room_mailbox("climb").unwrap();
    let gid = alice.group_id("climb").unwrap();
    let blobs = client.fetch_since(&room, &read, 0).unwrap();
    assert!(blobs.len() >= 3);
    assert!(!blobs
        .iter()
        .any(|m| contains(&m.blob, &gid) || contains(&m.blob, b"hi all")));

    alice.remove("climb", "carol", &client).unwrap();
    alice.send("climb", "carol is out", &client).unwrap();
    assert_eq!(
        bob.read("climb", &client).unwrap(),
        vec![
            Event::Removed(vec!["carol".into()]),
            Event::Moved,
            text("alice", "carol is out")
        ]
    );
    assert_eq!(
        carol.read("climb", &client).unwrap(),
        vec![Event::YouWereRemoved]
    );
    assert!(carol
        .send("climb", "still here?", &client)
        .unwrap_err()
        .contains("removed"));
    assert!(carol.read("climb", &client).unwrap().is_empty());
    assert_eq!(bob.members("climb").unwrap(), vec!["alice", "bob"]);

    // Carol's room is the old one: the message after her removal is not in it,
    // and the move announcement there is sealed under an epoch she never saw.
    let (old_room, old_read) = carol.room_mailbox("climb").unwrap();
    assert_eq!(old_room, room);
    let after: Vec<_> = client.fetch_since(&old_room, &old_read, 0).unwrap();
    assert!(!after.iter().any(|m| contains(&m.blob, b"carol is out")));
    let (new_room, _) = bob.room_mailbox("climb").unwrap();
    assert_ne!(new_room, room);
    assert!(!after.iter().any(|m| contains(&m.blob, new_room.as_bytes())));

    bob.send("climb", "bye carol", &client).unwrap();
    assert_eq!(
        alice.read("climb", &client).unwrap(),
        vec![text("bob", "bye carol")]
    );
}

#[test]
fn state_survives_a_save_and_load() {
    let (r, client) = relay();
    let (mut alice, bob, _carol) = three(&r, &client);
    let dir = std::env::temp_dir().join(format!(
        "nido-groups-{}",
        Token::generate(&mut os_rng().unwrap()).to_hex()
    ));
    let key = *Token::generate(&mut os_rng().unwrap()).as_bytes();
    let file = SealedFile::new(&dir.join("groups.sealed"), key);
    bob.save(&file).unwrap();
    let sealed = std::fs::read(dir.join("groups.sealed")).unwrap();
    assert!(!contains(&sealed, b"climb") && !contains(&sealed, b"alice"));
    let mut bob = Book::load(&file).unwrap();
    alice.send("climb", "after the restart", &client).unwrap();
    assert_eq!(
        bob.read("climb", &client).unwrap(),
        vec![text("alice", "after the restart")]
    );
    let wrong = SealedFile::new(&dir.join("groups.sealed"), [7; 32]);
    assert!(Book::load(&wrong).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_link_for_one_use_admits_one_and_an_expired_link_is_refused() {
    let (r, client) = relay();
    let (mut alice, mut dave, mut erin) = (Book::new(), Book::new(), Book::new());
    alice.create("trip", "alice", &r.url, &client).unwrap();
    let once = alice
        .invite("trip", now(), now() + 3600, Some(1), &client)
        .unwrap();
    dave.join(&once, "dave", None, now(), &client).unwrap();
    erin.join(&once, "erin", None, now(), &client).unwrap();
    let admitted = alice.add("trip", &client).unwrap();
    assert_eq!(admitted.added, vec!["dave"]);
    assert_eq!(admitted.refused, vec!["erin (the link was used up)"]);
    assert!(matches!(
        dave.read("trip", &client).unwrap()[0],
        Event::Joined { .. }
    ));
    assert_eq!(erin.read("trip", &client).unwrap(), vec![Event::Waiting]);

    // The joiner refuses a link past its time; so does the inviter, by the
    // relay's clock on the request.
    let short = alice
        .invite("trip", now(), now() + 1, None, &client)
        .unwrap();
    let mut frank = Book::new();
    assert!(frank
        .join(&short, "frank", Some("t2"), now() + 2, &client)
        .unwrap_err()
        .contains("expired"));
    std::thread::sleep(std::time::Duration::from_millis(2100));
    frank
        .join(&short, "frank", Some("t2"), now() - 5, &client)
        .unwrap();
    let admitted = alice.add("trip", &client).unwrap();
    assert!(admitted.added.is_empty());
    assert_eq!(admitted.refused, vec!["frank (the link had expired)"]);
}

#[test]
fn only_the_creator_adds_and_removes() {
    let (r, client) = relay();
    let (_alice, mut bob, _carol) = three(&r, &client);
    assert!(bob
        .invite("climb", now(), now() + 60, None, &client)
        .unwrap_err()
        .contains("only"));
    assert!(bob.add("climb", &client).unwrap_err().contains("only"));
    assert!(bob
        .remove("climb", "carol", &client)
        .unwrap_err()
        .contains("only"));
}
