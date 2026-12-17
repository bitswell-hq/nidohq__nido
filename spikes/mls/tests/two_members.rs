//! A 1:1 conversation as a two-member MLS group, over the inbox relay's real
//! HTTP server (crates/nido-inbox/relay).

use nido_inbox_relay::client::HttpMailbox;
use nido_inbox_relay::server::{spawn, system_clock, Relay, RunningRelay};
use nido_mls_spike::{Event, Member};

fn relay() -> (RunningRelay, HttpMailbox) {
    let running = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).unwrap(),
    )
    .unwrap();
    let client = HttpMailbox::new(&running.url);
    (running, client)
}

fn text(s: &str) -> Event {
    Event::Text(s.into())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Alice starts with Bob's card; Bob joins and both can talk.
fn pair<'r>(
    client: &'r HttpMailbox,
    wrap: bool,
) -> (Member<'r, HttpMailbox>, Member<'r, HttpMailbox>) {
    let mut alice = Member::new("alice.nido.fyi", client, wrap).unwrap();
    let mut bob = Member::new("bob.nido.fyi", client, wrap).unwrap();
    alice.start_with(&bob.card().unwrap()).unwrap();
    assert_eq!(bob.receive().unwrap(), vec![Event::Joined { epoch: 1 }]);
    (alice, bob)
}

#[test]
fn alice_and_bob_talk_over_the_relay() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("hi bob").unwrap();
    assert_eq!(bob.receive().unwrap(), vec![text("hi bob")]);
    // Bob learned Alice's mailbox from her first, encrypted, message.
    bob.send("hi alice").unwrap();
    bob.send("second").unwrap();
    assert_eq!(
        alice.receive().unwrap(),
        vec![text("hi alice"), text("second")]
    );
    assert_eq!(
        alice.exporter("check").unwrap(),
        bob.exporter("check").unwrap()
    );
    // Processed mail is acknowledged and gone from the relay.
    assert!(alice.peek().unwrap().is_empty() && bob.peek().unwrap().is_empty());
}

#[test]
fn a_self_update_moves_both_to_a_new_epoch() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    let before = bob.exporter("check").unwrap();
    bob.update().unwrap();
    assert_eq!(alice.receive().unwrap(), vec![Event::Epoch(2)]);
    assert_eq!(bob.epoch(), Some(2));
    let after = alice.exporter("check").unwrap();
    assert_eq!(after, bob.exporter("check").unwrap());
    assert_ne!(after, before);
    alice.send("after the update").unwrap();
    assert_eq!(bob.receive().unwrap(), vec![text("after the update")]);
}

#[test]
fn without_the_envelope_the_relay_can_link_both_mailboxes() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, false);
    alice.send("secret plan").unwrap();
    bob.receive().unwrap(); // Bob now knows Alice's mailbox
    alice.send("secret plan").unwrap();
    bob.send("secret reply").unwrap();
    let gid = alice.group_id().unwrap();
    let (to_bob, to_alice) = (bob.peek().unwrap(), alice.peek().unwrap());
    // The content is encrypted...
    assert!(!to_bob
        .iter()
        .chain(&to_alice)
        .any(|b| contains(b, b"secret")));
    // ...but RFC 9420 leaves the group id in the clear, in both directions.
    assert!(contains(&to_bob[0], &gid) && contains(&to_alice[0], &gid));
}

#[test]
fn with_the_envelope_the_relay_sees_no_group_id() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("secret plan").unwrap();
    bob.receive().unwrap();
    alice.send("secret plan").unwrap();
    bob.send("secret reply").unwrap();
    let gid = alice.group_id().unwrap();
    let mut blobs: Vec<_> = bob
        .peek()
        .unwrap()
        .into_iter()
        .chain(alice.peek().unwrap())
        .collect();
    assert_eq!(bob.receive().unwrap(), vec![text("secret plan")]);
    // A commit travels sealed too.
    bob.update().unwrap();
    blobs.extend(alice.peek().unwrap());
    assert_eq!(blobs.len(), 4);
    assert!(!blobs
        .iter()
        .any(|b| contains(b, &gid) || contains(b, b"secret")));
    assert_eq!(
        alice.receive().unwrap(),
        vec![text("secret reply"), Event::Epoch(2)]
    );
}

#[test]
fn a_replayed_message_is_refused() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("once").unwrap();
    let blob = bob.peek().unwrap().remove(0);
    assert_eq!(bob.receive().unwrap(), vec![text("once")]);
    let replay = bob.process(&blob).unwrap_err();
    assert!(replay.contains("process"), "{replay}");
}

#[test]
fn messages_arriving_out_of_order_still_open() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    for t in ["one", "two", "three"] {
        alice.send(t).unwrap();
    }
    let blobs = bob.peek().unwrap();
    let mut got: Vec<_> = blobs
        .iter()
        .rev()
        .flat_map(|b| bob.process(b).unwrap())
        .collect();
    got.reverse();
    assert_eq!(got, vec![text("one"), text("two"), text("three")]);
}

#[test]
fn group_state_survives_a_restart() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("before").unwrap();
    assert_eq!(bob.receive().unwrap(), vec![text("before")]);
    let entries = bob.restart().unwrap();
    assert!(entries > 0);
    alice.send("after").unwrap();
    assert_eq!(bob.receive().unwrap(), vec![text("after")]);
    bob.send("still here").unwrap();
    assert_eq!(alice.receive().unwrap(), vec![text("still here")]);
}

#[test]
fn a_key_package_opens_only_one_welcome() {
    let (_r, client) = relay();
    let mut bob = Member::new("bob.nido.fyi", &client, true).unwrap();
    let card = bob.card().unwrap();
    let mut alice = Member::new("alice.nido.fyi", &client, true).unwrap();
    let mut carol = Member::new("carol.nido.fyi", &client, true).unwrap();
    alice.start_with(&card).unwrap();
    carol.start_with(&card).unwrap();
    let blobs = bob.peek().unwrap();
    // Alice's Welcome, her card message, Carol's Welcome, her card message.
    assert_eq!(
        bob.process(&blobs[0]).unwrap(),
        vec![Event::Joined { epoch: 1 }]
    );
    let second = bob.process(&blobs[2]).unwrap_err();
    assert!(second.contains("welcome"), "{second}");
}

#[test]
fn a_message_sent_across_a_commit_needs_a_past_epoch() {
    let (_r, client) = relay();
    // openmls' default keeps no past epoch: Bob's own update makes Alice's
    // message, sent in the epoch before, unreadable.
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("in flight").unwrap();
    bob.peek().unwrap(); // not yet processed
    bob.update().unwrap();
    let lost = bob.receive().unwrap_err();
    assert!(lost.contains("process"), "{lost}");

    // Keeping one past epoch lets it through.
    let mut alice = Member::new("alice.nido.fyi", &client, true).unwrap();
    let mut bob = Member::new("bob.nido.fyi", &client, true).unwrap();
    alice.past_epochs = 1;
    bob.past_epochs = 1;
    alice.start_with(&bob.card().unwrap()).unwrap();
    bob.receive().unwrap();
    alice.send("in flight").unwrap();
    bob.update().unwrap();
    assert_eq!(bob.receive().unwrap(), vec![text("in flight")]);
    assert_eq!(alice.receive().unwrap(), vec![Event::Epoch(2)]);
}

#[test]
fn two_concurrent_commits_fork_the_group_without_an_ordering_rule() {
    let (_r, client) = relay();
    let (mut alice, mut bob) = pair(&client, true);
    alice.send("hello").unwrap();
    bob.receive().unwrap();
    // Both update before seeing the other's commit: each is now in its own
    // epoch 2, and neither accepts the other's commit.
    alice.update().unwrap();
    bob.update().unwrap();
    assert!(alice.receive().is_err());
    assert!(bob.receive().is_err());
    assert_ne!(
        alice.exporter("check").unwrap(),
        bob.exporter("check").unwrap()
    );
}
