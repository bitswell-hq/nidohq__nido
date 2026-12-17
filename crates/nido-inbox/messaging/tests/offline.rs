//! Two messengers over one in-process relay: the offline scenario, restarts,
//! single-use cards, what the relay can see, and cutting someone off.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::{Error, Messenger};

const RELAY_URL: &str = "http://127.0.0.1:8790";

fn clock() -> u64 {
    1_800_000_000
}

struct World {
    dir: tempfile::TempDir,
    relay: Arc<LocalMailbox<MemoryRelayStore>>,
}

impl World {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            relay: Arc::new(LocalMailbox::new(MemoryRelayStore::new(), clock)),
        }
    }

    fn path(&self, who: &str) -> PathBuf {
        self.dir.path().join(format!("{who}.sealed"))
    }

    /// Open (or reopen, as after an app restart) `who`'s messenger.
    fn open(&self, who: &str) -> Messenger {
        let relay: Relay = self.relay.clone();
        Messenger::open(&self.path(who), key(who), RELAY_URL, relay).unwrap()
    }

    /// Everything the relay holds, concatenated.
    fn relay_bytes(&self) -> Vec<u8> {
        self.relay.with_store(|s| {
            s.all_blobs()
                .flat_map(|(id, m)| [id.as_bytes().to_vec(), m.blob.clone()].concat())
                .collect()
        })
    }
}

fn key(who: &str) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..who.len()].copy_from_slice(who.as_bytes());
    k
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn texts(inbox: &nido_inbox_messaging::messenger::Inbox) -> Vec<&str> {
    inbox.messages.iter().map(|m| m.text.as_str()).collect()
}

fn introduce(w: &World) -> (Messenger, Messenger) {
    let mut alice = w.open("alice");
    alice.set_name(Some("Alice")).unwrap();
    let mut bob = w.open("bob");
    let card = ContactCard::parse(&bob.create_card().unwrap().to_text()).unwrap();
    alice.add_contact(&card, "bob").unwrap();
    let inbox = bob.poll().unwrap();
    assert_eq!(inbox.new_contacts, ["Alice"]);
    (alice, bob)
}

fn file_holds(path: &Path, needle: &[u8]) -> bool {
    contains(&std::fs::read(path).unwrap(), needle)
}

#[test]
fn offline_delivery_both_ways_survives_restarts_and_stops_when_cut_off() {
    let w = World::new();
    let (mut alice, bob) = introduce(&w);
    // The intro mailbox is gone once the hello is in: two pair mailboxes
    // remain.
    assert_eq!(w.relay.with_store(|s| s.mailbox_count()), 2);
    drop(bob); // Bob goes offline.

    for t in ["one", "two", "three"] {
        alice.send("bob", t).unwrap();
    }
    let held = w.relay_bytes();
    for secret in [&b"one"[..], b"three", b"Alice", b"alice", b"bob"] {
        assert!(!contains(&held, secret), "relay holds {secret:?}");
    }

    // Bob comes back (a fresh process: state from disk only).
    let mut bob = w.open("bob");
    let inbox = bob.poll().unwrap();
    assert_eq!(texts(&inbox), ["one", "two", "three"]);
    assert_eq!(inbox.skipped, 0);
    assert!(bob.poll().unwrap().messages.is_empty(), "acknowledged once");

    // The reverse, with Alice offline and restarted.
    drop(alice);
    for t in ["four", "five", "six"] {
        bob.send("Alice", t).unwrap();
    }
    let mut alice = w.open("alice");
    assert_eq!(texts(&alice.poll().unwrap()), ["four", "five", "six"]);

    // Both restart; the pickled sessions carry on.
    drop((alice, bob));
    let mut alice = w.open("alice");
    let mut bob = w.open("bob");
    alice.send("bob", "after restart").unwrap();
    assert_eq!(texts(&bob.poll().unwrap()), ["after restart"]);
    bob.send("Alice", "still here").unwrap();
    assert_eq!(texts(&alice.poll().unwrap()), ["still here"]);
    assert_eq!(bob.history(Some("Alice")).len(), 8);

    // The state files are sealed: no names, no text.
    for who in ["alice", "bob"] {
        for secret in [&b"Alice"[..], b"still here", b"one"] {
            assert!(!file_holds(&w.path(who), secret));
        }
    }
    let wrong: Relay = w.relay.clone();
    assert!(matches!(
        Messenger::<nido_inbox_messaging::olm::OlmCrypto>::open(
            &w.path("bob"),
            key("eve"),
            RELAY_URL,
            wrong
        ),
        Err(Error::Storage(_))
    ));

    // Bob cuts Alice off: her messages have nowhere to land.
    bob.remove_contact("Alice").unwrap();
    assert_eq!(
        alice.send("bob", "are you there?"),
        Err(Error::CutOff("bob".into()))
    );
    assert!(alice.contacts()[0].cut_off);
    assert_eq!(
        alice.send("bob", "hello?"),
        Err(Error::CutOff("bob".into()))
    );
    assert!(bob.poll().unwrap().messages.is_empty());
    assert!(bob.contacts().is_empty());
}

#[test]
fn a_card_works_once() {
    let w = World::new();
    let mut bob = w.open("bob");
    let card = bob.create_card().unwrap();
    let mut alice = w.open("alice");
    alice.add_contact(&card, "bob").unwrap();
    bob.poll().unwrap();
    assert_eq!(bob.pending_cards(), 0);

    let mut carol = w.open("carol");
    assert_eq!(
        carol.add_contact(&card, "bob"),
        Err(Error::BadCard("this card was already used or withdrawn"))
    );
    assert!(carol.contacts().is_empty(), "the failed import is undone");
}

#[test]
fn messages_sent_before_the_hello_is_read_still_arrive_in_order() {
    let w = World::new();
    let mut bob = w.open("bob");
    let card = bob.create_card().unwrap();
    drop(bob);
    let mut alice = w.open("alice");
    alice.add_contact(&card, "bob").unwrap();
    for t in ["a", "b", "c"] {
        alice.send("bob", t).unwrap();
    }
    let mut bob = w.open("bob");
    let inbox = bob.poll().unwrap();
    assert_eq!(inbox.new_contacts, ["contact"]);
    assert_eq!(texts(&inbox), ["a", "b", "c"]);
}

#[test]
fn junk_in_an_intro_mailbox_is_skipped_and_the_real_hello_still_lands() {
    use nido_inbox_core::mailbox::MailboxClient;
    let w = World::new();
    let mut bob = w.open("bob");
    let card = bob.create_card().unwrap();
    // Anyone holding the card can write to its intro mailbox, but only
    // something that opens under the card's key and one-time key counts.
    w.relay
        .put(&card.intro_mailbox, &card.intro_write, b"junk")
        .unwrap();
    let mut alice = w.open("alice");
    alice.set_name(Some("Alice")).unwrap();
    alice.add_contact(&card, "bob").unwrap();
    alice.send("bob", "hi").unwrap();
    let inbox = bob.poll().unwrap();
    assert_eq!(inbox.skipped, 1);
    assert_eq!(inbox.new_contacts, ["Alice"]);
    assert_eq!(texts(&inbox), ["hi"]);
}
