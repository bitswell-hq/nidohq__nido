//! Rich messages between two messengers over one in-process relay: replies,
//! reactions, edits, deletes, receipts and disappearing messages, each
//! surviving a restart of the side that receives it.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::{ChatMessage, Error, Messenger, ReceiptKind, Update};

const RELAY_URL: &str = "http://127.0.0.1:8790";

fn clock() -> u64 {
    1_800_000_000
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

    fn open(&self, who: &str) -> Messenger {
        let relay: Relay = self.relay.clone();
        let mut key = [0u8; 32];
        key[..who.len()].copy_from_slice(who.as_bytes());
        Messenger::open(&self.path(who), key, RELAY_URL, relay).unwrap()
    }

    /// Alice knows Bob as "bob"; Bob knows Alice as "Alice".
    fn introduce(&self) -> (Messenger, Messenger) {
        let mut alice = self.open("alice");
        alice.set_name(Some("Alice")).unwrap();
        let mut bob = self.open("bob");
        let card = ContactCard::parse(&bob.create_card().unwrap().to_text()).unwrap();
        alice.add_contact(&card, "bob").unwrap();
        assert_eq!(bob.poll().unwrap().new_contacts, ["Alice"]);
        (alice, bob)
    }
}

fn message(m: &Messenger, contact: &str, id: &str) -> ChatMessage {
    m.history(Some(contact))
        .into_iter()
        .find(|h| h.id == id)
        .unwrap_or_else(|| panic!("no message {id}"))
}

#[test]
fn replies_reactions_edits_and_deletes_reach_the_other_side() {
    let w = World::new();
    let (mut alice, mut bob) = w.introduce();

    let lunch = alice.send_text("bob", "lunch?", None).unwrap().id;
    assert_eq!(lunch.len(), 32);
    let got = bob.poll().unwrap();
    assert_eq!(got.messages[0].id, lunch);

    // A reply names its target by a short prefix; the id travels whole.
    let yes = bob.send_text("Alice", "yes", Some(&lunch[..8])).unwrap().id;
    drop(alice);
    let mut alice = w.open("alice");
    let got = alice.poll().unwrap();
    assert_eq!(got.messages[0].reply_to.as_deref(), Some(lunch.as_str()));

    // One reaction each: a second replaces the first.
    bob.react("Alice", &lunch, Some("👍")).unwrap();
    bob.react("Alice", &lunch, Some("❤️")).unwrap();
    alice.react("bob", &yes, Some("🎉")).unwrap();
    let got = alice.poll().unwrap();
    assert_eq!(got.updates.len(), 2);
    let m = message(&alice, "bob", &lunch);
    assert_eq!(m.reactions.len(), 1);
    assert!(!m.reactions[0].from_me && m.reactions[0].emoji == "❤️");
    bob.react("Alice", &lunch, None).unwrap();
    alice.poll().unwrap();
    assert!(message(&alice, "bob", &lunch).reactions.is_empty());
    bob.poll().unwrap();
    assert_eq!(message(&bob, "Alice", &yes).reactions[0].emoji, "🎉");

    // Edits and deletes: only the sender's own messages.
    assert!(matches!(
        bob.edit("Alice", &lunch, "dinner?"),
        Err(Error::NotAllowed(_))
    ));
    alice.edit("bob", &lunch, "lunch at 1?").unwrap();
    drop(bob);
    let mut bob = w.open("bob");
    let got = bob.poll().unwrap();
    assert!(matches!(&got.updates[..], [Update::Edit { text, .. }] if text == "lunch at 1?"));
    let m = message(&bob, "Alice", &lunch);
    assert!(m.edited && m.text == "lunch at 1?");

    alice.delete("bob", &lunch).unwrap();
    bob.poll().unwrap();
    let m = message(&bob, "Alice", &lunch);
    assert!(m.deleted && m.text.is_empty() && m.reactions.is_empty());
    assert!(message(&alice, "bob", &lunch).deleted);
    assert!(matches!(
        bob.react("Alice", &lunch, Some("👍")),
        Err(Error::NotAllowed(_))
    ));
    assert!(matches!(
        bob.send_text("Alice", "?", Some("ffff")),
        Err(Error::UnknownMessage(_))
    ));
}

#[test]
fn delivery_and_read_receipts_and_turning_read_receipts_off() {
    let w = World::new();
    let (mut alice, mut bob) = w.introduce();
    assert!(
        alice.read_receipts() && bob.read_receipts(),
        "on by default"
    );

    let a = alice.send_text("bob", "a", None).unwrap().id;
    assert_eq!(message(&alice, "bob", &a).receipt, None);
    bob.poll().unwrap(); // sends a delivery receipt
    let got = alice.poll().unwrap();
    assert!(matches!(&got.updates[..],
        [Update::Receipt { receipt: ReceiptKind::Delivered, ids, .. }] if ids == std::slice::from_ref(&a)));
    assert_eq!(
        message(&alice, "bob", &a).receipt,
        Some(ReceiptKind::Delivered)
    );

    assert_eq!(bob.mark_read("Alice").unwrap(), 1);
    assert_eq!(bob.mark_read("Alice").unwrap(), 0, "already read");
    alice.poll().unwrap();
    assert_eq!(message(&alice, "bob", &a).receipt, Some(ReceiptKind::Read));

    // Bob turns read receipts off: Alice sees only delivery.
    bob.set_read_receipts(false).unwrap();
    let mut bob = {
        drop(bob);
        w.open("bob")
    };
    assert!(!bob.read_receipts(), "the setting is saved");
    let b = alice.send_text("bob", "b", None).unwrap().id;
    bob.poll().unwrap();
    bob.mark_read("Alice").unwrap();
    alice.poll().unwrap();
    assert_eq!(
        message(&alice, "bob", &b).receipt,
        Some(ReceiptKind::Delivered)
    );

    // With hers off, Alice does not show Bob's read receipts either.
    bob.set_read_receipts(true).unwrap();
    alice.set_read_receipts(false).unwrap();
    let c = alice.send_text("bob", "c", None).unwrap().id;
    bob.poll().unwrap();
    bob.mark_read("Alice").unwrap();
    alice.poll().unwrap();
    assert_eq!(
        message(&alice, "bob", &c).receipt,
        Some(ReceiptKind::Delivered)
    );
}

#[test]
fn disappearing_messages_are_off_until_set_and_then_go_on_both_sides() {
    let w = World::new();
    let (mut alice, mut bob) = w.introduce();
    assert_eq!(alice.contacts()[0].expires_in, None, "off by default");
    let kept = alice.send_text("bob", "kept", None).unwrap().id;

    alice.set_disappearing("bob", Some(3600)).unwrap();
    let got = bob.poll().unwrap();
    assert!(got.updates.contains(&Update::Timer {
        contact: "Alice".into(),
        expires_in: Some(3600)
    }));
    assert_eq!(bob.contacts()[0].expires_in, Some(3600));
    assert!(bob
        .history(Some("Alice"))
        .iter()
        .any(|m| m.notice && m.text == "Alice set disappearing messages to 1h"));

    let secret = alice.send_text("bob", "secret", None).unwrap().id;
    let sent = message(&alice, "bob", &secret);
    assert_eq!(
        sent.expires_at,
        Some(sent.sent_at + 3600),
        "ours run from sending"
    );
    bob.poll().unwrap();
    let got = message(&bob, "Alice", &secret);
    assert_eq!(
        (got.expires_in, got.expires_at),
        (Some(3600), None),
        "theirs from reading"
    );
    bob.mark_read("Alice").unwrap();
    assert!(message(&bob, "Alice", &secret).expires_at.is_some());

    // Bob's own messages follow the timer too.
    let answer = bob.send_text("Alice", "got it", None).unwrap().id;
    assert_eq!(message(&bob, "Alice", &answer).expires_in, Some(3600));
    alice.poll().unwrap();

    let later = now() + 3601;
    assert_eq!(bob.purge_expired_at(later).unwrap(), 2);
    assert_eq!(
        alice.purge_expired_at(later).unwrap(),
        1,
        "Alice has not read hers"
    );
    for (m, contact) in [(&alice, "bob"), (&bob, "Alice")] {
        let left: Vec<_> = m
            .history(Some(contact))
            .into_iter()
            .filter(|h| !h.notice)
            .collect();
        assert!(left.iter().all(|h| h.id != secret), "{contact}");
    }
    assert_eq!(message(&bob, "Alice", &kept).expires_at, None);
    // Purged messages stay gone after a restart.
    drop(bob);
    let mut bob = w.open("bob");
    assert!(bob.history(Some("Alice")).iter().all(|h| h.id != secret));

    bob.set_disappearing("Alice", None).unwrap();
    alice.poll().unwrap();
    let plain = alice.send_text("bob", "plain", None).unwrap().id;
    assert_eq!(message(&alice, "bob", &plain).expires_at, None);
}
