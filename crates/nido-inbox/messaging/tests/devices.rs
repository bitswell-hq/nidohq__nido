//! A second device joins the same person: the archive brings contacts (and,
//! when chosen, history), contacts connect to it through the first device,
//! and from then on both devices send, receive and stay in step.

use std::path::PathBuf;
use std::sync::Arc;

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::{Inbox, Relay};
use nido_inbox_messaging::{Error, History, Messenger, Update};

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

    fn open(&self, who: &str) -> Messenger {
        let relay: Relay = self.relay.clone();
        let mut key = [0u8; 32];
        key[..who.len()].copy_from_slice(who.as_bytes());
        Messenger::open(&self.path(who), key, RELAY_URL, relay).unwrap()
    }
}

fn card(text: ContactCard) -> ContactCard {
    ContactCard::parse(&text.to_text()).unwrap()
}

fn texts(m: &Messenger, contact: &str) -> Vec<(String, bool, String)> {
    m.history(Some(contact))
        .into_iter()
        .filter(|h| !h.notice)
        .map(|h| (h.id, h.outgoing, h.text))
        .collect()
}

fn arrived(inbox: &Inbox) -> Vec<&str> {
    inbox.messages.iter().map(|m| m.text.as_str()).collect()
}

/// Link `new` to `old` and let the contact `bob` connect to it.
fn link(old: &mut Messenger, new: &mut Messenger, bob: &mut Messenger, history: History) -> Inbox {
    old.link_device(&card(new.link_card().unwrap()), history)
        .unwrap();
    let linked = new.poll().unwrap();
    let got = old.poll().unwrap();
    assert!(got.updates.contains(&Update::Introduced { contacts: 1 }));
    let got = bob.poll().unwrap();
    assert!(
        got.updates.iter().any(|u| matches!(u,
            Update::DeviceAdded { contact, fingerprint } if contact == "Alice" && *fingerprint == new.fingerprint())),
        "Bob is told about the new device: {got:?}"
    );
    let got = new.poll().unwrap();
    assert!(matches!(&got.updates[..], [Update::DeviceAdded { contact, .. }] if contact == "bob"));
    linked
}

#[test]
fn a_second_device_gets_the_history_and_then_sends_and_receives() {
    let w = World::new();
    let mut alice = w.open("alice");
    alice.set_name(Some("Alice")).unwrap();
    let mut bob = w.open("bob");
    alice
        .add_contact(&card(bob.create_card().unwrap()), "bob")
        .unwrap();
    bob.poll().unwrap();
    for t in ["one", "two"] {
        alice.send("bob", t).unwrap();
    }
    bob.poll().unwrap();
    let hi = bob.send_text("Alice", "hi", None).unwrap().id;
    alice.poll().unwrap();
    alice.react("bob", &hi, Some("👋")).unwrap();
    bob.poll().unwrap();

    // Alice's second device: its own keys, the same person.
    let mut alice2 = w.open("alice2");
    assert_ne!(alice2.fingerprint(), alice.fingerprint());
    let linked = link(&mut alice, &mut alice2, &mut bob, History::Transfer);
    assert!(matches!(&linked.updates[..],
        [Update::Linked { contacts: 1, messages: 3, fingerprint }] if *fingerprint == alice.fingerprint()));
    assert_eq!(
        texts(&alice2, "bob"),
        texts(&alice, "bob"),
        "the history arrived"
    );
    let restored = alice2.history(Some("bob"));
    assert_eq!(
        restored.iter().find(|m| m.id == hi).unwrap().reactions[0].emoji,
        "👋"
    );
    assert_eq!(alice2.name(), Some("Alice"));
    assert_eq!(alice.devices()[0].fingerprint, alice2.fingerprint());
    assert_eq!(alice2.devices()[0].fingerprint, alice.fingerprint());
    assert_eq!(bob.contacts()[0].devices, 2);

    // Bob's messages reach both of Alice's devices.
    bob.send("Alice", "to both").unwrap();
    assert_eq!(arrived(&alice.poll().unwrap()), ["to both"]);
    let mut alice2 = {
        drop(alice2);
        w.open("alice2") // and survive a restart
    };
    assert_eq!(arrived(&alice2.poll().unwrap()), ["to both"]);

    // What the new device sends reaches Bob, and the old device keeps a copy.
    let late = alice2
        .send_text("bob", "from the new device", None)
        .unwrap()
        .id;
    assert_eq!(arrived(&bob.poll().unwrap()), ["from the new device"]);
    let copy = alice.poll().unwrap();
    assert!(copy.messages.iter().any(|m| m.id == late && m.outgoing));
    alice.edit("bob", &late, "from my new phone").unwrap();
    alice2.poll().unwrap();
    let mine = alice2.history(Some("bob"));
    assert!(mine
        .iter()
        .any(|m| m.id == late && m.edited && m.text == "from my new phone"));

    // Reading on one device marks it read on the other.
    let ping = bob.send_text("Alice", "ping", None).unwrap().id;
    alice.poll().unwrap();
    alice2.poll().unwrap();
    alice.mark_read("Alice").unwrap_err(); // the contact is "bob" here
    alice.mark_read("bob").unwrap();
    alice2.poll().unwrap();
    assert!(alice2
        .history(Some("bob"))
        .iter()
        .any(|m| m.id == ping && m.read));
    assert_eq!(texts(&alice2, "bob"), texts(&alice, "bob"), "still in step");

    // Cutting Alice off cuts off both of her devices.
    bob.remove_contact("Alice").unwrap();
    for device in [&mut alice, &mut alice2] {
        assert!(matches!(device.send("bob", "?"), Err(Error::CutOff(_))));
    }
}

#[test]
fn a_fresh_device_gets_contacts_but_no_history() {
    let w = World::new();
    let mut alice = w.open("alice");
    alice.set_name(Some("Alice")).unwrap();
    let mut bob = w.open("bob");
    alice
        .add_contact(&card(bob.create_card().unwrap()), "bob")
        .unwrap();
    bob.poll().unwrap();
    alice.send("bob", "before").unwrap();
    bob.poll().unwrap();

    let mut alice2 = w.open("alice2");
    alice
        .link_device(&card(alice2.link_card().unwrap()), History::Fresh)
        .unwrap();
    let linked = alice2.poll().unwrap();
    assert!(matches!(
        &linked.updates[..],
        [Update::Linked {
            contacts: 1,
            messages: 0,
            ..
        }]
    ));
    assert_eq!(alice2.contacts()[0].name, "bob");
    assert!(alice2.history(None).is_empty());
    // Until Bob connects, the new device cannot write to him.
    assert!(matches!(
        alice2.send("bob", "early"),
        Err(Error::NotConnected(_))
    ));

    alice.poll().unwrap();
    bob.poll().unwrap();
    alice2.poll().unwrap();
    bob.send("Alice", "after").unwrap();
    assert_eq!(arrived(&alice2.poll().unwrap()), ["after"]);
    // A link card works once.
    let used = card(w.open("alice3").link_card().unwrap());
    alice.link_device(&used, History::Fresh).unwrap();
    assert!(matches!(
        alice.link_device(&used, History::Fresh),
        Err(Error::BadCard(_))
    ));
}
