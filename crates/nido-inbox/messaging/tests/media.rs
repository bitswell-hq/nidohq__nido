//! Files as sealed blobs on the relay, the key inside the message: the
//! relay holds only ciphertext, the receiver (and the sender's other
//! devices) open it, and deleting the message takes the file away.

use std::path::PathBuf;
use std::sync::Arc;

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::{Error, History, Messenger};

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

    fn relay_bytes(&self) -> Vec<u8> {
        self.relay
            .with_store(|s| s.all_blobs().flat_map(|(_, m)| m.blob.clone()).collect())
    }
}

fn card(c: ContactCard) -> ContactCard {
    ContactCard::parse(&c.to_text()).unwrap()
}

/// 3 MiB of text-like bytes with a marker in every line: crosses more than
/// one relay piece, and any plaintext on the relay would show the marker.
fn photo() -> Vec<u8> {
    (0..3 * 1024 * 1024 / 32)
        .flat_map(|i| format!("PLAINTEXT-MARKER line {i:010}\n").into_bytes())
        .collect()
}

#[test]
fn a_file_crosses_the_relay_sealed_and_opens_on_every_device() {
    let w = World::new();
    let mut alice = w.open("alice");
    alice.set_name(Some("Alice")).unwrap();
    let mut bob = w.open("bob");
    alice
        .add_contact(&card(bob.create_card().unwrap()), "bob")
        .unwrap();
    bob.poll().unwrap();

    let file = photo();
    assert!(file.len() > 2 * 1024 * 1024);
    let sent = alice
        .send_file(
            "bob",
            "the view",
            "../../holiday.txt",
            "text/plain",
            &file,
            None,
        )
        .unwrap();
    let held = w.relay_bytes();
    assert!(held.len() > file.len(), "the sealed file is on the relay");
    assert!(
        !held.windows(16).any(|w| w == b"PLAINTEXT-MARKER"),
        "the relay holds no plaintext"
    );

    let got = bob.poll().unwrap();
    let m = &got.messages[0];
    assert_eq!(m.text, "the view");
    let a = &m.attachments[0];
    assert_eq!(
        (a.name.as_str(), a.mime.as_str(), a.size),
        ("holiday.txt", "text/plain", file.len() as u64)
    );
    let bob = {
        drop(bob);
        w.open("bob") // the key survives a restart, in the sealed state
    };
    let (_, bytes) = bob.attachment("Alice", &sent.id, 0).unwrap();
    assert_eq!(bytes, file);
    assert!(
        bob.attachment("Alice", &sent.id, 1).is_err(),
        "no second file"
    );

    // A device linked with history can open it too.
    let mut alice2 = w.open("alice2");
    alice
        .link_device(&card(alice2.link_card().unwrap()), History::Transfer)
        .unwrap();
    alice2.poll().unwrap();
    assert_eq!(alice2.attachment("bob", &sent.id, 0).unwrap().1, file);

    // Deleting the message for everyone takes the file off the relay.
    alice.delete("bob", &sent.id).unwrap();
    assert!(matches!(
        bob.attachment("Alice", &sent.id, 0),
        Err(Error::NotAllowed(_))
    ));
}

#[test]
fn files_have_a_size_limit() {
    let w = World::new();
    let mut alice = w.open("alice");
    let mut bob = w.open("bob");
    alice
        .add_contact(&card(bob.create_card().unwrap()), "bob")
        .unwrap();
    bob.poll().unwrap();
    let big = vec![0u8; nido_inbox_messaging::chat::MAX_ATTACHMENT_BYTES + 1];
    assert!(matches!(
        alice.send_file("bob", "", "big.bin", "application/octet-stream", &big, None),
        Err(Error::NotAllowed(_))
    ));
}
