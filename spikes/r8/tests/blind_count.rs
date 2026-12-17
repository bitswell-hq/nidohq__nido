use r8_blind_count::{encrypt_flag, encrypt_flags, RecipientKeys, Relay};

#[test]
fn relay_counts_flags_it_cannot_read() {
    let keys = RecipientKeys::generate();
    let published = keys.publish();
    let relay = Relay::new(&published.compressed_server_key).unwrap();
    relay.activate();

    let flags = [
        true, false, true, true, false, false, true, false, false, true,
    ];
    let mail: Vec<Vec<u8>> = flags
        .iter()
        .map(|&f| encrypt_flag(&published.compact_public_key, f).unwrap())
        .collect();
    // Identical plaintexts give different ciphertexts.
    assert_ne!(mail[0], mail[2]);

    let expanded = relay.expand(&mail).unwrap();
    assert_eq!(expanded.len(), flags.len());
    let count = relay.count(&expanded);
    assert_eq!(keys.decrypt_count(&count).unwrap(), 5);

    // Running count, one message at a time.
    let mut running = relay.zero();
    for f in &expanded {
        running = relay.add_to_count(&running, f).unwrap();
    }
    assert_eq!(keys.decrypt_count(&running).unwrap(), 5);
}

#[test]
fn packed_flags_expand_in_order() {
    let keys = RecipientKeys::generate();
    let published = keys.publish();
    let relay = Relay::new(&published.compressed_server_key).unwrap();
    relay.activate();

    let flags = [false, true, true, false, true];
    let list = encrypt_flags(&published.compact_public_key, &flags).unwrap();
    let expanded = relay.expand(&[list]).unwrap();
    let back: Vec<bool> = expanded.iter().map(|f| keys.decrypt_flag(f)).collect();
    assert_eq!(back, flags);
    assert_eq!(keys.decrypt_count(&relay.count(&expanded)).unwrap(), 3);
}

#[test]
fn another_recipients_key_cannot_read_the_count() {
    let alice = RecipientKeys::generate();
    let mallory = RecipientKeys::generate();
    let published = alice.publish();
    let relay = Relay::new(&published.compressed_server_key).unwrap();
    relay.activate();
    let mail: Vec<Vec<u8>> = (0..6)
        .map(|_| encrypt_flag(&published.compact_public_key, true).unwrap())
        .collect();
    let count = relay.count(&relay.expand(&mail).unwrap());
    assert_eq!(alice.decrypt_count(&count).unwrap(), 6);
    // A different client key decrypts to noise, not the count.
    assert_ne!(mallory.decrypt_count(&count).unwrap(), 6);
}

#[test]
fn malformed_flag_bytes_are_refused() {
    let keys = RecipientKeys::generate();
    let published = keys.publish();
    let relay = Relay::new(&published.compressed_server_key).unwrap();
    relay.activate();
    let mut bad = encrypt_flag(&published.compact_public_key, true).unwrap();
    bad.truncate(bad.len() / 2);
    assert!(relay.expand(&[bad]).is_err());
}
