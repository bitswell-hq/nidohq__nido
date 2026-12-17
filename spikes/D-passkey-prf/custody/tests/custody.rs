//! Root-key custody with PRF outputs captured from a CTAP2 virtual
//! authenticator (`driver.mjs`). The committed fixture is used by default;
//! set `PRF_FIXTURE=<file>` to run against a fresh `node driver.mjs --out`.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use nido_root_custody_spike::{
    CustodyError, KeyBundle, PasskeyUnlocker, RecoveryUnlocker, RootKey, RootKeyUnlocker, WrapPath,
    WrappedRootKey,
};

struct Prf {
    first_passkey: [u8; 32],
    replacement_passkey: [u8; 32],
}

fn prf_fixture() -> Prf {
    let json = match std::env::var("PRF_FIXTURE") {
        Ok(path) => std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")),
        Err(_) => include_str!("../fixtures/prf-virtual-authenticator.json").to_owned(),
    };
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["ok"], true, "driver run did not pass its own checks");
    let field = |name: &str| -> [u8; 32] {
        hex::decode(v[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    Prf {
        first_passkey: field("prfHex"),
        replacement_passkey: field("newPrfHex"),
    }
}

/// Stand-in for the mailbox seal (HPKE in the core crate): an AEAD under a
/// key derived from the root, enough to show old mail stays readable.
fn seal_mail(key: &[u8; 32], msg: &[u8]) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).unwrap();
    let ct = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(&nonce), msg)
        .unwrap();
    (nonce, ct)
}

fn open_mail(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(nonce), ct)
        .ok()
}

const ALIAS_MAIL: &str = "alias/7f3a/mail";

#[test]
fn delete_passkey_recover_with_words_read_old_mail_rewrap() {
    let prf = prf_fixture();

    // Setup: random root, wrapped for the passkey and for the recovery words.
    let root = RootKey::generate().unwrap();
    let passkey = PasskeyUnlocker::from_prf_output(prf.first_passkey);
    let (recovery, words) = RecoveryUnlocker::generate().unwrap();
    assert_eq!(words.split(' ').count(), 24);
    let mut bundle = KeyBundle::new(&root, &passkey, &recovery).unwrap();
    let (nonce, old_mail) = seal_mail(&root.derive(ALIAS_MAIL), b"hello from before the loss");

    // The same PRF output, read again from the same credential, unlocks.
    let again = PasskeyUnlocker::from_prf_output(prf.first_passkey);
    assert!(bundle.unlock(&again).is_ok());

    // Delete the passkey: its PRF output is gone, and nothing else is kept.
    drop((root, passkey, again));

    // Recover with the words the user wrote down.
    let typed = RecoveryUnlocker::from_phrase(&words).unwrap();
    let recovered = bundle.unlock(&typed).unwrap();
    assert_eq!(
        open_mail(&recovered.derive(ALIAS_MAIL), &nonce, &old_mail).as_deref(),
        Some(&b"hello from before the loss"[..]),
    );

    // Register a new passkey and re-wrap; the old passkey's copy is dropped.
    let new_passkey = PasskeyUnlocker::from_prf_output(prf.replacement_passkey);
    bundle.replace_passkey(&recovered, &new_passkey).unwrap();
    assert_eq!(
        bundle
            .wraps()
            .iter()
            .filter(|w| w.path() == WrapPath::Passkey)
            .count(),
        1
    );
    let old_passkey = PasskeyUnlocker::from_prf_output(prf.first_passkey);
    assert_eq!(
        bundle.unlock(&old_passkey).unwrap_err(),
        CustodyError::WrongKey
    );

    // The new passkey opens the same root: old mail still reads.
    let via_new = bundle.unlock(&new_passkey).unwrap();
    assert!(open_mail(&via_new.derive(ALIAS_MAIL), &nonce, &old_mail).is_some());
    // And the recovery words still work after the re-wrap.
    assert!(bundle
        .unlock(&RecoveryUnlocker::from_phrase(&words).unwrap())
        .is_ok());
}

#[test]
fn wrong_words_fail_cleanly() {
    let root = RootKey::generate().unwrap();
    let passkey = PasskeyUnlocker::from_prf_output(prf_fixture().first_passkey);
    let (recovery, words) = RecoveryUnlocker::generate().unwrap();
    let bundle = KeyBundle::new(&root, &passkey, &recovery).unwrap();

    // A valid phrase, but someone else's: the AEAD tag rejects it.
    let (_, other_words) = RecoveryUnlocker::generate().unwrap();
    let other = RecoveryUnlocker::from_phrase(&other_words).unwrap();
    assert_eq!(bundle.unlock(&other).unwrap_err(), CustodyError::WrongKey);

    // Not words from the list, too few words, or a 12-word phrase.
    for bad in [
        "correct horse battery staple",
        "",
        &words.split(' ').take(23).collect::<Vec<_>>().join(" "),
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    ] {
        assert_eq!(
            RecoveryUnlocker::from_phrase(bad).err(),
            Some(CustodyError::InvalidRecoveryPhrase),
            "{bad:?}",
        );
    }

    // One word swapped: the BIP-39 checksum usually catches it; when it
    // happens to pass, the unwrap fails instead. Either way, no root key.
    let mut swapped: Vec<&str> = words.split(' ').collect();
    swapped[5] = if swapped[5] == "zoo" {
        "abandon"
    } else {
        "zoo"
    };
    match RecoveryUnlocker::from_phrase(&swapped.join(" ")) {
        Err(e) => assert_eq!(e, CustodyError::InvalidRecoveryPhrase),
        Ok(u) => assert_eq!(bundle.unlock(&u).unwrap_err(), CustodyError::WrongKey),
    }
}

#[test]
fn phrase_ignores_case_and_spacing() {
    let root = RootKey::generate().unwrap();
    let passkey = PasskeyUnlocker::from_prf_output(prf_fixture().first_passkey);
    let (recovery, words) = RecoveryUnlocker::generate().unwrap();
    let bundle = KeyBundle::new(&root, &passkey, &recovery).unwrap();
    let messy = format!("  {}\n", words.to_uppercase().replace(' ', "   "));
    assert!(bundle
        .unlock(&RecoveryUnlocker::from_phrase(&messy).unwrap())
        .is_ok());
}

#[test]
fn other_prf_output_cannot_unwrap() {
    let prf = prf_fixture();
    let root = RootKey::generate().unwrap();
    let wrapped = PasskeyUnlocker::from_prf_output(prf.first_passkey)
        .wrap(&root)
        .unwrap();
    let other = PasskeyUnlocker::from_prf_output(prf.replacement_passkey);
    assert_eq!(other.unwrap(&wrapped).unwrap_err(), CustodyError::WrongKey);
}

#[test]
fn wrapped_copy_round_trips_and_rejects_tampering() {
    let prf = prf_fixture();
    let root = RootKey::generate().unwrap();
    let passkey = PasskeyUnlocker::from_prf_output(prf.first_passkey);
    let bytes = passkey.wrap(&root).unwrap().to_bytes();
    assert_eq!(bytes.len(), 2 + 12 + 48);

    let parsed = WrappedRootKey::from_bytes(&bytes).unwrap();
    assert_eq!(
        *passkey.unwrap(&parsed).unwrap().derive("x"),
        *root.derive("x")
    );

    // Flip a ciphertext bit.
    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let flipped = WrappedRootKey::from_bytes(&flipped).unwrap();
    assert_eq!(
        passkey.unwrap(&flipped).unwrap_err(),
        CustodyError::WrongKey
    );

    // Relabel the passkey copy as the recovery path: the path is in the AAD.
    let mut relabelled = bytes.clone();
    relabelled[1] = WrapPath::Recovery as u8;
    let relabelled = WrappedRootKey::from_bytes(&relabelled).unwrap();
    assert_eq!(
        passkey.unwrap(&relabelled).unwrap_err(),
        CustodyError::WrongKey
    );

    // Unknown version, unknown path, wrong length, empty.
    let mut bad_version = bytes.clone();
    bad_version[0] = 2;
    let mut bad_path = bytes.clone();
    bad_path[1] = 9;
    let short = bytes[..bytes.len() - 1].to_vec();
    for bad in [bad_version, bad_path, short, Vec::new()] {
        assert_eq!(
            WrappedRootKey::from_bytes(&bad).unwrap_err(),
            CustodyError::Malformed
        );
    }
}

#[test]
fn derived_keys_are_per_label_and_never_the_prf_output() {
    let prf = prf_fixture();
    let root = RootKey::generate().unwrap();
    let a = root.derive("alias/1/mail");
    let b = root.derive("alias/2/mail");
    assert_ne!(*a, *b);
    assert_eq!(*a, *root.derive("alias/1/mail"));
    assert_ne!(*a, prf.first_passkey);
    // Two roots never share derived keys.
    assert_ne!(*a, *RootKey::generate().unwrap().derive("alias/1/mail"));
}

#[cfg(feature = "test-stand-ins")]
#[test]
fn labelled_test_key_stands_in_behind_the_same_trait() {
    use nido_root_custody_spike::TestKeyUnlocker;
    assert_eq!(TestKeyUnlocker::BANNER, "TEST KEY");
    let root = RootKey::generate().unwrap();
    let (recovery, words) = RecoveryUnlocker::generate().unwrap();
    let bundle = KeyBundle::new(&root, &TestKeyUnlocker, &recovery).unwrap();
    assert!(bundle.unlock(&TestKeyUnlocker).is_ok());
    assert!(bundle
        .unlock(&RecoveryUnlocker::from_phrase(&words).unwrap())
        .is_ok());
    // A test-key copy is not a passkey copy.
    let passkey = PasskeyUnlocker::from_prf_output(prf_fixture().first_passkey);
    assert_eq!(bundle.unlock(&passkey).unwrap_err(), CustodyError::WrongKey);
}
