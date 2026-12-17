use spike_r1_pq_sealing::{derive, generate, open, seal, sizes, Classical, Hybrid, Suite};

const MAIL: &[u8] = b"From: alice@example.org\r\nTo: w7x2@nido.fyi\r\nSubject: hi\r\n\r\nhello\r\n";

fn round_trip<S: Suite>() {
    let k = generate::<S>();
    let sealed = seal::<S>(&k.public, b"alias-1", MAIL).unwrap();
    assert_eq!(open::<S>(&k.private, b"alias-1", &sealed).unwrap(), MAIL);
}

fn wrong_key_fails<S: Suite>() {
    let k = generate::<S>();
    let other = generate::<S>();
    let sealed = seal::<S>(&k.public, b"alias-1", MAIL).unwrap();
    assert!(open::<S>(&other.private, b"alias-1", &sealed).is_err());
}

fn other_alias_fails<S: Suite>() {
    let k = generate::<S>();
    let sealed = seal::<S>(&k.public, b"alias-1", MAIL).unwrap();
    assert!(open::<S>(&k.private, b"alias-2", &sealed).is_err());
}

fn tamper_fails<S: Suite>() {
    let k = generate::<S>();
    let mut sealed = seal::<S>(&k.public, b"alias-1", MAIL).unwrap();
    sealed.ciphertext[0] ^= 1;
    assert!(open::<S>(&k.private, b"alias-1", &sealed).is_err());

    let mut sealed = seal::<S>(&k.public, b"alias-1", MAIL).unwrap();
    sealed.enc[0] ^= 1;
    assert!(open::<S>(&k.private, b"alias-1", &sealed).is_err());
}

fn derive_is_deterministic<S: Suite>() {
    let a = derive::<S>(&[7u8; 32]);
    let b = derive::<S>(&[7u8; 32]);
    assert_eq!(a.public, b.public);
    assert_eq!(a.private, b.private);
    let sealed = seal::<S>(&a.public, b"alias-1", MAIL).unwrap();
    assert_eq!(open::<S>(&b.private, b"alias-1", &sealed).unwrap(), MAIL);
}

#[test]
fn hybrid_round_trip() {
    round_trip::<Hybrid>();
}
#[test]
fn hybrid_wrong_key_fails() {
    wrong_key_fails::<Hybrid>();
}
#[test]
fn hybrid_other_alias_fails() {
    other_alias_fails::<Hybrid>();
}
#[test]
fn hybrid_tamper_fails() {
    tamper_fails::<Hybrid>();
}
#[test]
fn hybrid_derive_is_deterministic() {
    derive_is_deterministic::<Hybrid>();
}

#[test]
fn classical_round_trip() {
    round_trip::<Classical>();
}
#[test]
fn classical_wrong_key_fails() {
    wrong_key_fails::<Classical>();
}
#[test]
fn classical_other_alias_fails() {
    other_alias_fails::<Classical>();
}
#[test]
fn classical_tamper_fails() {
    tamper_fails::<Classical>();
}

/// The X-Wing sizes this spike reports: draft-connolly-cfrg-xwing-kem
/// public key 1216 bytes, ciphertext 1120 bytes, private seed 32 bytes.
#[test]
fn hybrid_sizes_match_x_wing() {
    let (pk, sk, enc) = sizes::<Hybrid>();
    assert_eq!((pk, sk, enc), (1216, 32, 1120));
    let (pk, sk, enc) = sizes::<Classical>();
    assert_eq!((pk, sk, enc), (32, 32, 32));
}

/// Ciphertext overhead is the same for both suites (one 16-byte tag); only
/// the encapsulated key grows.
#[test]
fn overhead_is_enc_plus_tag() {
    let h = generate::<Hybrid>();
    let c = generate::<Classical>();
    let sh = seal::<Hybrid>(&h.public, b"a", MAIL).unwrap();
    let sc = seal::<Classical>(&c.public, b"a", MAIL).unwrap();
    assert_eq!(sh.ciphertext.len(), MAIL.len() + 16);
    assert_eq!(sc.ciphertext.len(), MAIL.len() + 16);
    assert_eq!(sh.len() - sc.len(), 1120 - 32);
}
