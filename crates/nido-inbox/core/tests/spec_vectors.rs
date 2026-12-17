//! Known-answer vectors for `spec/inbox-records.md`.
//!
//! The crate builds a key bundle, alias keys, tokens, a sealed envelope, a
//! sealed state and a name record from fixed inputs. Then a second implementation, written from
//! the spec's text with the underlying crates (`hkdf`, `hmac`,
//! `chacha20poly1305`, `hpke`) and the spec's label strings typed out as
//! literals, opens and re-derives every one of them. The result is committed
//! as `spec/generated/inbox-v1-vectors.json`; this test fails when the code,
//! the spec's labels or the committed file disagree.
//!
//! After an intended format change: `NIDO_SPEC_UPDATE=1 cargo test -p
//! nido-inbox-core --test spec_vectors`, and update the spec's text.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::Mac;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use nido_inbox_core::alias::{AliasAddress, AliasRecord, AliasStatus, Route};
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::gateway::{mailbox_write_token, MAX_MAIL_BYTES};
use nido_inbox_core::keys::{AeadCustody, KeyBundle, PrfSecret, RecoveryKey, RootKeyCustody};
use nido_inbox_core::mailbox::MailboxId;
use nido_inbox_core::name::NameRecord;
use nido_inbox_core::relay::{MAX_BLOB_BYTES, RETENTION_SECS};
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_core::seal::{HpkeSealer, MailSealer, ENVELOPE_MAGIC};
use nido_inbox_core::state::{pickle, InboxState};
use nido_inbox_core::{alias::MAX_LOCAL_LEN, keys::RootKey, DEFAULT_MAIL_DOMAIN, PROTOCOL_LABEL};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/generated/inbox-v1-vectors.json"
);

// ---- The second implementation: from the spec's text, not the crate ----

/// HKDF-SHA256 with the spec's salt, 32 bytes out, info = the parts joined.
fn spec_hkdf(ikm: &[u8], info: &[&[u8]]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"nido-inbox/v1"), ikm);
    let mut okm = [0u8; 32];
    hk.expand_multi_info(info, &mut okm).unwrap();
    okm
}

fn spec_open_xchacha(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce: [u8; 24] = nonce.try_into().expect("24-byte nonce");
    XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .expect("opens as the spec says")
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

// ---- The vectors ----

#[test]
fn vectors_follow_the_spec_and_match_the_committed_file() {
    // What the crate produces, from fixed inputs.
    let mut rng = rng_from_seed([0x5e; 32]);
    let root = RootKey::generate(&mut rng);
    let prf_salt = KeyBundle::new_prf_salt(&mut rng);
    let prf_secret = [0x42u8; 32];
    let recovery = RecoveryKey::generate(&mut rng);
    let bundle = AeadCustody
        .wrap(
            &root,
            prf_salt,
            &PrfSecret::from_bytes(prf_secret),
            &recovery,
            &mut rng,
        )
        .unwrap();
    let mailbox = MailboxId::generate(&mut rng);
    let address = AliasAddress::parse("quiet-otter-42@mail.nido.fyi", DEFAULT_MAIL_DOMAIN).unwrap();
    let pair = alias_keypair(&root, &mailbox);
    let read = mailbox_read_token(&root, &mailbox);
    let gateway_key = [0x6bu8; 32];
    let write = mailbox_write_token(&gateway_key, &mailbox);
    let mail: &[u8] = b"From: Shop <shop@example.com>\r\nTo: quiet-otter-42@mail.nido.fyi\r\n\
Subject: Your order #1042 has shipped\r\nMessage-ID: <vector-1@example.com>\r\n\
Date: Thu, 17 Dec 2026 07:00:00 +0000\r\n\r\nIt is on its way.\r\n";
    let envelope = HpkeSealer
        .seal(&pair.public, &address.aad(), mail, &mut rng)
        .unwrap();
    let state = InboxState {
        aliases: vec![AliasRecord {
            address: address.clone(),
            mailbox_id: mailbox,
            label: Some("a shop".into()),
            created_at: 1_797_480_000,
            status: AliasStatus::Active,
            read_up_to: 0,
        }],
        names: vec![],
    };
    let sealed_state = pickle(&root, &state, &mut rng).unwrap();
    let route = Route {
        mailbox_id: mailbox,
        public_key: pair.public,
        status: AliasStatus::Active,
    };
    let bundle_json = serde_json::to_value(&bundle).unwrap();
    // A name record and mail to it, drawn after everything above so adding
    // them left the earlier vectors unchanged.
    let name_mailbox = MailboxId::generate(&mut rng);
    let record = NameRecord::new(&root, "willem", "https://relay.example", &name_mailbox).unwrap();
    let record_bytes = record.to_bytes();
    let note: &[u8] = b"From: a friend\r\nSubject: found you by name\r\n\r\nHello.\r\n";
    let name_envelope = HpkeSealer
        .seal(&record.public_key, &record.aad(), note, &mut rng)
        .unwrap();

    // The second implementation opens and re-derives all of it.
    let passkey_info = b"nido-inbox/v1/root-wrap/passkey";
    let recovery_info = b"nido-inbox/v1/root-wrap/recovery";
    let root_bytes = spec_open_xchacha(
        &spec_hkdf(&prf_secret, &[passkey_info]),
        &unhex(&bundle_json["by_passkey"]["nonce"]),
        &unhex(&bundle_json["by_passkey"]["ciphertext"]),
        passkey_info,
    );
    let recovery_display = recovery.to_display();
    let recovery_bytes = hex::decode(recovery_display.replace('-', "")).unwrap();
    let root_again = spec_open_xchacha(
        &spec_hkdf(&recovery_bytes, &[recovery_info]),
        &unhex(&bundle_json["by_recovery"]["nonce"]),
        &unhex(&bundle_json["by_recovery"]["ciphertext"]),
        recovery_info,
    );
    assert_eq!(root_bytes, root_again, "both copies wrap one root key");
    assert_eq!(root_bytes.len(), 32);

    let mb = mailbox.as_bytes();
    let ikm = spec_hkdf(&root_bytes, &[b"nido-inbox/v1/alias-hpke", mb]);
    let (sk, pk) = X25519HkdfSha256::derive_keypair(&ikm);
    let pk: [u8; 32] = pk.to_bytes().into();
    assert_eq!(pk, pair.public.0, "alias public key");
    let read_spec = spec_hkdf(&root_bytes, &[b"nido-inbox/v1/mailbox-read", mb]);
    assert_eq!(&read_spec, read.as_bytes(), "mailbox read token");
    let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&gateway_key).unwrap();
    mac.update(b"nido-inbox/v1/gateway-write");
    mac.update(mb);
    let write_spec: [u8; 32] = mac.finalize().into_bytes().into();
    assert_eq!(&write_spec, write.as_bytes(), "gateway write token");
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(write_spec)),
        <[u8; 32]>::from(Sha256::digest(write.as_bytes())),
    );

    assert_eq!(&envelope[..4], b"NIB1");
    let enc = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&envelope[4..36]).unwrap();
    let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        b"nido-inbox/v1/mail",
        &envelope[36..],
        b"quiet-otter-42@mail.nido.fyi",
    )
    .expect("the envelope opens as the spec says");
    assert_eq!(opened, mail);

    let state_plain = spec_open_xchacha(
        &spec_hkdf(&root_bytes, &[b"nido-inbox/v1/state"]),
        &sealed_state[..24],
        &sealed_state[24..],
        b"nido-inbox/v1/state",
    );
    let state_json: Value = serde_json::from_slice(&state_plain).unwrap();
    assert_eq!(state_json, serde_json::to_value(&state).unwrap());

    let nb = name_mailbox.as_bytes();
    let name_ikm = spec_hkdf(&root_bytes, &[b"nido-inbox/v1/alias-hpke", nb]);
    let (name_sk, name_pk) = X25519HkdfSha256::derive_keypair(&name_ikm);
    let name_pk: [u8; 32] = name_pk.to_bytes().into();
    let name_write = spec_hkdf(&root_bytes, &[b"nido-inbox/v1/name-write", nb]);
    let record_json: Value = serde_json::from_slice(&record_bytes).unwrap();
    assert_eq!(record_json["v"], 1);
    assert_eq!(unhex(&record_json["mailbox"]), nb.to_vec());
    assert_eq!(
        unhex(&record_json["public_key"]),
        name_pk.to_vec(),
        "name public key"
    );
    assert_eq!(
        unhex(&record_json["write_token"]),
        name_write.to_vec(),
        "name write token"
    );
    let enc =
        <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&name_envelope[4..36]).unwrap();
    let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &name_sk,
        &enc,
        b"nido-inbox/v1/mail",
        &name_envelope[36..],
        b"nido-inbox/v1/name/willem",
    )
    .expect("mail to a name opens as the spec says");
    assert_eq!(opened, note);

    // The committed vectors.
    let vectors = json!({
        "protocol": PROTOCOL_LABEL,
        "note": "Generated by crates/nido-inbox/core/tests/spec_vectors.rs from fixed inputs. Test data only: never use these keys.",
        "constants": {
            "protocol_label": PROTOCOL_LABEL,
            "default_mail_domain": DEFAULT_MAIL_DOMAIN,
            "envelope_magic": std::str::from_utf8(ENVELOPE_MAGIC).unwrap(),
            "key_bundle_version": KeyBundle::VERSION,
            "max_local_part_bytes": MAX_LOCAL_LEN,
            "max_mail_bytes": MAX_MAIL_BYTES,
            "max_blob_bytes": MAX_BLOB_BYTES,
            "retention_seconds": RETENTION_SECS,
        },
        "inputs": {
            "prf_secret": hex::encode(prf_secret),
            "recovery_key_display": recovery_display,
            "gateway_key": hex::encode(gateway_key),
            "mailbox_id": mailbox.to_hex(),
            "alias_address": address.to_string(),
            "mail": String::from_utf8(mail.to_vec()).unwrap(),
        },
        "key_custody": {
            "root_key": hex::encode(&root_bytes),
            "passkey_wrapping_key": hex::encode(spec_hkdf(&prf_secret, &[passkey_info])),
            "recovery_wrapping_key": hex::encode(spec_hkdf(&recovery_bytes, &[recovery_info])),
            "key_bundle": bundle_json,
        },
        "derivation": {
            "alias_hpke_ikm": hex::encode(ikm),
            "alias_public_key": pair.public.to_hex(),
            "mailbox_read_token": read.to_hex(),
            "mailbox_read_token_hash": read.hash().to_hex(),
            "state_key": hex::encode(spec_hkdf(&root_bytes, &[b"nido-inbox/v1/state"])),
        },
        "gateway": {
            "write_token": write.to_hex(),
            "write_token_hash": write.hash().to_hex(),
            "route": serde_json::to_value(&route).unwrap(),
        },
        "envelope": {
            "hex": hex::encode(&envelope),
            "length": envelope.len(),
            "encapsulated_key": hex::encode(&envelope[4..36]),
            "hpke_info": "nido-inbox/v1/mail",
            "aad": address.to_string(),
        },
        "name_record": {
            "mailbox_id": name_mailbox.to_hex(),
            "write_token": hex::encode(name_write),
            "write_token_hash": record.write_token.as_ref().unwrap().hash().to_hex(),
            "record": record_json,
            "record_bytes_utf8": String::from_utf8(record_bytes.clone()).unwrap(),
            "mail": String::from_utf8(note.to_vec()).unwrap(),
            "aad": "nido-inbox/v1/name/willem",
            "envelope_hex": hex::encode(&name_envelope),
        },
        "local_state": {
            "plaintext": state_json,
            "sealed": hex::encode(&sealed_state),
        },
    });
    check_generated(VECTORS, &vectors);
}

fn check_generated(path: &str, value: &Value) {
    let text = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("NIDO_SPEC_UPDATE").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        committed == text,
        "{path} does not match the code. If the change is intended, run \
         `NIDO_SPEC_UPDATE=1 cargo test -p nido-inbox-core --test spec_vectors` \
         and update spec/inbox-records.md to match."
    );
}
