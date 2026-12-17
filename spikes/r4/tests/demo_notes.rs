//! Demo Notes end to end. The "sign-in page" below runs on the user's device
//! on the Nido origin: it unwraps the root key with the passkey's PRF output,
//! derives the app key and seals it to the app's browser client. Nido's
//! server never holds the root key or the app key.
//!
//! The passkey is a stand-in: its PRF output is 32 random bytes, which is
//! what a real authenticator returns for a fixed credential and salt.

use spike_r4_app_keys::{
    app_key,
    custody::{self, RootKey, Wrapped},
    delivery::{self, Binding, ClientEphemeral},
    notes, AppContext, AppKey,
};

const ISSUER: &str = "https://nido.fyi";
const DEMO_NOTES: &str = "demo-notes";
const OTHER_APP: &str = "other-app";

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

/// What a user has: a passkey (PRF output + credential id), the recovery
/// words (as bytes), and the two wrapped copies of the root key stored on
/// their relay mailbox.
struct User {
    sub: String,
    prf: [u8; 32],
    cred_id: Vec<u8>,
    recovery: [u8; 32],
    by_prf: Wrapped,
    by_recovery: Wrapped,
}

impl User {
    fn enrol(sub: &str) -> Self {
        let root = RootKey::generate();
        let prf = random32();
        let cred_id = b"cred-1".to_vec();
        let recovery = random32();
        User {
            sub: sub.into(),
            by_prf: custody::wrap_with_prf(&prf, &cred_id, &root),
            by_recovery: custody::wrap_with_recovery(&recovery, &root),
            prf,
            cred_id,
            recovery,
        }
    }

    /// Lose the passkey; recover with the words; register a new passkey and
    /// re-wrap. Returns nothing: the root key is unchanged.
    fn lose_passkey_and_recover(&mut self) {
        let root = custody::unwrap_with_recovery(&self.recovery, &self.by_recovery).unwrap();
        self.prf = random32();
        self.cred_id = b"cred-2".to_vec();
        self.by_prf = custody::wrap_with_prf(&self.prf, &self.cred_id, &root);
    }
}

/// The Nido sign-in page on the user's device, answering one authorization
/// request that carried `nido_app_key_epk`.
fn sign_in_page(user: &User, client_id: &str, epk: &[u8], nonce: &str) -> Vec<u8> {
    let root = custody::unwrap_with_prf(&user.prf, &user.cred_id, &user.by_prf).unwrap();
    let app = AppContext {
        issuer: ISSUER,
        client_id,
        generation: 0,
    };
    let key = app_key::derive(&root, &app);
    delivery::seal(
        epk,
        &key,
        &Binding {
            app: &app,
            sub: &user.sub,
            nonce,
        },
    )
    .unwrap()
}

/// The app's browser client signing in: fresh ephemeral, redirect, open the
/// fragment parameter.
fn app_sign_in(user: &User, client_id: &str) -> notes::Client {
    let eph = ClientEphemeral::generate();
    let nonce = format!("n-{}", random32()[0]);
    let sealed = sign_in_page(user, client_id, &eph.public, &nonce);
    let app = AppContext {
        issuer: ISSUER,
        client_id,
        generation: 0,
    };
    let key = eph
        .open(
            &sealed,
            &Binding {
                app: &app,
                sub: &user.sub,
                nonce: &nonce,
            },
        )
        .unwrap();
    notes::Client::new(&user.sub, key)
}

#[test]
fn demo_notes_saves_one_note_the_server_cannot_read() {
    let user = User::enrol("user-1");
    let mut server = notes::Server::default();
    let note = "buy oat milk";

    app_sign_in(&user, DEMO_NOTES).save(&mut server, "n1", note);

    let blob = server.get("user-1", "n1").unwrap();
    assert!(!blob.windows(note.len()).any(|w| w == note.as_bytes()));
    assert_eq!(blob.len(), 24 + note.len() + 16);

    // A later sign-in (new ephemeral, new nonce) gets the same key.
    assert_eq!(
        app_sign_in(&user, DEMO_NOTES).load(&server, "n1").unwrap(),
        note
    );
}

#[test]
fn another_app_cannot_open_demo_notes_data() {
    let user = User::enrol("user-1");
    let mut server = notes::Server::default();
    app_sign_in(&user, DEMO_NOTES).save(&mut server, "n1", "secret");

    let other = app_sign_in(&user, OTHER_APP);
    assert!(other.load(&server, "n1").is_err());
}

#[test]
fn another_user_cannot_open_it() {
    let alice = User::enrol("user-1");
    // Same `sub` string (worst case: a colliding row), different root key.
    let bob = User::enrol("user-1");
    let mut server = notes::Server::default();
    app_sign_in(&alice, DEMO_NOTES).save(&mut server, "n1", "secret");
    assert!(app_sign_in(&bob, DEMO_NOTES).load(&server, "n1").is_err());
}

#[test]
fn note_moved_to_another_row_does_not_open() {
    let user = User::enrol("user-1");
    let mut server = notes::Server::default();
    let c = app_sign_in(&user, DEMO_NOTES);
    c.save(&mut server, "n1", "secret");
    let blob = server.get("user-1", "n1").unwrap().clone();
    server.put("user-1", "n2", blob);
    assert!(c.load(&server, "n2").is_err());
}

#[test]
fn losing_the_passkey_keeps_the_notes() {
    let mut user = User::enrol("user-1");
    let mut server = notes::Server::default();
    app_sign_in(&user, DEMO_NOTES).save(&mut server, "n1", "survives");

    user.lose_passkey_and_recover();

    assert_eq!(
        app_sign_in(&user, DEMO_NOTES).load(&server, "n1").unwrap(),
        "survives"
    );
}

#[test]
fn wrong_recovery_words_fail_cleanly() {
    let user = User::enrol("user-1");
    assert!(custody::unwrap_with_recovery(&random32(), &user.by_recovery).is_err());
    assert!(custody::unwrap_with_prf(&random32(), &user.cred_id, &user.by_prf).is_err());
}

#[test]
fn sealed_key_is_bound_to_its_request() {
    let user = User::enrol("user-1");
    let eph = ClientEphemeral::generate();
    let sealed = sign_in_page(&user, DEMO_NOTES, &eph.public, "nonce-a");
    let app = AppContext {
        issuer: ISSUER,
        client_id: DEMO_NOTES,
        generation: 0,
    };
    let ok = |eph: &ClientEphemeral, client_id: &str, sub: &str, nonce: &str| {
        let a = AppContext {
            client_id,
            ..app.clone()
        };
        eph.open(
            &sealed,
            &Binding {
                app: &a,
                sub,
                nonce,
            },
        )
        .is_ok()
    };
    assert!(ok(&eph, DEMO_NOTES, "user-1", "nonce-a"));
    // Replayed into another request, another app, another user, or opened
    // by anyone who did not make the ephemeral key: fails.
    assert!(!ok(&eph, DEMO_NOTES, "user-1", "nonce-b"));
    assert!(!ok(&eph, OTHER_APP, "user-1", "nonce-a"));
    assert!(!ok(&eph, DEMO_NOTES, "user-2", "nonce-a"));
    assert!(!ok(
        &ClientEphemeral::generate(),
        DEMO_NOTES,
        "user-1",
        "nonce-a"
    ));
}

#[test]
fn keys_are_per_app_and_rotate_per_generation() {
    let root = RootKey::generate();
    let k = |client_id: &str, generation: u32| -> AppKey {
        app_key::derive(
            &root,
            &AppContext {
                issuer: ISSUER,
                client_id,
                generation,
            },
        )
    };
    assert_eq!(k(DEMO_NOTES, 0), k(DEMO_NOTES, 0));
    assert_ne!(k(DEMO_NOTES, 0), k(OTHER_APP, 0));
    assert_ne!(k(DEMO_NOTES, 0), k(DEMO_NOTES, 1));
    // Length prefixes: ("ab","c") and ("a","bc") differ.
    let a = app_key::derive(
        &root,
        &AppContext {
            issuer: "ab",
            client_id: "c",
            generation: 0,
        },
    );
    let b = app_key::derive(
        &root,
        &AppContext {
            issuer: "a",
            client_id: "bc",
            generation: 0,
        },
    );
    assert_ne!(a, b);
}
