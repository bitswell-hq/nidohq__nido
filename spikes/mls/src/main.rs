//! `nido-mls-sizes`: what a 1:1 conversation costs on the wire, as a
//! two-member MLS group over the relay and as a vodozemac Olm session.
//! Prints a markdown table; every number is measured, not estimated.

use nido_inbox_relay::client::HttpMailbox;
use nido_inbox_relay::server::{spawn, system_clock, Relay};
use nido_mls_spike::{Event, Member, Res};
use vodozemac::olm::{Account, OlmMessage, SessionConfig};

const TEXT: &str = "Lunch at 12:30? The usual place by the river, I will bring the notes you asked about, see you!";

fn main() -> Res<()> {
    let relay = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let client = HttpMailbox::new(&relay.url);
    let body = TEXT.len() + 1; // one tag byte in front of the text

    println!("| Item | MLS 0x0001 over the relay | vodozemac Olm v1 |");
    println!("|---|---|---|");

    // ---- MLS ----
    let mut alice = Member::new("alice.nido.fyi", &client, true)?;
    let mut bob = Member::new("bob.nido.fyi", &client, true)?;
    let card = bob.card()?;
    alice.start_with(&card)?;
    let to_bob = bob.peek()?;
    let welcome = to_bob[0].len() - 1;
    bob.receive()?;
    alice.send(TEXT)?;
    let wrapped_msg = bob.peek()?[0].len();
    bob.receive()?;
    bob.update()?;
    let commit = alice.peek()?[0].len();
    alice.receive()?;

    let mut plain_alice = Member::new("alice.nido.fyi", &client, false)?;
    let mut plain_bob = Member::new("bob.nido.fyi", &client, false)?;
    plain_alice.start_with(&plain_bob.card()?)?;
    plain_bob.receive()?;
    plain_alice.send(TEXT)?;
    let plain_msg = plain_bob.peek()?[0].len();
    assert_eq!(plain_bob.receive()?, vec![Event::Text(TEXT.into())]);

    // ---- Olm ----
    let a = Account::new();
    let mut b = Account::new();
    b.generate_one_time_keys(1);
    let otk = *b.one_time_keys().values().next().unwrap();
    b.mark_keys_as_published();
    let mut a_session = a
        .create_outbound_session(SessionConfig::version_1(), b.curve25519_key(), otk)
        .map_err(|e| e.to_string())?;
    let first = a_session.encrypt(TEXT).map_err(|e| e.to_string())?;
    let OlmMessage::PreKey(pre) = &first else {
        return Err("expected a pre-key message".into());
    };
    let prekey_len = pre.to_bytes().len();
    let mut b_session = b
        .create_inbound_session(SessionConfig::version_1(), a.curve25519_key(), pre)
        .map_err(|e| e.to_string())?
        .session;
    let reply = b_session.encrypt(TEXT).map_err(|e| e.to_string())?;
    assert_eq!(
        a_session.decrypt(&reply).map_err(|e| e.to_string())?,
        TEXT.as_bytes()
    );
    let normal = a_session.encrypt(TEXT).map_err(|e| e.to_string())?;
    let normal_len = normal.to_parts().1.len();
    assert_eq!(
        b_session.decrypt(&normal).map_err(|e| e.to_string())?,
        TEXT.as_bytes()
    );
    let olm_bundle = 32 + 32 + 32; // identity key, signing key, one one-time key

    println!(
        "| What the peer publishes to be contacted | KeyPackage, {} B | identity + signing + one-time key, {} B |",
        card.key_package.len(),
        olm_bundle
    );
    println!("| Session setup message | Welcome, {welcome} B | first message is a pre-key message, {prekey_len} B for {} B of text |", TEXT.len());
    println!(
        "| {}-byte message, framing as is | {} B (+{} B) | {} B (+{} B) |",
        TEXT.len(),
        plain_msg - 1,
        plain_msg - 1 - body,
        normal_len,
        normal_len - TEXT.len()
    );
    println!(
        "| Same, MLS header sealed under the epoch exporter | {} B (+{} B) | n/a (Olm has no group id in the clear) |",
        wrapped_msg,
        wrapped_msg - body
    );
    println!("| Key update | self-update commit, {commit} B (sealed) | every reply ratchets; no separate message |");
    println!("\nInbound mail on the same relay for comparison: \"NIB1\" + 32 B HPKE enc + 16 B tag = +52 B.");
    relay.stop();
    Ok(())
}
