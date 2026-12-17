//! Size and speed of the classical (Olm) and hybrid (Olm + X-Wing) sessions.
//! cargo run --release -p nido-inbox-messaging --example session_costs

use std::sync::Arc;
use std::time::Instant;

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::crypto::SessionCrypto;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::olm::OlmCrypto;
use nido_inbox_messaging::pq::HybridCrypto;
use nido_inbox_messaging::Messenger;

/// At most `pq::MAX_PENDING` cards can be outstanding at once.
const RUNS: u32 = 100;
const TEXT: &[u8] = &[b'x'; 100];

fn us(t: Instant, n: u32) -> f64 {
    t.elapsed().as_secs_f64() * 1e6 / n as f64
}

fn card_chars<C: SessionCrypto>() -> usize {
    let dir = tempfile::tempdir().unwrap();
    let relay: Relay = Arc::new(LocalMailbox::new(MemoryRelayStore::new(), || 1_800_000_000));
    let mut m = Messenger::<C>::open(
        &dir.path().join("m"),
        [7; 32],
        "https://relay.example",
        relay,
    )
    .unwrap();
    m.create_card().unwrap().to_text().len()
}

fn measure<C: SessionCrypto>(name: &str) {
    // Sizes, from one session.
    let mut a = C::generate().unwrap();
    let mut b = C::generate().unwrap();
    let otk = b.new_one_time_key();
    a.open_outbound("b", &b.identity_key(), &otk).unwrap();
    let first = a.encrypt("b", TEXT).unwrap();
    b.accept_inbound("a", &first).unwrap();
    let reply = b.encrypt("a", TEXT).unwrap();
    a.decrypt("b", &reply).unwrap();
    let next = a.encrypt("b", TEXT).unwrap();
    b.decrypt("a", &next).unwrap();
    let pickle = a.pickle().unwrap().len();

    // Timings, averaged.
    let t = Instant::now();
    let mut keys = Vec::new();
    for _ in 0..RUNS {
        keys.push(b.new_one_time_key());
    }
    let otk_us = us(t, RUNS);
    let mut senders: Vec<C> = (0..RUNS).map(|_| C::generate().unwrap()).collect();
    let t = Instant::now();
    for (s, k) in senders.iter_mut().zip(&keys) {
        s.open_outbound("b", &b.identity_key(), k).unwrap();
    }
    let open_us = us(t, RUNS);
    let t = Instant::now();
    let firsts: Vec<Vec<u8>> = senders
        .iter_mut()
        .map(|s| s.encrypt("b", TEXT).unwrap())
        .collect();
    let first_us = us(t, RUNS);
    let t = Instant::now();
    for (i, f) in firsts.iter().enumerate() {
        b.accept_inbound(&format!("s{i}"), f).unwrap();
    }
    let accept_us = us(t, RUNS);
    let t = Instant::now();
    let msgs: Vec<Vec<u8>> = (0..RUNS).map(|_| b.encrypt("a", TEXT).unwrap()).collect();
    let enc_us = us(t, RUNS);
    let t = Instant::now();
    for m in &msgs {
        a.decrypt("b", m).unwrap();
    }
    let dec_us = us(t, RUNS);

    println!("## {name}");
    println!("identity key: {} B", b.identity_key().len());
    println!("one-time key: {} B", otk.len());
    println!("card text: {} chars", card_chars::<C>());
    println!("opening message (100 B text): {} B", first.len());
    println!("normal message (100 B text): {} B", next.len());
    println!("state with one session: {pickle} B");
    println!("new one-time key: {otk_us:.1} us");
    println!("open outbound: {open_us:.1} us");
    println!("encrypt opening message: {first_us:.1} us");
    println!("accept inbound: {accept_us:.1} us");
    println!("encrypt (ratchet step): {enc_us:.1} us");
    println!("decrypt (ratchet step): {dec_us:.1} us");
}

fn main() {
    measure::<OlmCrypto>("classical (Olm)");
    measure::<HybridCrypto>("hybrid (Olm + X-Wing)");
}
