//! Sizes and timings for blind flag counting.
//! cargo run --release --bin measure   (RAYON_NUM_THREADS=1 for one core)

use std::time::Instant;

use r8_blind_count::{encrypt_flag, encrypt_flags, RecipientKeys, Relay};

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn kib(n: usize) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MiB", n as f64 / 1048576.0)
    } else {
        format!("{:.1} KiB", n as f64 / 1024.0)
    }
}

fn main() {
    println!(
        "threads: {}",
        std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "all".into())
    );
    let t = Instant::now();
    let keys = RecipientKeys::generate();
    println!("client key generation: {:.0} ms", ms(t));
    let t = Instant::now();
    let published = keys.publish();
    println!("public + compressed server key generation: {:.0} ms", ms(t));
    println!("client key: {}", kib(keys.client_key_bytes().len()));
    println!(
        "compact public key: {}",
        kib(published.compact_public_key.len())
    );
    println!(
        "compressed server key (relay upload): {}",
        kib(published.compressed_server_key.len())
    );

    let t = Instant::now();
    let relay = Relay::new(&published.compressed_server_key).unwrap();
    println!("relay: decompress server key: {:.0} ms", ms(t));
    relay.activate();

    let t = Instant::now();
    let one = encrypt_flag(&published.compact_public_key, true).unwrap();
    println!(
        "sender: encrypt one flag: {:.1} ms, {}",
        ms(t),
        kib(one.len())
    );
    let packed = encrypt_flags(&published.compact_public_key, &[true; 64]).unwrap();
    println!(
        "sender: 64 flags packed: {} ({} B per flag)",
        kib(packed.len()),
        packed.len() / 64
    );

    println!("| messages | flagged | relay expand | relay sum | relay per message | encrypted count | decrypt | correct |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---|");
    for n in [16usize, 64, 256] {
        let flags: Vec<bool> = (0..n).map(|i| i % 3 == 0).collect();
        let mail: Vec<Vec<u8>> = flags
            .iter()
            .map(|&f| encrypt_flag(&published.compact_public_key, f).unwrap())
            .collect();
        let t = Instant::now();
        let expanded = relay.expand(&mail).unwrap();
        let expand_ms = ms(t);
        let t = Instant::now();
        let count = relay.count(&expanded);
        let sum_ms = ms(t);
        let t = Instant::now();
        let got = keys.decrypt_count(&count).unwrap();
        let dec_ms = ms(t);
        let want = flags.iter().filter(|&&f| f).count() as u16;
        println!(
            "| {n} | {want} | {expand_ms:.0} ms | {sum_ms:.0} ms | {:.1} ms | {} | {dec_ms:.2} ms | {} |",
            (expand_ms + sum_ms) / n as f64,
            kib(count.len()),
            got == want
        );
    }

    // Mail arriving one at a time: one encrypted addition per message.
    let flags: Vec<bool> = (0..16).map(|i| i % 2 == 0).collect();
    let mail: Vec<Vec<u8>> = flags
        .iter()
        .map(|&f| encrypt_flag(&published.compact_public_key, f).unwrap())
        .collect();
    let expanded = relay.expand(&mail).unwrap();
    let mut running = relay.zero();
    let t = Instant::now();
    for f in &expanded {
        running = relay.add_to_count(&running, f).unwrap();
    }
    println!(
        "running count: {:.0} ms per arriving message (cast + add + reserialise), result {}",
        ms(t) / 16.0,
        keys.decrypt_count(&running).unwrap()
    );
}
