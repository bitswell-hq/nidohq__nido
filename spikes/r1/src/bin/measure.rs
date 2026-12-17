//! Size and speed of sealing and opening, classical vs hybrid.
//! Run: cargo run --release --bin measure

use std::time::{Duration, Instant};

use spike_r1_pq_sealing::{generate, open, seal, sizes, Classical, Hybrid, Suite};

fn per_op(total: Duration, n: u32) -> f64 {
    total.as_secs_f64() * 1e6 / f64::from(n)
}

fn run<S: Suite>(mail_sizes: &[usize]) {
    let (pk, sk, enc) = sizes::<S>();
    println!("\n## {}", S::NAME);
    println!("public key {pk} B, private key {sk} B, encapsulated key {enc} B");

    let n = 2000;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(generate::<S>());
    }
    println!("keygen: {:.1} us", per_op(t.elapsed(), n));

    println!("| mail | sealed | overhead | seal (us) | open (us) |");
    println!("|---:|---:|---:|---:|---:|");
    let k = generate::<S>();
    for &len in mail_sizes {
        let mail = vec![0x41u8; len];
        let iters: u32 = if len >= 1 << 20 { 50 } else { 1000 };
        let t = Instant::now();
        let mut sealed = None;
        for _ in 0..iters {
            sealed = Some(seal::<S>(&k.public, b"alias", &mail).unwrap());
        }
        let seal_us = per_op(t.elapsed(), iters);
        let sealed = sealed.unwrap();
        let t = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(open::<S>(&k.private, b"alias", &sealed).unwrap());
        }
        let open_us = per_op(t.elapsed(), iters);
        println!(
            "| {} | {} | {} | {:.1} | {:.1} |",
            len,
            sealed.len(),
            sealed.len() - len,
            seal_us,
            open_us
        );
    }
}

fn main() {
    let mail_sizes = [1024, 16 * 1024, 256 * 1024, 4 << 20];
    run::<Classical>(&mail_sizes);
    run::<Hybrid>(&mail_sizes);
}
