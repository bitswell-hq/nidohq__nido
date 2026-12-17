//! Prove time, proof size, verify time and security for the name-age
//! statement at several registry sizes.
//! Run: cargo run --release --bin measure   (set RAYON_NUM_THREADS=1 for one core)

use std::time::Instant;

use spike_r7_stark_name_age::{
    prove, tag, verify_with_security, word, Holding, Registry, Statement,
};

fn peak_rss_mib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024)
}

fn main() {
    const DAY: u32 = 86_400;
    let now = 1_797_480_000u32;
    let cutoff = now - 365 * DAY;
    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "all".into());
    println!("threads: {threads}");
    println!("| depth (names) | build tree | prove (median of 5) | proof | verify (median of 20) | security |");
    println!("|---|---:|---:|---:|---:|---:|");
    for depth in [10u8, 16, 20] {
        let h = Holding {
            secret: word([0xdead, 0xbeef, 42, 7]),
            name: word([0x77696c6c, 0x656d, 0, 0]),
            registered_at: cutoff - 30 * DAY,
            index: (1u64 << depth) - 3,
        };
        let t0 = Instant::now();
        let reg = Registry::build(depth, std::slice::from_ref(&h));
        let build = t0.elapsed();
        let st = Statement {
            scope: word([1, 0, 0, 0]),
            root: reg.root(),
            cutoff,
            depth,
        };
        let mut times = Vec::new();
        let mut proof = None;
        for _ in 0..5 {
            let t = Instant::now();
            let (_, p) = prove(&st, &reg, &h).expect("prove");
            times.push(t.elapsed().as_secs_f64() * 1e3);
            proof = Some(p);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let proof = proof.unwrap();
        let size = proof.to_bytes().len();
        let tg = tag(h.secret, st.scope);
        let mut vt = Vec::new();
        let mut sec = 0;
        for _ in 0..20 {
            let t = Instant::now();
            sec = verify_with_security(&st, tg, &proof).expect("verifies");
            vt.push(t.elapsed().as_secs_f64() * 1e3);
        }
        vt.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "| {depth} (2^{depth}) | {:.2} s | {:.0} ms | {:.1} KiB | {:.1} ms | {sec} bits |",
            build.as_secs_f64(),
            times[2],
            size as f64 / 1024.0,
            vt[10]
        );
    }
    if let Some(m) = peak_rss_mib() {
        println!("peak RSS (incl. tree building): {m} MiB");
    }
}
