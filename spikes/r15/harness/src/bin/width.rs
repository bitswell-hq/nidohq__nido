//! How verification cost grows with trace width (SHA-256 commitments).
//! Run after build-wasm.sh: cargo run --release -p r15-harness --bin width

use r15_harness::{call_wide, mainnet, prove_wide, wasm};
use r15_stark_verifier::stark::Level;

fn main() {
    let w = wasm();
    let lim = mainnet();
    println!("| FRI preset | width | rows | proof | prove (native) | Soroban CPU insns | Soroban memory | accepted | within limits |");
    println!("|---|---:|---:|---:|---:|---:|---:|---|---|");
    for (lvl, level) in [(3u32, Level::B100Blowup8), (4, Level::B100Blowup16)] {
        for log_n in [10usize, 12] {
            for lanes in [1usize, 8, 32, 128] {
                let p = prove_wide(level, lanes, 0, 1, log_n);
                let m = call_wide(&w, &p.bytes, lvl, lanes as u32, 0, 1, p.x);
                let fits = m.cpu_instructions <= lim.instructions as u64
                    && m.memory_bytes <= lim.mem_bytes as u64
                    && p.bytes.len() < 132_096;
                println!(
                    "| {level:?} | {} | 2^{log_n} | {:.1} KiB | {:.0} ms | {} | {:.1} MiB | {:?} | {} |",
                    2 * lanes,
                    p.bytes.len() as f64 / 1024.0,
                    p.prove_ms,
                    m.cpu_instructions,
                    m.memory_bytes as f64 / 1048576.0,
                    m.accepted,
                    if fits { "yes" } else { "no" }
                );
            }
        }
    }
}
