//! Size, CPU instructions and memory of verifying in the Soroban host, per
//! FRI preset and trace length.
//! Run after building the wasm: cargo run --release -p r15-harness --bin measure

use r15_harness::{call_wasm, mainnet, prove_fib, verify_native, wasm, HashKind};
use r15_stark_verifier::stark::{conjectured_bits, Level};

fn main() {
    let w = wasm();
    let lim = mainnet();
    // Transaction size cap (tx_max_size_bytes) as read from network
    // settings; the SDK snapshot does not carry it.
    const TX_MAX_SIZE: usize = 132_096;
    println!(
        "contract wasm: {} bytes (limit {} bytes: {})",
        w.len(),
        lim.max_contract_code_entry_size_bytes,
        if w.len() as u32 <= lim.max_contract_code_entry_size_bytes {
            "fits"
        } else {
            "TOO BIG"
        }
    );
    let m0 = call_wasm(&w, HashKind::Sha256, &[], 3, 0, 1, 0);
    println!(
        "upload + instantiate: {} CPU insns, {:.1} MiB",
        m0.upload_cpu_instructions,
        m0.upload_memory_bytes as f64 / 1048576.0
    );
    println!(
        "limits: {} CPU insns, {:.0} MiB memory, {} B transaction",
        lim.instructions,
        lim.mem_bytes as f64 / 1048576.0,
        TX_MAX_SIZE
    );
    println!("| hash | FRI preset | rows | proof | prove (native) | verify (native) | Soroban CPU insns | Soroban memory | accepted | fits one tx |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|---|---|");
    let mut last_budget = String::new();
    let kinds: Vec<HashKind> = match std::env::var("R15_HASH").as_deref() {
        Ok("poseidon2") => vec![HashKind::Poseidon2],
        Ok("sha256") => vec![HashKind::Sha256],
        _ => vec![HashKind::Poseidon2, HashKind::Sha256],
    };
    for kind in kinds {
        for (lvl, level) in [
            (1u32, Level::B100Blowup2),
            (3, Level::B100Blowup8),
            (4, Level::B100Blowup16),
        ] {
            for log_n in [6usize, 10, 14, 18] {
                let p = prove_fib(kind, level, 0, 1, log_n);
                let t = std::time::Instant::now();
                let ok = verify_native(kind, level, &p.bytes, 0, 1, p.x);
                let native = t.elapsed().as_secs_f64() * 1e3;
                assert!(ok);
                let m = call_wasm(&w, kind, &p.bytes, lvl, 0, 1, p.x);
                let fits = m.cpu_instructions <= lim.instructions as u64
                    && m.memory_bytes <= lim.mem_bytes as u64
                    && p.bytes.len() < TX_MAX_SIZE;
                println!(
                "| {kind:?} | {:?} ({} bits) | 2^{log_n} | {:.1} KiB | {:.0} ms | {:.1} ms | {} | {:.1} MiB | {:?} | {} |",
                level,
                conjectured_bits(level),
                p.bytes.len() as f64 / 1024.0,
                p.prove_ms,
                native,
                m.cpu_instructions,
                m.memory_bytes as f64 / (1024.0 * 1024.0),
                m.accepted,
                if fits { "yes" } else { "no" }
            );
                last_budget = m.budget;
            }
        }
    }
    println!("\nBudget breakdown for the last call:\n{last_budget}");
}
