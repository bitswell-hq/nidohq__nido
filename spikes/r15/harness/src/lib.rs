//! Prover side and Soroban test host for spike R15.

use std::time::Instant;

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_sha256::Sha256;
use r15_stark_verifier::stark::{config, sha_config, FibonacciAir, Level, Proof, ShaProof, Val};
use soroban_env_host::InvocationResourceLimits;
use soroban_sdk::{
    testutils::{cost_estimate::NetworkInvocationResourceLimits, EnvTestConfig},
    Bytes, Env, IntoVal, Symbol,
};

/// Mainnet per-transaction limits as snapshotted in soroban-sdk (2026-07-10).
pub fn mainnet() -> InvocationResourceLimits {
    InvocationResourceLimits::mainnet()
}

/// Fibonacci trace of `2^log_n` rows starting (a, b), and its last term.
pub fn fib_trace(a: u32, b: u32, log_n: usize) -> (RowMajorMatrix<Val>, u32) {
    let n = 1usize << log_n;
    let mut v = Vec::with_capacity(2 * n);
    let (mut l, mut r) = (Val::from_u32(a), Val::from_u32(b));
    for _ in 0..n {
        v.push(l);
        v.push(r);
        let next = l + r;
        l = r;
        r = next;
    }
    let last = v[2 * n - 1];
    let x = {
        use p3_field::PrimeField32;
        last.as_canonical_u32()
    };
    (RowMajorMatrix::new(v, 2), x)
}

pub struct Proved {
    pub bytes: Vec<u8>,
    pub x: u32,
    pub prove_ms: f64,
}

/// Which hash commits the trace and drives Fiat-Shamir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    Poseidon2,
    Sha256,
}

impl HashKind {
    /// The contract entry point that verifies this kind.
    pub fn entry(self) -> &'static str {
        match self {
            HashKind::Poseidon2 => "verify_fib",
            HashKind::Sha256 => "verify_fib_sha",
        }
    }
}

pub fn prove_fib(kind: HashKind, level: Level, a: u32, b: u32, log_n: usize) -> Proved {
    let (trace, x) = fib_trace(a, b, log_n);
    let pis = [Val::from_u32(a), Val::from_u32(b), Val::from_u32(x)];
    let t = Instant::now();
    let bytes = match kind {
        HashKind::Poseidon2 => {
            let proof: Proof = p3_uni_stark::prove(&config(level), &FibonacciAir, trace, &pis)
                .expect("honest trace proves");
            postcard::to_allocvec(&proof)
        }
        HashKind::Sha256 => {
            let proof: ShaProof<Sha256> =
                p3_uni_stark::prove(&sha_config(level, Sha256), &FibonacciAir, trace, &pis)
                    .expect("honest trace proves");
            postcard::to_allocvec(&proof)
        }
    }
    .expect("serialise");
    Proved {
        bytes,
        x,
        prove_ms: t.elapsed().as_secs_f64() * 1e3,
    }
}

/// Native (non-wasm) verification, for comparison.
pub fn verify_native(kind: HashKind, level: Level, bytes: &[u8], a: u32, b: u32, x: u32) -> bool {
    let pis = [Val::from_u32(a), Val::from_u32(b), Val::from_u32(x)];
    match kind {
        HashKind::Poseidon2 => postcard::from_bytes::<Proof>(bytes).is_ok_and(|proof| {
            p3_uni_stark::verify(&config(level), &FibonacciAir, &proof, &pis).is_ok()
        }),
        HashKind::Sha256 => postcard::from_bytes::<ShaProof<Sha256>>(bytes).is_ok_and(|proof| {
            p3_uni_stark::verify(&sha_config(level, Sha256), &FibonacciAir, &proof, &pis).is_ok()
        }),
    }
}

/// The contract wasm: `R15_WASM` if set, else the `full` variant that
/// `build-wasm.sh` writes (both entry points, `wasm-opt -Oz`).
pub fn wasm() -> Vec<u8> {
    let path = std::env::var("R15_WASM").unwrap_or_else(|_| {
        let target = std::env::var("CARGO_TARGET_DIR")
            .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../target").into());
        format!("{target}/wasm32v1-none/full/r15_stark_verifier.wasm")
    });
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}; run build-wasm.sh first"))
}

/// What one `verify_fib` call costs in the Soroban host, running the wasm.
pub struct Metered {
    pub accepted: Result<bool, String>,
    /// Uploading and instantiating the contract (once per deploy).
    pub upload_cpu_instructions: u64,
    pub upload_memory_bytes: u64,
    pub cpu_instructions: u64,
    pub memory_bytes: u64,
    pub budget: String,
}

pub fn call_wasm(
    wasm: &[u8],
    kind: HashKind,
    proof: &[u8],
    level: u32,
    a: u32,
    b: u32,
    x: u32,
) -> Metered {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    // The test host enforces mainnet limits by default. Lift them so the
    // cost can be read even when it is over; callers compare against
    // `mainnet()`.
    env.cost_estimate().disable_resource_limits();
    env.cost_estimate().budget().reset_unlimited();
    let id = env.register(wasm, ());
    let upload_cpu_instructions = env.cost_estimate().budget().cpu_instruction_cost();
    let upload_memory_bytes = env.cost_estimate().budget().memory_bytes_cost();
    let proof = Bytes::from_slice(&env, proof);
    let args = (proof, level, a, b, x).into_val(&env);
    env.cost_estimate().budget().reset_unlimited();
    let accepted = match env.try_invoke_contract::<bool, soroban_sdk::Error>(
        &id,
        &Symbol::new(&env, kind.entry()),
        args,
    ) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{e:?}")),
        Err(e) => Err(format!("{e:?}")),
    };
    let budget = env.cost_estimate().budget();
    Metered {
        accepted,
        upload_cpu_instructions,
        upload_memory_bytes,
        cpu_instructions: budget.cpu_instruction_cost(),
        memory_bytes: budget.memory_bytes_cost(),
        budget: format!("{budget}"),
    }
}
