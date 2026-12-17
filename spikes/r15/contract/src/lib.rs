//! Soroban contract that verifies a Plonky3 STARK proof in one call.

#![no_std]
extern crate alloc;

pub mod stark;

use alloc::vec::Vec;
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::CryptographicHasher;
use soroban_sdk::{contract, contractimpl, Bytes, Env};

/// SHA-256 computed by the Soroban host (one metered host call per hash)
/// rather than in wasm.
#[derive(Clone, Copy, Default)]
pub struct HostSha256;

impl CryptographicHasher<u8, [u8; 32]> for HostSha256 {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let buf: Vec<u8> = input.into_iter().collect();
        let env = Env::default();
        env.crypto()
            .sha256(&Bytes::from_slice(&env, &buf))
            .to_array()
    }
}

fn public_values(a: u32, b: u32, x: u32) -> [stark::Val; 3] {
    [
        stark::Val::from_u32(a),
        stark::Val::from_u32(b),
        stark::Val::from_u32(x),
    ]
}

#[contract]
pub struct StarkVerifier;

#[contractimpl]
impl StarkVerifier {
    /// Verify a postcard-encoded Poseidon2 proof that the Fibonacci sequence
    /// starting (a, b) reaches x on its last row, at FRI preset `level`.
    #[cfg(feature = "poseidon2")]
    pub fn verify_fib(_env: Env, proof: Bytes, level: u32, a: u32, b: u32, x: u32) -> bool {
        let Some(level) = stark::Level::from_u32(level) else {
            return false;
        };
        let Ok(proof) = postcard::from_bytes::<stark::Proof>(&proof.to_alloc_vec()) else {
            return false;
        };
        let pis = public_values(a, b, x);
        p3_uni_stark::verify(&stark::config(level), &stark::FibonacciAir, &proof, &pis).is_ok()
    }

    /// The same statement, for a proof committed with SHA-256. Verifies in
    /// the Soroban host's SHA-256; the field arithmetic runs in wasm.
    pub fn verify_fib_sha(_env: Env, proof: Bytes, level: u32, a: u32, b: u32, x: u32) -> bool {
        let Some(level) = stark::Level::from_u32(level) else {
            return false;
        };
        let Ok(proof) = postcard::from_bytes::<stark::ShaProof<HostSha256>>(&proof.to_alloc_vec())
        else {
            return false;
        };
        let pis = public_values(a, b, x);
        let config = stark::sha_config(level, HostSha256);
        p3_uni_stark::verify(&config, &stark::FibonacciAir, &proof, &pis).is_ok()
    }

    /// As [`Self::verify_fib_sha`], for a trace of `lanes` Fibonacci column
    /// pairs (width `2 * lanes`, at most 512 lanes).
    #[cfg(feature = "width-probe")]
    pub fn verify_wide_sha(
        _env: Env,
        proof: Bytes,
        level: u32,
        lanes: u32,
        a: u32,
        b: u32,
        x: u32,
    ) -> bool {
        let (Some(level), 1..=512) = (stark::Level::from_u32(level), lanes) else {
            return false;
        };
        let Ok(proof) = postcard::from_bytes::<stark::ShaProof<HostSha256>>(&proof.to_alloc_vec())
        else {
            return false;
        };
        let air = stark::WideFibAir {
            lanes: lanes as usize,
        };
        let pis = public_values(a, b, x);
        let config = stark::sha_config(level, HostSha256);
        p3_uni_stark::verify(&config, &air, &proof, &pis).is_ok()
    }
}
