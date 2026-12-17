//! The STARK: a two-column Fibonacci AIR over BabyBear, committed with
//! Merkle trees and checked with FRI. Hash-only: no elliptic curves, no
//! pairing, no SNARK wrapper. Shared by the contract (verify) and the
//! harness (prove).
//!
//! Two hash choices for the same AIR and FRI presets:
//! - Poseidon2 over BabyBear (Plonky3's default; runs as wasm in a contract).
//! - SHA-256, generic over the byte hasher, so the prover uses `p3-sha256`
//!   and the contract uses the Soroban host's metered SHA-256. Both are
//!   plain SHA-256, so they agree on every digest.

use alloc::vec::Vec;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear, Poseidon2BabyBear};
use p3_challenger::{DuplexChallenger, HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{extension::BinomialExtensionField, Field};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher,
    TruncatedPermutation,
};
use p3_uni_stark::StarkConfig;

pub type Val = BabyBear;
type Perm = Poseidon2BabyBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, Hash, Compress, 2, 8>;
type Challenge = BinomialExtensionField<Val, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
type Dft = Radix2DitParallel<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type Proof = p3_uni_stark::Proof<Config>;

/// A SHA-256 configuration over byte hasher `H`.
pub type ShaValMmcs<H> =
    MerkleTreeMmcs<Val, u8, SerializingHasher<H>, CompressionFunctionFromHasher<H, 2, 32>, 2, 32>;
pub type ShaPcs<H> =
    TwoAdicFriPcs<Val, Dft, ShaValMmcs<H>, ExtensionMmcs<Val, Challenge, ShaValMmcs<H>>>;
pub type ShaChallenger<H> = SerializingChallenger32<Val, HashChallenger<u8, H, 32>>;
pub type ShaConfig<H> = StarkConfig<ShaPcs<H>, Challenge, ShaChallenger<H>>;
pub type ShaProof<H> = p3_uni_stark::Proof<ShaConfig<H>>;

/// The bound a byte hasher needs to back [`ShaConfig`].
pub trait ByteHash: CryptographicHasher<u8, [u8; 32]> + Copy + Send + Sync {}
impl<H: CryptographicHasher<u8, [u8; 32]> + Copy + Send + Sync> ByteHash for H {}

/// FRI security presets. Conjectured soundness in Plonky3's model is
/// `log_blowup * num_queries + query_pow_bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// 2x blowup, 84 queries, 16 PoW bits: 100 bits conjectured.
    B100Blowup2,
    /// 8x blowup, 28 queries, 16 PoW bits: 100 bits conjectured, smaller proof.
    B100Blowup8,
    /// 16x blowup, 21 queries, 16 PoW bits: 100 bits conjectured.
    B100Blowup16,
}

impl Level {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Level::B100Blowup2),
            3 => Some(Level::B100Blowup8),
            4 => Some(Level::B100Blowup16),
            _ => None,
        }
    }
    fn params(self) -> (usize, usize, usize) {
        match self {
            Level::B100Blowup2 => (1, 84, 16),
            Level::B100Blowup8 => (3, 28, 16),
            Level::B100Blowup16 => (4, 21, 16),
        }
    }
}

fn fri<M>(level: Level, mmcs: M) -> FriParameters<M> {
    let (log_blowup, num_queries, query_pow_bits) = level.params();
    FriParameters {
        log_blowup,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: query_pow_bits,
        mmcs,
    }
}

/// Poseidon2 configuration.
pub fn config(level: Level) -> Config {
    let perm = default_babybear_poseidon2_16();
    let hash = Hash::new(perm.clone());
    let compress = Compress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri(level, challenge_mmcs));
    Config::new(pcs, Challenger::new(perm))
}

/// SHA-256 configuration over byte hasher `h`.
pub fn sha_config<H: ByteHash>(level: Level, h: H) -> ShaConfig<H> {
    let val_mmcs = ShaValMmcs::new(
        SerializingHasher::new(h),
        CompressionFunctionFromHasher::new(h),
        0,
    );
    let challenge_mmcs = ExtensionMmcs::new(val_mmcs.clone());
    let pcs = TwoAdicFriPcs::new(Dft::default(), val_mmcs, fri(level, challenge_mmcs));
    StarkConfig::new(pcs, SerializingChallenger32::from_hasher(Vec::new(), h))
}

pub fn conjectured_bits(level: Level) -> usize {
    let (b, q, p) = level.params();
    b * q + p
}

/// Fibonacci: row i is (F_i, F_{i+1}); public values (a, b, x) are the first
/// two terms and the last right-hand term.
pub struct FibonacciAir;

impl<F> BaseAir<F> for FibonacciAir {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        3
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }
}

impl<AB: AirBuilder> Air<AB> for FibonacciAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let (a, b, x) = (pis[0], pis[1], pis[2]);
        let local = main.current_slice();
        let next = main.next_slice();
        let (l0, l1) = (local[0], local[1]);
        let (n0, n1) = (next[0], next[1]);

        let mut first = builder.when_first_row();
        first.assert_eq(l0, a);
        first.assert_eq(l1, b);

        let mut t = builder.when_transition();
        t.assert_eq(l1, n0);
        t.assert_eq(l0 + l1, n1);

        builder.when_last_row().assert_eq(l1, x);
    }
}

/// `lanes` independent Fibonacci column pairs: the same degree-2
/// constraints as [`FibonacciAir`], at width `2 * lanes`. Lane 0 carries
/// the public values; the others exist to measure how verification cost
/// grows with trace width.
pub struct WideFibAir {
    pub lanes: usize,
}

impl<F> BaseAir<F> for WideFibAir {
    fn width(&self) -> usize {
        2 * self.lanes
    }
    fn num_public_values(&self) -> usize {
        3
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }
}

impl<AB: AirBuilder> Air<AB> for WideFibAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let (a, b, x) = (pis[0], pis[1], pis[2]);
        let local = main.current_slice();
        let next = main.next_slice();

        let mut first = builder.when_first_row();
        first.assert_eq(local[0], a);
        first.assert_eq(local[1], b);
        builder.when_last_row().assert_eq(local[1], x);

        let mut t = builder.when_transition();
        for l in 0..self.lanes {
            let (l0, l1) = (local[2 * l], local[2 * l + 1]);
            let (n0, n1) = (next[2 * l], next[2 * l + 1]);
            t.assert_eq(l1, n0);
            t.assert_eq(l0 + l1, n1);
        }
    }
}
