//! Randomness. Every function that needs randomness takes a
//! [`CryptoRng`]; this module says where one comes from.
//!
//! Natively, [`os_rng`] seeds a ChaCha20 generator from the operating system.
//! In the gateway's WebAssembly build there is no operating system to ask, so
//! the Worker passes 32 bytes from `crypto.getRandomValues` and
//! [`rng_from_seed`] expands them.

pub use rand_core::CryptoRng;

use rand::rngs::ChaCha20Rng;
use rand::SeedableRng;

/// A ChaCha20 generator seeded with 256 bits.
pub type SeededRng = ChaCha20Rng;

/// A generator seeded with `seed`, which must come from a CSPRNG.
pub fn rng_from_seed(seed: [u8; 32]) -> SeededRng {
    ChaCha20Rng::from_seed(seed)
}

/// A generator seeded from the operating system.
#[cfg(feature = "os-rng")]
pub fn os_rng() -> crate::Result<SeededRng> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| crate::Error::Randomness)?;
    Ok(rng_from_seed(seed))
}

pub(crate) fn random_array<const N: usize>(rng: &mut impl CryptoRng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}
