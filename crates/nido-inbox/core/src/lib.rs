//! The core of Nido's encrypted alias inbox.
//!
//! Mail sent to a random alias such as `quiet-otter-42@mail.nido.fyi` is
//! sealed to that alias's public key the moment the gateway receives it, and
//! stored on a relay that only ever holds ciphertext. Every key hangs off one
//! random root key, which the user's passkey (through its PRF secret) unlocks
//! and a recovery key can also unlock.
//!
//! Each role sits behind its own trait, so a stand-in can replace the real
//! thing without touching the rest:
//!
//! | Role | Trait | Implementations here |
//! |------|-------|----------------------|
//! | Root-key custody | [`keys::RootKeyCustody`] | [`keys::AeadCustody`] |
//! | Passkey PRF | [`keys::PrfSource`] | [`keys::TestPrf`] (`test-stand-ins`) |
//! | Sealing inbound mail | [`seal::MailSealer`] | [`seal::HpkeSealer`] |
//! | Mailbox client | [`mailbox::MailboxClient`] | [`mailbox::LocalMailbox`] |
//! | Relay storage | [`relay::RelayStore`] | [`relay::MemoryRelayStore`] |
//! | Alias routing | [`alias::RouteTable`] | [`alias::MemoryRouteTable`] |
//! | Grant checks | [`grant::GrantChecker`] | [`grant::MockGrantChecker`] (`test-stand-ins`) |
//!
//! `spec/SECURITY-SEAMS.md` at the repository root lists every place this
//! crate's own glue touches cryptography.

#[cfg(all(feature = "test-stand-ins", not(debug_assertions)))]
compile_error!(
    "the `test-stand-ins` feature replaces the passkey with a labelled test key and \
     must never be enabled in a release build"
);

pub mod alias;
pub mod derive;
mod error;
pub mod gateway;
pub mod grant;
mod hexser;
pub mod keys;
pub mod mailbox;
pub mod name;
pub mod relay;
pub mod rng;
pub mod seal;
pub mod state;

pub use error::{Error, Result};

/// Domain-separation prefix for every label this crate feeds to a KDF, an
/// AEAD or HPKE. Bumping it invalidates every derived key.
pub const PROTOCOL_LABEL: &str = "nido-inbox/v1";

/// The default shared mail domain for aliases and name addresses.
pub const DEFAULT_MAIL_DOMAIN: &str = "mail.nido.fyi";
