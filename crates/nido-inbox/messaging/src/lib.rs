//! One-to-one Nido messaging over the inbox relay's mailboxes.
//!
//! Bob makes a single-use [`card::ContactCard`]: his identity key, a one-time
//! key, the relay, an intro mailbox with its write token, and a key for that
//! mailbox. Alice imports it, opens a session and posts a hello to the intro
//! mailbox carrying a fresh mailbox for each direction. From then on each
//! side writes only to the other's mailbox; Bob drops the intro mailbox once
//! the hello arrives. Cutting someone off deletes the mailbox they write to.
//!
//! Every cryptographic step goes through [`crypto::SessionCrypto`]; the
//! implementation here is [`olm::OlmCrypto`] over vodozemac;
//! [`pq::HybridCrypto`] adds a post-quantum (X-Wing) handshake secret on top
//! of it. Whatever the relay
//! stores is sealed a second time under a per-mailbox key, so the relay sees
//! no identity keys or ratchet headers: only `(mailbox id, blob, time)`.
//!
//! [`messenger::Messenger`] keeps the account, sessions and contacts in one
//! file sealed under a 32-byte key (derived from the root key by the CLI,
//! kept by the app on phones) and writes it after every change, so sessions
//! survive restarts.

pub mod blob;
pub mod card;
pub mod chat;
pub mod crypto;
mod error;
pub mod invite;
pub mod link;
pub mod messenger;
pub mod olm;
mod payload;
pub mod pq;
mod store;

pub use chat::{Attachment, ChatMessage, Reaction, ReceiptKind, Update};
pub use error::{Error, Result};
pub use link::History;
pub use messenger::{ContactInfo, DeviceInfo, Messenger, Sent};
