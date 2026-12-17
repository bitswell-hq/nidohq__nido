//! The inbox relay over HTTP.
//!
//! [`server`] holds sealed mail for mailboxes; [`client`] speaks the same
//! protocol to it or to the gateway Worker, which implements it too. The wire
//! format is in `spec/inbox-relay.md` and in [`protocol`].

pub mod client;
pub mod grants;
pub mod oblivious;
pub mod protocol;
pub mod server;
