//! JSON bodies of the relay and gateway HTTP API. Byte strings are hex except
//! message blobs, which are base64.

use nido_inbox_core::mailbox::StoredMessage;
use serde::{Deserialize, Serialize};

/// `PUT /v1/mailboxes/{id}`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateMailbox {
    pub read_token_hash: String,
    pub write_token_hash: String,
    /// A gated mailbox: writes need a live grant in this contract (`C...`)
    /// instead of the write token. Relays that check grants only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_grants: Option<String>,
}

/// `PUT /v1/mailboxes/{id}/limit` (read token): at most `writes` more puts,
/// none at or after `until` (unix seconds). Past either, a put gets 410.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WriteLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

/// Response to `POST /v1/mailboxes/{id}/messages`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PutResponse {
    pub seq: u64,
}

/// Response to `GET /v1/mailboxes/{id}/messages?since=N`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchResponse {
    pub messages: Vec<StoredMessage>,
}

/// `POST /v1/mailboxes/{id}/ack`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AckRequest {
    pub up_to: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AckResponse {
    pub deleted: usize,
}

/// `POST /v1/aliases` (gateway only, admin credential).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateAlias {
    pub local: String,
    pub mailbox_id: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateAliasResponse {
    pub address: String,
    /// SHA-256 of the gateway's write token for this mailbox: the client
    /// registers it with the relay so the gateway can deliver.
    pub write_token_hash: String,
}

/// Response to `POST /v1/deliver?to=<address>` (gateway only, admin
/// credential): the same path the email handler takes, for replaying a
/// message without SMTP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverResponse {
    /// `delivered` or `rejected`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
}

/// `GET /health`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Health {
    pub ok: bool,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_domain: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

/// `PUT /v1/mailboxes/{id}/wake` body, and the whole body of a wake-up the
/// relay sends to the push gateway (`POST /v1/wake`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeRegistration {
    /// 32 random bytes, hex, chosen by the client per mailbox.
    pub wake_id: String,
}
