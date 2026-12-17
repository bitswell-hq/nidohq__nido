//! HTTP clients: [`HttpMailbox`] for mailbox operations against any relay
//! (this crate's server or the gateway Worker), and [`GatewayAdmin`] for the
//! gateway's alias and replay endpoints.

use std::time::Duration;

use nido_inbox_core::mailbox::{MailboxClient, MailboxId, StoredMessage, Token, TokenHash};
use nido_inbox_core::{Error, Result};
use serde::de::DeserializeOwned;

use crate::protocol::*;

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn read<T: DeserializeOwned>(resp: ureq::http::Response<ureq::Body>) -> Result<T> {
    let status = resp.status().as_u16();
    let text = resp
        .into_body()
        .read_to_string()
        .map_err(|e| Error::Transport(e.to_string()))?;
    match status {
        200..=299 => serde_json::from_str(&text)
            .map_err(|e| Error::Transport(format!("bad response ({e}): {text}"))),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        409 => Err(Error::Conflict),
        410 if text.contains("expired") => Err(Error::Expired),
        410 => Err(Error::UsedUp),
        _ => {
            let msg = serde_json::from_str::<ErrorBody>(&text)
                .map(|b| b.error)
                .unwrap_or(text);
            Err(Error::Transport(format!("HTTP {status}: {msg}")))
        }
    }
}

fn transport(e: ureq::Error) -> Error {
    Error::Transport(e.to_string())
}

/// Mailbox operations over HTTP.
pub struct HttpMailbox {
    base: String,
    agent: ureq::Agent,
}

impl HttpMailbox {
    pub fn new(base_url: &str) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_string(),
            agent: agent(),
        }
    }

    /// Register a gated mailbox: writes need a live grant in `contract`
    /// (`C...`) rather than a write token. The relay must check grants.
    pub fn create_gated(
        &self,
        id: &MailboxId,
        read_hash: &TokenHash,
        contract: &str,
    ) -> Result<()> {
        // No standing write token: the hash of one nobody keeps.
        let unused =
            nido_inbox_core::mailbox::Token::generate(&mut nido_inbox_core::rng::os_rng()?);
        let body = CreateMailbox {
            read_token_hash: read_hash.to_hex(),
            write_token_hash: unused.hash().to_hex(),
            write_grants: Some(contract.to_string()),
        };
        let resp = self
            .agent
            .put(&self.mailbox_url(id, ""))
            .send_json(&body)
            .map_err(transport)?;
        read::<Empty>(resp).map(|_| ())
    }

    pub fn health(&self) -> Result<Health> {
        read(
            self.agent
                .get(&format!("{}/health", self.base))
                .call()
                .map_err(transport)?,
        )
    }

    /// Ask the relay to wake this device when mail lands in `id`: it will
    /// ping its push gateway with `wake_id` (32 random bytes, hex; use a
    /// different one per mailbox) and nothing else. Needs the read token.
    pub fn register_wake(&self, id: &MailboxId, read_token: &Token, wake_id: &str) -> Result<()> {
        let resp = self
            .agent
            .put(&self.mailbox_url(id, "/wake"))
            .header("Authorization", &format!("Bearer {}", read_token.to_hex()))
            .send_json(&WakeRegistration {
                wake_id: wake_id.to_string(),
            })
            .map_err(transport)?;
        read::<Empty>(resp).map(|_| ())
    }

    /// Stop wake-ups for `id`.
    pub fn unregister_wake(&self, id: &MailboxId, read_token: &Token) -> Result<()> {
        let resp = self
            .agent
            .delete(&self.mailbox_url(id, "/wake"))
            .header("Authorization", &format!("Bearer {}", read_token.to_hex()))
            .call()
            .map_err(transport)?;
        read::<Empty>(resp).map(|_| ())
    }

    fn mailbox_url(&self, id: &MailboxId, rest: &str) -> String {
        format!("{}/v1/mailboxes/{}{rest}", self.base, id.to_hex())
    }
}

#[derive(serde::Deserialize)]
struct Empty {}

impl MailboxClient for HttpMailbox {
    fn create(&self, id: &MailboxId, read_hash: &TokenHash, write: &TokenHash) -> Result<()> {
        let body = CreateMailbox {
            read_token_hash: read_hash.to_hex(),
            write_token_hash: write.to_hex(),
            write_grants: None,
        };
        let resp = self
            .agent
            .put(&self.mailbox_url(id, ""))
            .send_json(&body)
            .map_err(transport)?;
        read::<Empty>(resp).map(|_| ())
    }

    fn put(&self, id: &MailboxId, write: &Token, blob: &[u8]) -> Result<u64> {
        let resp = self
            .agent
            .post(&self.mailbox_url(id, "/messages"))
            .header("Authorization", &format!("Bearer {}", write.to_hex()))
            .header("Content-Type", "application/octet-stream")
            .send(blob)
            .map_err(transport)?;
        read::<PutResponse>(resp).map(|r| r.seq)
    }

    fn fetch_since(&self, id: &MailboxId, token: &Token, since: u64) -> Result<Vec<StoredMessage>> {
        let resp = self
            .agent
            .get(&self.mailbox_url(id, &format!("/messages?since={since}")))
            .header("Authorization", &format!("Bearer {}", token.to_hex()))
            .call()
            .map_err(transport)?;
        read::<FetchResponse>(resp).map(|r| r.messages)
    }

    fn ack(&self, id: &MailboxId, token: &Token, up_to: u64) -> Result<usize> {
        let resp = self
            .agent
            .post(&self.mailbox_url(id, "/ack"))
            .header("Authorization", &format!("Bearer {}", token.to_hex()))
            .send_json(&AckRequest { up_to })
            .map_err(transport)?;
        read::<AckResponse>(resp).map(|r| r.deleted)
    }

    fn limit_writes(
        &self,
        id: &MailboxId,
        read_token: &Token,
        writes: Option<u32>,
        until: Option<u64>,
    ) -> Result<()> {
        let resp = self
            .agent
            .put(&self.mailbox_url(id, "/limit"))
            .header("Authorization", &format!("Bearer {}", read_token.to_hex()))
            .send_json(&WriteLimit { writes, until })
            .map_err(transport)?;
        read::<Empty>(resp).map(|_| ())
    }

    fn delete(&self, id: &MailboxId, token: &Token) -> Result<usize> {
        let resp = self
            .agent
            .delete(&self.mailbox_url(id, ""))
            .header("Authorization", &format!("Bearer {}", token.to_hex()))
            .call()
            .map_err(transport)?;
        read::<AckResponse>(resp).map(|r| r.deleted)
    }
}

/// The gateway's admin endpoints: create and revoke aliases, replay a raw
/// message through the email path.
pub struct GatewayAdmin {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl GatewayAdmin {
    pub fn new(base_url: &str, admin_token: &str) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_string(),
            token: admin_token.trim().to_string(),
            agent: agent(),
        }
    }

    fn auth(&self) -> String {
        format!("Bearer {}", self.token)
    }

    pub fn create_alias(&self, req: &CreateAlias) -> Result<CreateAliasResponse> {
        read(
            self.agent
                .post(&format!("{}/v1/aliases", self.base))
                .header("Authorization", &self.auth())
                .send_json(req)
                .map_err(transport)?,
        )
    }

    pub fn revoke_alias(&self, local: &str) -> Result<()> {
        let resp = self
            .agent
            .delete(&format!("{}/v1/aliases/{local}", self.base))
            .header("Authorization", &self.auth())
            .call()
            .map_err(transport)?;
        read::<serde_json::Value>(resp).map(|_| ())
    }

    pub fn deliver(&self, to: &str, raw: &[u8]) -> Result<DeliverResponse> {
        let to: String = to
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect();
        read(
            self.agent
                .post(&format!("{}/v1/deliver?to={to}", self.base))
                .header("Authorization", &self.auth())
                .header("Content-Type", "message/rfc822")
                .send(raw)
                .map_err(transport)?,
        )
    }
}
