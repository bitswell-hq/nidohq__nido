//! Private fetch: mailbox requests through two relays, so that neither sees
//! both who is asking and which mailbox they ask about. This is Oblivious HTTP
//! (RFC 9458) with Binary HTTP (RFC 9292) messages, from the `ohttp` and
//! `bhttp` crates; nothing here implements a primitive.
//!
//! - **Relay A** (`Relay::with_oblivious_relay`) sees the client's connection
//!   and an opaque encapsulated request, which it forwards to B with none of
//!   the client's headers.
//! - **Relay B** (`Relay::with_oblivious_gateway`) opens the request and
//!   serves it exactly as if it had arrived directly. It sees the mailbox id
//!   and token, and a connection from A.
//!
//! [`ObliviousMailbox`] is the client: every [`MailboxClient`] call goes
//! through A to B. See `spec/inbox-private-fetch.md`.

use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

use bhttp::{Message, Mode, StatusCode};
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, StoredMessage, Token, TokenHash};
use nido_inbox_core::{Error, Result};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, SymmetricSuite};
use serde::de::DeserializeOwned;

use crate::protocol::*;

pub const KEYS_PATH: &str = "/v1/ohttp/keys";
pub const GATEWAY_PATH: &str = "/v1/ohttp";
pub const RELAY_PATH: &str = "/v1/ohttp-relay";
pub const RELAY_KEYS_PATH: &str = "/v1/ohttp-relay/keys";
pub const REQUEST_TYPE: &str = "message/ohttp-req";
pub const RESPONSE_TYPE: &str = "message/ohttp-res";
pub const KEYS_TYPE: &str = "application/ohttp-keys";

fn transport<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::Transport(format!("{what}: {e}"))
}

/// Relay B's side: a fresh key configuration per start.
pub(crate) struct ObliviousGateway {
    server: ohttp::Server,
    keys: Vec<u8>,
}

/// One request as relay B opened it.
pub(crate) struct InnerRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

impl ObliviousGateway {
    pub fn new() -> Result<Self> {
        ohttp::init();
        let config = KeyConfig::new(
            1,
            Kem::X25519Sha256,
            vec![
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            ],
        )
        .map_err(transport("ohttp key config"))?;
        let keys = KeyConfig::encode_list(&[&config]).map_err(transport("ohttp key config"))?;
        let server = ohttp::Server::new(config).map_err(transport("ohttp server"))?;
        Ok(Self { server, keys })
    }

    /// `application/ohttp-keys`: the key configuration list clients need.
    pub fn keys(&self) -> &[u8] {
        &self.keys
    }

    /// Open an encapsulated request. The returned sealer answers it.
    pub fn open(&self, enc: &[u8]) -> Result<(InnerRequest, ohttp::ServerResponse)> {
        let (bytes, sealer) = self
            .server
            .decapsulate(enc)
            .map_err(transport("ohttp request"))?;
        let msg = Message::read_bhttp(&mut Cursor::new(&bytes[..]))
            .map_err(transport("bhttp request"))?;
        let text = |b: Option<&[u8]>| String::from_utf8_lossy(b.unwrap_or_default()).into_owned();
        let inner = InnerRequest {
            method: text(msg.control().method()),
            path: text(msg.control().path()),
            authorization: msg
                .header()
                .get(b"authorization")
                .map(|v| String::from_utf8_lossy(v).into_owned()),
            body: msg.content().to_vec(),
        };
        Ok((inner, sealer))
    }

    /// Seal relay B's JSON answer for the client.
    pub fn seal(sealer: ohttp::ServerResponse, status: u16, json: &[u8]) -> Result<Vec<u8>> {
        let mut msg = Message::response(StatusCode::try_from(status).map_err(transport("status"))?);
        msg.put_header("content-type", "application/json");
        msg.write_content(json);
        let mut bytes = Vec::new();
        msg.write_bhttp(Mode::KnownLength, &mut bytes)
            .map_err(transport("bhttp response"))?;
        sealer
            .encapsulate(&bytes)
            .map_err(transport("ohttp response"))
    }
}

/// Relay A's side: pass `body` to relay B and return B's answer. Nothing of
/// the client's request goes along but the bytes: no headers, no address.
pub(crate) fn forward(gateway: &str, keys: bool, body: &[u8]) -> (u16, Vec<u8>, &'static str) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let sent = if keys {
        agent.get(&format!("{gateway}{KEYS_PATH}")).call()
    } else {
        agent
            .post(&format!("{gateway}{GATEWAY_PATH}"))
            .header("Content-Type", REQUEST_TYPE)
            .send(body)
    };
    match sent {
        Ok(resp) => {
            let status = resp.status().as_u16();
            match resp.into_body().read_to_vec() {
                Ok(bytes) => (status, bytes, if keys { KEYS_TYPE } else { RESPONSE_TYPE }),
                Err(_) => (
                    502,
                    b"{\"error\":\"bad gateway\"}".to_vec(),
                    "application/json",
                ),
            }
        }
        Err(_) => (
            502,
            b"{\"error\":\"bad gateway\"}".to_vec(),
            "application/json",
        ),
    }
}

/// A mailbox client whose every request goes through relay A to relay B.
///
/// It speaks plain HTTP/1.1 to relay A over its own connection per request,
/// with no headers beyond what the request needs, and remembers the local
/// address of each connection so a test can show where it was seen.
pub struct ObliviousMailbox {
    relay: String,
    keys: Vec<u8>,
    seen_from: Mutex<Vec<String>>,
}

impl ObliviousMailbox {
    /// `relay_a` is relay A's base URL (`http://host:port`); relay B's keys
    /// are fetched through it, so the client never contacts B.
    pub fn new(relay_a: &str) -> Result<Self> {
        let relay = relay_a
            .trim_end_matches('/')
            .strip_prefix("http://")
            .ok_or(Error::Malformed("relay A must be an http:// URL"))?
            .to_string();
        let mut me = Self {
            relay,
            keys: Vec::new(),
            seen_from: Mutex::new(Vec::new()),
        };
        let (status, keys) = me.http("GET", RELAY_KEYS_PATH, None, &[])?;
        if status != 200 {
            return Err(Error::Transport(format!(
                "relay A gave HTTP {status} for keys"
            )));
        }
        me.keys = keys;
        Ok(me)
    }

    /// The local addresses this client's connections came from.
    pub fn local_addresses(&self) -> Vec<String> {
        self.seen_from.lock().unwrap().clone()
    }

    fn http(
        &self,
        method: &str,
        path: &str,
        ctype: Option<&str>,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let mut s = TcpStream::connect(&self.relay).map_err(transport("connect to relay A"))?;
        s.set_read_timeout(Some(Duration::from_secs(30))).ok();
        if let Ok(a) = s.local_addr() {
            self.seen_from.lock().unwrap().push(a.to_string());
        }
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.relay
        );
        if let Some(t) = ctype {
            head.push_str(&format!("Content-Type: {t}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        s.write_all(head.as_bytes())
            .and_then(|_| s.write_all(body))
            .map_err(transport("send to relay A"))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw)
            .map_err(transport("read from relay A"))?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| Error::Transport("relay A: no header end".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::Transport("relay A: no status".into()))?;
        let mut rest = raw[split + 4..].to_vec();
        let len = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        });
        if let Some(n) = len {
            rest.truncate(n);
        }
        Ok((status, rest))
    }

    /// One mailbox request, sealed to relay B and sent through relay A.
    fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        token: Option<&Token>,
        body: Option<Vec<u8>>,
        ctype: &str,
    ) -> Result<T> {
        let mut msg = Message::request(
            method.into(),
            b"https".to_vec(),
            b"relay".to_vec(),
            path.into(),
        );
        if let Some(t) = token {
            msg.put_header("authorization", format!("Bearer {}", t.to_hex()));
        }
        if let Some(b) = body {
            msg.put_header("content-type", ctype);
            msg.write_content(b);
        }
        let mut bytes = Vec::new();
        msg.write_bhttp(Mode::KnownLength, &mut bytes)
            .map_err(transport("bhttp request"))?;
        let (enc, opener) = ClientRequest::from_encoded_config_list(&self.keys)
            .and_then(|c| c.encapsulate(&bytes))
            .map_err(transport("ohttp request"))?;
        let (status, sealed) = self.http("POST", RELAY_PATH, Some(REQUEST_TYPE), &enc)?;
        if status != 200 {
            return Err(Error::Transport(format!("relay A/B gave HTTP {status}")));
        }
        let plain = opener
            .decapsulate(&sealed)
            .map_err(transport("ohttp response"))?;
        let resp = Message::read_bhttp(&mut Cursor::new(&plain[..]))
            .map_err(transport("bhttp response"))?;
        let status = resp.control().status().map(|s| s.code()).unwrap_or(0);
        let text = String::from_utf8_lossy(resp.content()).into_owned();
        match status {
            200..=299 => serde_json::from_str(&text)
                .map_err(|e| Error::Transport(format!("bad response ({e}): {text}"))),
            401 | 403 => Err(Error::Unauthorized),
            404 => Err(Error::NotFound),
            409 => Err(Error::Conflict),
            _ => Err(Error::Transport(format!("HTTP {status}: {text}"))),
        }
    }
}

#[derive(serde::Deserialize)]
struct Empty {}

impl MailboxClient for ObliviousMailbox {
    fn create(&self, id: &MailboxId, read: &TokenHash, write: &TokenHash) -> Result<()> {
        let body = serde_json::to_vec(&CreateMailbox {
            read_token_hash: read.to_hex(),
            write_token_hash: write.to_hex(),
            write_grants: None,
        })
        .map_err(transport("encode"))?;
        let path = format!("/v1/mailboxes/{}", id.to_hex());
        self.call::<Empty>("PUT", &path, None, Some(body), "application/json")
            .map(|_| ())
    }

    fn put(&self, id: &MailboxId, write: &Token, blob: &[u8]) -> Result<u64> {
        let path = format!("/v1/mailboxes/{}/messages", id.to_hex());
        self.call::<PutResponse>(
            "POST",
            &path,
            Some(write),
            Some(blob.to_vec()),
            "application/octet-stream",
        )
        .map(|r| r.seq)
    }

    fn fetch_since(&self, id: &MailboxId, read: &Token, since: u64) -> Result<Vec<StoredMessage>> {
        let path = format!("/v1/mailboxes/{}/messages?since={since}", id.to_hex());
        self.call::<FetchResponse>("GET", &path, Some(read), None, "")
            .map(|r| r.messages)
    }

    fn ack(&self, id: &MailboxId, read: &Token, up_to: u64) -> Result<usize> {
        let body = serde_json::to_vec(&AckRequest { up_to }).map_err(transport("encode"))?;
        let path = format!("/v1/mailboxes/{}/ack", id.to_hex());
        self.call::<AckResponse>("POST", &path, Some(read), Some(body), "application/json")
            .map(|r| r.deleted)
    }

    fn delete(&self, id: &MailboxId, read: &Token) -> Result<usize> {
        let path = format!("/v1/mailboxes/{}", id.to_hex());
        self.call::<AckResponse>("DELETE", &path, Some(read), None, "")
            .map(|r| r.deleted)
    }
}
