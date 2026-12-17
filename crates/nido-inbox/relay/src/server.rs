//! The relay server: a small blocking HTTP server over a
//! [`MemoryRelayStore`], optionally persisted to one JSON file.
//!
//! With a [`GatewayConfig`] it also plays the gateway, as the Worker does: it
//! keeps the routing table, takes alias changes from an admin credential, and
//! seals and stores mail handed to `POST /v1/deliver`. That makes the whole
//! pipeline runnable offline on one machine.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use nido_inbox_core::alias::{AliasAddress, AliasStatus, MemoryRouteTable, Route, RouteTable};
use nido_inbox_core::gateway::{self, Outcome};
use nido_inbox_core::grant::{GrantChecker, InboxAction};
use nido_inbox_core::mailbox::{MailboxId, Token, TokenHash};
use nido_inbox_core::relay::{MemoryRelayStore, RelayStore, MAX_BLOB_BYTES};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::AliasPublicKey;
use nido_inbox_core::Error;
use serde::{Deserialize, Serialize};
use tiny_http::{Header, Method, Response, Server};

use crate::grants::{check_contract, GrantLookup};
use crate::oblivious::{self, ObliviousGateway};
use crate::protocol::*;

/// Seconds since the Unix epoch. Swappable so tests can move time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Settings for gateway mode.
pub struct GatewayConfig {
    pub mail_domain: String,
    /// The secret the gateway derives mailbox write tokens from.
    pub gateway_key: Vec<u8>,
    /// Checks the admin credential on alias changes and replays.
    pub admin: Box<dyn GrantChecker + Send>,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    store: MemoryRelayStore,
    #[serde(default)]
    routes: MemoryRouteTable,
    /// Gated mailboxes (hex id) and the contract holding their write grants.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    gates: std::collections::BTreeMap<String, String>,
    /// Mailbox id (hex) -> the wake id its owner registered.
    #[serde(default)]
    wake: BTreeMap<String, String>,
}

struct State {
    data: Persisted,
    state_file: Option<PathBuf>,
    gateway: Option<GatewayConfig>,
    clock: Clock,
    grants: Option<Box<dyn GrantLookup>>,
    /// Where wake-ups go (see [`Relay::with_push`]).
    push_gateway: Option<String>,
    /// Wake ids to ping once the request that queued them is answered.
    pending_wakes: Vec<String>,
    /// Relay B: opens Oblivious HTTP requests (see [`Relay::with_oblivious_gateway`]).
    oblivious: Option<ObliviousGateway>,
    /// Relay A: forwards Oblivious HTTP requests here (see [`Relay::with_oblivious_relay`]).
    forward_to: Option<String>,
    access_log: Option<AccessLog>,
}

/// One line per request: the peer address, the method and the path (for an
/// Oblivious HTTP request at relay B, the path inside it).
#[derive(Clone)]
struct AccessLog {
    lines: Arc<Mutex<Vec<String>>>,
    file: Option<PathBuf>,
}

impl AccessLog {
    fn record(&self, line: String) {
        if let Some(path) = &self.file {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
        self.lines.lock().expect("access log lock").push(line);
    }
}

/// A relay (and optional gateway) ready to serve.
pub struct Relay {
    state: State,
}

impl Relay {
    /// A relay persisted to `state_file` when given (loaded if it exists).
    pub fn new(
        state_file: Option<PathBuf>,
        gateway: Option<GatewayConfig>,
        clock: Clock,
    ) -> std::io::Result<Self> {
        let data = match &state_file {
            Some(p) if p.exists() => serde_json::from_slice(&std::fs::read(p)?)
                .map_err(|e| std::io::Error::other(format!("state file: {e}")))?,
            _ => Persisted::default(),
        };
        Ok(Self {
            state: State {
                data,
                state_file,
                gateway,
                clock,
                grants: None,
                push_gateway: None,
                pending_wakes: Vec::new(),
                oblivious: None,
                forward_to: None,
                access_log: None,
            },
        })
    }

    /// Also serve gated mailboxes, whose writes are checked against grants
    /// on chain through `grants`.
    pub fn with_grants(mut self, grants: Box<dyn GrantLookup>) -> Self {
        self.state.grants = Some(grants);
        self
    }

    /// Ping `push_gateway` (`POST {push_gateway}/v1/wake`) each time a message
    /// lands in a mailbox whose owner registered a wake id. The ping carries
    /// that wake id and nothing else: no mailbox id, sequence number, size or
    /// content. The push gateway alone maps wake ids to devices; see
    /// `spec/inbox-wake.md`.
    pub fn with_push(mut self, push_gateway: &str) -> Self {
        self.state.push_gateway = Some(push_gateway.trim_end_matches('/').to_string());
        self
    }

    /// Act as relay B of private fetch: serve an Oblivious HTTP key
    /// configuration at `GET /v1/ohttp/keys` and open encapsulated mailbox
    /// requests at `POST /v1/ohttp`, serving each as if it came directly.
    pub fn with_oblivious_gateway(mut self) -> std::io::Result<Self> {
        self.state.oblivious =
            Some(ObliviousGateway::new().map_err(|e| std::io::Error::other(e.to_string()))?);
        Ok(self)
    }

    /// Act as relay A of private fetch: pass `POST /v1/ohttp-relay` bodies
    /// (and `GET /v1/ohttp-relay/keys`) to relay B at `gateway`, carrying
    /// nothing of the client's request but its bytes.
    pub fn with_oblivious_relay(mut self, gateway: &str) -> Self {
        self.state.forward_to = Some(gateway.trim_end_matches('/').to_string());
        self
    }

    /// Keep an access log (peer address, method, path) in memory, read with
    /// [`RunningRelay::access_log`], and append it to `file` if given.
    pub fn with_access_log(mut self, file: Option<PathBuf>) -> Self {
        self.state.access_log = Some(AccessLog {
            lines: Arc::new(Mutex::new(Vec::new())),
            file,
        });
        self
    }
}

/// A running server; dropping it does not stop it, [`RunningRelay::stop`]
/// does.
pub struct RunningRelay {
    pub url: String,
    server: Arc<Server>,
    thread: Option<JoinHandle<()>>,
    access_log: Option<AccessLog>,
}

impl RunningRelay {
    /// The access log so far (empty unless [`Relay::with_access_log`]).
    pub fn access_log(&self) -> Vec<String> {
        self.access_log
            .as_ref()
            .map(|l| l.lines.lock().expect("access log lock").clone())
            .unwrap_or_default()
    }

    pub fn stop(mut self) {
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// Block until the server stops.
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Bind `addr` (e.g. `127.0.0.1:0`) and serve on a background thread.
pub fn spawn(addr: &str, relay: Relay) -> std::io::Result<RunningRelay> {
    let server = Arc::new(Server::http(addr).map_err(std::io::Error::other)?);
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .ok_or_else(|| std::io::Error::other("not an IP listener"))?;
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or("127.0.0.1");
    let url = format!("http://{host}:{port}");
    let forward_to = relay.state.forward_to.clone();
    let access_log = relay.state.access_log.clone();
    let log = access_log.clone();
    let state = Arc::new(Mutex::new(relay.state));
    let srv = server.clone();
    let thread = std::thread::spawn(move || {
        for mut request in srv.incoming_requests() {
            let peer = request
                .remote_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "-".into());
            let method = request.method().clone();
            let url = request.url().to_string();
            let path = url.split('?').next().unwrap_or_default().to_string();
            let mut body = Vec::new();
            let limit = (MAX_BLOB_BYTES + 1) as u64;
            let read = request.as_reader().take(limit).read_to_end(&mut body);
            let relayed = match (&forward_to, &method, path.as_str()) {
                (Some(b), Method::Post, oblivious::RELAY_PATH) => Some((b, false)),
                (Some(b), Method::Get, oblivious::RELAY_KEYS_PATH) => Some((b, true)),
                _ => None,
            };
            let out = if read.is_err() {
                Out::json(400, error_json("could not read body"))
            } else if let Some((relay_b, keys)) = relayed {
                // Relay A: no lock held while relay B answers.
                let (status, bytes, content_type) = oblivious::forward(relay_b, keys, &body);
                Out {
                    status,
                    body: bytes,
                    content_type,
                    note: format!(" forwarded {} bytes", body.len()),
                }
            } else {
                let auth = request
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Authorization"))
                    .map(|h| h.value.as_str().to_string());
                let mut st = state.lock().expect("relay state lock");
                let reply = st.dispatch(&method, &url, auth.as_deref(), &body);
                let wakes = std::mem::take(&mut st.pending_wakes);
                if let (Some(push), false) = (st.push_gateway.clone(), wakes.is_empty()) {
                    std::thread::spawn(move || send_wakes(&push, &wakes));
                }
                reply
            };
            if let Some(log) = &access_log {
                log.record(format!(
                    "peer={peer} {method} {path}{} -> {}",
                    out.note, out.status
                ));
            }
            let header = format!("Content-Type: {}", out.content_type)
                .parse::<Header>()
                .expect("content type header");
            let response = Response::from_data(out.body)
                .with_status_code(out.status)
                .with_header(header);
            let _ = request.respond(response);
        }
    });
    Ok(RunningRelay {
        url,
        server,
        thread: Some(thread),
        access_log: log,
    })
}

/// Best effort: a push gateway that is down or slow never affects delivery;
/// the client still finds the mail on its next fetch.
fn send_wakes(push_gateway: &str, wake_ids: &[String]) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .into();
    for wake_id in wake_ids {
        let sent = agent
            .post(&format!("{push_gateway}/v1/wake"))
            .send_json(&WakeRegistration {
                wake_id: wake_id.clone(),
            });
        if let Err(e) = sent {
            eprintln!("nido-inbox-relay: wake-up not delivered: {e}");
        }
    }
}

fn error_json(msg: &str) -> String {
    serde_json::to_string(&ErrorBody {
        error: msg.to_string(),
    })
    .expect("serialisable")
}

fn status_of(e: &Error) -> u16 {
    match e {
        Error::Unauthorized => 401,
        Error::NotFound | Error::UnknownAlias => 404,
        Error::Conflict => 409,
        Error::UsedUp | Error::Expired => 410,
        Error::TooLarge { .. } => 413,
        _ => 400,
    }
}

type Reply = (u16, String);

/// A response as sent, with a note for the access log.
struct Out {
    status: u16,
    body: Vec<u8>,
    content_type: &'static str,
    note: String,
}

impl Out {
    fn json(status: u16, json: String) -> Self {
        Self {
            status,
            body: json.into_bytes(),
            content_type: "application/json",
            note: String::new(),
        }
    }
}

fn ok<T: Serialize>(status: u16, body: &T) -> Reply {
    (status, serde_json::to_string(body).expect("serialisable"))
}

fn err(e: Error) -> Reply {
    (status_of(&e), error_json(&e.to_string()))
}

fn bearer(auth: Option<&str>) -> Result<Token, Error> {
    let value = auth.ok_or(Error::Unauthorized)?;
    let hex = value
        .strip_prefix("Bearer ")
        .ok_or(Error::Unauthorized)?
        .trim();
    Token::from_hex(hex).map_err(|_| Error::Unauthorized)
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then_some(v)
    })
}

/// Undo `%XX` escapes (enough for an address in a query string).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl State {
    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn save(&self) -> Result<(), Error> {
        if let Some(path) = &self.state_file {
            let json = serde_json::to_vec(&self.data).map_err(|_| Error::Encrypt)?;
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, json)
                .and_then(|_| std::fs::rename(&tmp, path))
                .map_err(|e| Error::Transport(format!("saving state: {e}")))?;
        }
        Ok(())
    }

    /// Every request but relay A's forwarding: Oblivious HTTP at relay B, or
    /// the JSON API.
    fn dispatch(&mut self, method: &Method, url: &str, auth: Option<&str>, body: &[u8]) -> Out {
        let path = url.split('?').next().unwrap_or_default();
        match (&self.oblivious, method, path) {
            (Some(gw), Method::Get, oblivious::KEYS_PATH) => Out {
                status: 200,
                body: gw.keys().to_vec(),
                content_type: oblivious::KEYS_TYPE,
                note: String::new(),
            },
            (Some(_), Method::Post, oblivious::GATEWAY_PATH) => self.oblivious_request(body),
            _ => {
                let (status, json) = self.handle(method, url, auth, body);
                Out::json(status, json)
            }
        }
    }

    /// Relay B: open the request, serve it as if it came directly, seal the
    /// answer. The access log notes the inner method and path.
    fn oblivious_request(&mut self, enc: &[u8]) -> Out {
        let opened = self.oblivious.as_ref().expect("checked").open(enc);
        let (inner, sealer) = match opened {
            Ok(x) => x,
            Err(e) => return Out::json(400, error_json(&e.to_string())),
        };
        let Ok(method) = inner.method.parse::<Method>() else {
            return Out::json(400, error_json("unknown method"));
        };
        let (status, json) = self.handle(
            &method,
            &inner.path,
            inner.authorization.as_deref(),
            &inner.body,
        );
        let note = format!(
            " inner {} {} -> {status}",
            inner.method,
            inner.path.split('?').next().unwrap_or_default()
        );
        match ObliviousGateway::seal(sealer, status, json.as_bytes()) {
            Ok(sealed) => Out {
                status: 200,
                body: sealed,
                content_type: oblivious::RESPONSE_TYPE,
                note,
            },
            Err(e) => Out::json(500, error_json(&e.to_string())),
        }
    }

    fn handle(&mut self, method: &Method, url: &str, auth: Option<&str>, body: &[u8]) -> Reply {
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            (Method::Get, ["health"]) => ok(
                200,
                &Health {
                    ok: true,
                    service: if self.gateway.is_some() {
                        "nido-inbox-gateway (local)".into()
                    } else {
                        "nido-inbox-relay".into()
                    },
                    mail_domain: self.gateway.as_ref().map(|g| g.mail_domain.clone()),
                },
            ),
            (Method::Put, ["v1", "mailboxes", id]) => self.create_mailbox(id, body),
            (Method::Post, ["v1", "mailboxes", id, "messages"]) => self.put(id, auth, body),
            (Method::Get, ["v1", "mailboxes", id, "messages"]) => {
                let since = query_param(query, "since")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                self.fetch(id, auth, since)
            }
            (Method::Post, ["v1", "mailboxes", id, "ack"]) => self.ack(id, auth, body),
            (Method::Delete, ["v1", "mailboxes", id]) => self.delete_mailbox(id, auth),
            (Method::Put, ["v1", "mailboxes", id, "wake"]) => self.set_wake(id, auth, Some(body)),
            (Method::Delete, ["v1", "mailboxes", id, "wake"]) => self.set_wake(id, auth, None),
            (Method::Put, ["v1", "mailboxes", id, "limit"]) => self.limit_writes(id, auth, body),
            (Method::Post, ["v1", "aliases"]) => self.create_alias(auth, body),
            (Method::Delete, ["v1", "aliases", local]) => self.revoke_alias(auth, local),
            (Method::Post, ["v1", "deliver"]) => {
                let to = query_param(query, "to").map(percent_decode);
                self.deliver(auth, to.as_deref(), body)
            }
            _ => (404, error_json("no such endpoint")),
        }
    }

    fn create_mailbox(&mut self, id: &str, body: &[u8]) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let req: CreateMailbox =
                serde_json::from_slice(body).map_err(|_| Error::Malformed("request body"))?;
            let read = TokenHash::from_hex(&req.read_token_hash)?;
            let write = TokenHash::from_hex(&req.write_token_hash)?;
            if let Some(contract) = &req.write_grants {
                if self.grants.is_none() {
                    return Err(Error::Malformed(
                        "write_grants: this relay does not check grants",
                    ));
                }
                check_contract(contract)?;
            }
            let gate = self.data.gates.get(&id.to_hex());
            if self.data.store.has_mailbox(&id) && gate != req.write_grants.as_ref() {
                return Err(Error::Conflict);
            }
            let now = self.now();
            self.data.store.create_mailbox(&id, &read, &write, now)?;
            if let Some(contract) = req.write_grants {
                self.data.gates.insert(id.to_hex(), contract);
            }
            self.save()
        })();
        match result {
            Ok(()) => (201, "{}".into()),
            Err(e) => err(e),
        }
    }

    fn put(&mut self, id: &str, auth: Option<&str>, body: &[u8]) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let now = self.now();
            let seq = match self.data.gates.get(&id.to_hex()) {
                Some(contract) => {
                    let grants = self.grants.as_ref().ok_or(Error::Unauthorized)?;
                    if !grants.is_granted(contract, &id, &token.hash())? {
                        return Err(Error::Unauthorized);
                    }
                    self.data.store.put_authorized(&id, body.to_vec(), now)?
                }
                None => self.data.store.put(&id, &token, body.to_vec(), now)?,
            };
            self.save()?;
            self.queue_wake(&id);
            Ok(seq)
        })();
        match result {
            Ok(seq) => ok(201, &PutResponse { seq }),
            Err(e) => err(e),
        }
    }

    fn fetch(&mut self, id: &str, auth: Option<&str>, since: u64) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let now = self.now();
            self.data.store.fetch_since(&id, &token, since, now)
        })();
        match result {
            Ok(messages) => ok(200, &FetchResponse { messages }),
            Err(e) => err(e),
        }
    }

    fn ack(&mut self, id: &str, auth: Option<&str>, body: &[u8]) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let req: AckRequest =
                serde_json::from_slice(body).map_err(|_| Error::Malformed("request body"))?;
            let now = self.now();
            let deleted = self.data.store.ack(&id, &token, req.up_to, now)?;
            self.save()?;
            Ok(deleted)
        })();
        match result {
            Ok(deleted) => ok(200, &AckResponse { deleted }),
            Err(e) => err(e),
        }
    }

    fn delete_mailbox(&mut self, id: &str, auth: Option<&str>) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let deleted = self.data.store.delete_mailbox(&id, &token)?;
            self.data.wake.remove(&id.to_hex());
            self.save()?;
            Ok(deleted)
        })();
        match result {
            Ok(deleted) => ok(200, &AckResponse { deleted }),
            Err(e) => err(e),
        }
    }

    /// Register (`Some(body)`) or remove (`None`) the mailbox's wake id. Only
    /// the mailbox's reader may: the read token is checked as for a fetch.
    fn set_wake(&mut self, id: &str, auth: Option<&str>, body: Option<&[u8]>) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let now = self.now();
            // A fetch past every sequence number: checks the read token and
            // returns nothing.
            self.data.store.fetch_since(&id, &token, u64::MAX, now)?;
            match body {
                Some(body) => {
                    let req: WakeRegistration = serde_json::from_slice(body)
                        .map_err(|_| Error::Malformed("request body"))?;
                    if req.wake_id.len() != 64
                        || !req
                            .wake_id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    {
                        return Err(Error::Malformed(
                            "wake_id must be 64 lowercase hex characters",
                        ));
                    }
                    self.data.wake.insert(id.to_hex(), req.wake_id);
                }
                None => {
                    self.data.wake.remove(&id.to_hex());
                }
            }
            self.save()
        })();
        match result {
            Ok(()) => (200, "{}".into()),
            Err(e) => err(e),
        }
    }

    fn queue_wake(&mut self, id: &MailboxId) {
        if self.push_gateway.is_some() {
            if let Some(w) = self.data.wake.get(&id.to_hex()) {
                self.pending_wakes.push(w.clone());
            }
        }
    }

    fn limit_writes(&mut self, id: &str, auth: Option<&str>, body: &[u8]) -> Reply {
        let result = (|| {
            let id = MailboxId::from_hex(id)?;
            let token = bearer(auth)?;
            let limit: WriteLimit =
                serde_json::from_slice(body).map_err(|_| Error::Malformed("request body"))?;
            self.data
                .store
                .limit_writes(&id, &token, limit.writes, limit.until)?;
            self.save()
        })();
        match result {
            Ok(()) => (200, "{}".into()),
            Err(e) => err(e),
        }
    }

    fn admin(&self, auth: Option<&str>, action: &InboxAction) -> Result<&GatewayConfig, Error> {
        let gw = self.gateway.as_ref().ok_or(Error::NotFound)?;
        let credential = auth
            .and_then(|a| a.strip_prefix("Bearer "))
            .ok_or(Error::Unauthorized)?;
        gw.admin.check(credential.trim(), action)?;
        Ok(gw)
    }

    fn create_alias(&mut self, auth: Option<&str>, body: &[u8]) -> Reply {
        let result = (|| {
            let req: CreateAlias =
                serde_json::from_slice(body).map_err(|_| Error::Malformed("request body"))?;
            let gw = self.admin(
                auth,
                &InboxAction::CreateAlias {
                    local: req.local.clone(),
                },
            )?;
            let address = AliasAddress::parse(
                &format!("{}@{}", req.local, gw.mail_domain),
                &gw.mail_domain,
            )?;
            let mailbox_id = MailboxId::from_hex(&req.mailbox_id)?;
            let public_key = AliasPublicKey::from_hex(&req.public_key)?;
            let write_hash = gateway::mailbox_write_token(&gw.gateway_key, &mailbox_id).hash();
            self.data.routes.insert(
                address.local(),
                Route {
                    mailbox_id,
                    public_key,
                    status: AliasStatus::Active,
                },
            )?;
            self.save()?;
            Ok(CreateAliasResponse {
                address: address.to_string(),
                write_token_hash: write_hash.to_hex(),
            })
        })();
        match result {
            Ok(r) => ok(201, &r),
            Err(e) => err(e),
        }
    }

    fn revoke_alias(&mut self, auth: Option<&str>, local: &str) -> Reply {
        let result = (|| {
            self.admin(
                auth,
                &InboxAction::RevokeAlias {
                    local: local.to_string(),
                },
            )?;
            self.data.routes.revoke(local)?;
            self.save()
        })();
        match result {
            Ok(()) => (200, r#"{"status":"revoked"}"#.into()),
            Err(e) => err(e),
        }
    }

    fn deliver(&mut self, auth: Option<&str>, to: Option<&str>, raw: &[u8]) -> Reply {
        let result = (|| {
            let to = to.ok_or(Error::Malformed("missing ?to="))?;
            let gw = self.admin(auth, &InboxAction::ReplayMail)?;
            let mut rng = os_rng()?;
            let outcome = gateway::process(to, &gw.mail_domain, raw, &self.data.routes, &mut rng);
            match outcome {
                Outcome::Reject(r) => Ok(DeliverResponse {
                    outcome: "rejected".into(),
                    reason: Some(r.smtp_reason().into()),
                    seq: None,
                }),
                Outcome::Deliver {
                    mailbox_id,
                    envelope,
                } => {
                    let token = gateway::mailbox_write_token(&gw.gateway_key, &mailbox_id);
                    let now = self.now();
                    let seq = self.data.store.put(&mailbox_id, &token, envelope, now)?;
                    self.save()?;
                    self.queue_wake(&mailbox_id);
                    Ok(DeliverResponse {
                        outcome: "delivered".into(),
                        reason: None,
                        seq: Some(seq),
                    })
                }
            }
        })();
        match result {
            Ok(r) => ok(200, &r),
            Err(e) => err(e),
        }
    }
}
