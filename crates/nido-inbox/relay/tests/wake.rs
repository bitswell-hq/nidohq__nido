//! Content-free wake-ups: the relay pings a (mock) push gateway with the
//! mailbox's wake id and nothing else, and the client then fetches.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nido_inbox_core::grant::MockGrantChecker;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_core::Error;
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;
use nido_inbox_relay::server::{spawn, system_clock, GatewayConfig, Relay, RunningRelay};

/// Everything one request to the mock push gateway carried.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    url: String,
    headers: String,
    body: Vec<u8>,
}

impl Seen {
    fn all_bytes(&self) -> Vec<u8> {
        let mut v = format!("{} {}\n{}\n", self.method, self.url, self.headers).into_bytes();
        v.extend(&self.body);
        v
    }
}

/// A stand-in for the push gateway (APNs/FCM behind it): records requests.
struct MockPush {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    server: Arc<tiny_http::Server>,
}

impl MockPush {
    fn start() -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (srv, log) = (server.clone(), seen.clone());
        std::thread::spawn(move || {
            for mut req in srv.incoming_requests() {
                let mut body = Vec::new();
                req.as_reader().read_to_end(&mut body).unwrap();
                let headers = req
                    .headers()
                    .iter()
                    .map(|h| format!("{}: {}", h.field, h.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                log.lock().unwrap().push(Seen {
                    method: req.method().to_string(),
                    url: req.url().to_string(),
                    headers,
                    body,
                });
                let _ = req.respond(tiny_http::Response::empty(202));
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            seen,
            server,
        }
    }

    /// Wait until `n` requests have arrived (or a few seconds pass).
    fn wait_for(&self, n: usize) -> Vec<Seen> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let seen = self.seen.lock().unwrap().clone();
            if seen.len() >= n || Instant::now() > until {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for MockPush {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

fn relay_with_push(push: &str, gateway: Option<GatewayConfig>) -> RunningRelay {
    let relay = Relay::new(None, gateway, system_clock())
        .unwrap()
        .with_push(push);
    spawn("127.0.0.1:0", relay).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

struct Box1 {
    id: MailboxId,
    read: Token,
    write: Token,
}

fn mailbox(client: &HttpMailbox, seed: u8) -> Box1 {
    let mut rng = rng_from_seed([seed; 32]);
    let b = Box1 {
        id: MailboxId::generate(&mut rng),
        read: Token::generate(&mut rng),
        write: Token::generate(&mut rng),
    };
    client
        .create(&b.id, &b.read.hash(), &b.write.hash())
        .unwrap();
    b
}

fn wake_id(seed: u8) -> String {
    hex::encode([seed; 32])
}

#[test]
fn a_put_wakes_the_device_with_nothing_but_the_wake_id() {
    let push = MockPush::start();
    let relay = relay_with_push(&push.url, None);
    let client = HttpMailbox::new(&relay.url);
    let b = mailbox(&client, 1);
    let w = wake_id(0xa1);
    client.register_wake(&b.id, &b.read, &w).unwrap();

    let blob = b"NIB1 sealed bytes the relay cannot read".to_vec();
    assert_eq!(client.put(&b.id, &b.write, &blob).unwrap(), 1);

    let seen = push.wait_for(1);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let ping = &seen[0];
    assert_eq!(
        (ping.method.as_str(), ping.url.as_str()),
        ("POST", "/v1/wake")
    );
    let body: serde_json::Value = serde_json::from_slice(&ping.body).unwrap();
    assert_eq!(body, serde_json::json!({ "wake_id": w }));
    // Nothing about the mailbox or the message, anywhere in the request.
    let bytes = ping.all_bytes();
    for needle in [b.id.to_hex(), b.read.to_hex(), b.write.to_hex()] {
        assert!(!contains(&bytes, needle.as_bytes()), "leaked {needle}");
    }
    assert!(!contains(&bytes, &blob) && !contains(&bytes, b"seq"));

    // Woken, the client fetches as usual.
    let got = client.fetch_since(&b.id, &b.read, 0).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].blob, blob);
    relay.stop();
}

#[test]
fn each_mailbox_wakes_under_its_own_id() {
    let push = MockPush::start();
    let relay = relay_with_push(&push.url, None);
    let client = HttpMailbox::new(&relay.url);
    let (a, b) = (mailbox(&client, 2), mailbox(&client, 3));
    client
        .register_wake(&a.id, &a.read, &wake_id(0xa2))
        .unwrap();
    client
        .register_wake(&b.id, &b.read, &wake_id(0xa3))
        .unwrap();
    client.put(&a.id, &a.write, b"one").unwrap();
    client.put(&b.id, &b.write, b"two").unwrap();
    client.put(&a.id, &a.write, b"three").unwrap();
    let ids: Vec<String> = push
        .wait_for(3)
        .iter()
        .map(|s| {
            serde_json::from_slice::<serde_json::Value>(&s.body).unwrap()["wake_id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(sorted, vec![wake_id(0xa2), wake_id(0xa2), wake_id(0xa3)]);
    relay.stop();
}

#[test]
fn only_the_reader_registers_and_unregistered_mailboxes_stay_quiet() {
    let push = MockPush::start();
    let relay = relay_with_push(&push.url, None);
    let client = HttpMailbox::new(&relay.url);
    let b = mailbox(&client, 4);
    // The write token, a stranger's token, an unknown mailbox, a bad id.
    assert_eq!(
        client.register_wake(&b.id, &b.write, &wake_id(1)),
        Err(Error::Unauthorized)
    );
    let stranger = Token::generate(&mut rng_from_seed([9; 32]));
    assert_eq!(
        client.register_wake(&b.id, &stranger, &wake_id(1)),
        Err(Error::Unauthorized)
    );
    let nowhere = MailboxId::generate(&mut rng_from_seed([8; 32]));
    assert_eq!(
        client.register_wake(&nowhere, &b.read, &wake_id(1)),
        Err(Error::NotFound)
    );
    assert!(client.register_wake(&b.id, &b.read, "not-hex").is_err());
    assert!(client
        .register_wake(&b.id, &b.read, &wake_id(0xab).to_uppercase())
        .is_err());

    client.put(&b.id, &b.write, b"quiet").unwrap();
    client
        .register_wake(&b.id, &b.read, &wake_id(0xa4))
        .unwrap();
    client.unregister_wake(&b.id, &b.read).unwrap();
    client.put(&b.id, &b.write, b"still quiet").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(push.wait_for(0).is_empty());
    relay.stop();
}

#[test]
fn a_dead_push_gateway_never_delays_delivery() {
    // Nothing listens on the discard port.
    let relay = relay_with_push("http://127.0.0.1:9", None);
    let client = HttpMailbox::new(&relay.url);
    let b = mailbox(&client, 5);
    client
        .register_wake(&b.id, &b.read, &wake_id(0xa5))
        .unwrap();
    let t = Instant::now();
    for i in 1..=3u64 {
        assert_eq!(client.put(&b.id, &b.write, b"x").unwrap(), i);
    }
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(client.fetch_since(&b.id, &b.read, 0).unwrap().len(), 3);
    relay.stop();
}

#[test]
fn inbound_mail_through_the_gateway_wakes_too() {
    use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
    use nido_inbox_core::keys::RootKey;
    use nido_inbox_core::mailbox::TokenHash;

    let push = MockPush::start();
    let mut rng = rng_from_seed([6; 32]);
    let admin = Token::generate(&mut rng);
    let gateway = GatewayConfig {
        mail_domain: "mail.nido.fyi".into(),
        gateway_key: vec![7; 32],
        admin: Box::new(MockGrantChecker::new(&admin)),
    };
    let relay = relay_with_push(&push.url, Some(gateway));
    let client = HttpMailbox::new(&relay.url);
    let gw = GatewayAdmin::new(&relay.url, &admin.to_hex());

    let root = RootKey::generate(&mut rng);
    let mailbox = MailboxId::generate(&mut rng);
    let created = gw
        .create_alias(&CreateAlias {
            local: "quiet-otter-42".into(),
            mailbox_id: mailbox.to_hex(),
            public_key: alias_keypair(&root, &mailbox).public.to_hex(),
        })
        .unwrap();
    let read = mailbox_read_token(&root, &mailbox);
    let write_hash = TokenHash::from_hex(&created.write_token_hash).unwrap();
    client.create(&mailbox, &read.hash(), &write_hash).unwrap();
    client
        .register_wake(&mailbox, &read, &wake_id(0xa6))
        .unwrap();

    let mail = b"From: shop@example.com\r\nTo: quiet-otter-42@mail.nido.fyi\r\nSubject: receipt\r\n\r\nthanks\r\n";
    let r = gw.deliver("quiet-otter-42@mail.nido.fyi", mail).unwrap();
    assert_eq!(r.outcome, "delivered");
    let seen = push.wait_for(1);
    assert_eq!(seen.len(), 1);
    let bytes = seen[0].all_bytes();
    assert!(!contains(&bytes, b"quiet-otter") && !contains(&bytes, b"receipt"));
    assert!(!contains(&bytes, mailbox.to_hex().as_bytes()));
    relay.stop();
}
