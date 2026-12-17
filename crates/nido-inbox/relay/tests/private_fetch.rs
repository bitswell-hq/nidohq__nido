//! Private fetch: a client reaches its mailbox on relay B only through
//! relay A. The access logs show A saw the client but no mailbox, and B saw
//! the mailbox but not the client.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_core::Error;
use nido_inbox_relay::client::HttpMailbox;
use nido_inbox_relay::oblivious::{ObliviousMailbox, RELAY_PATH};
use nido_inbox_relay::server::{spawn, system_clock, Relay, RunningRelay};

fn relay_b() -> RunningRelay {
    let relay = Relay::new(None, None, system_clock())
        .unwrap()
        .with_oblivious_gateway()
        .unwrap()
        .with_access_log(None);
    spawn("127.0.0.1:0", relay).unwrap()
}

fn relay_a(b: &str) -> RunningRelay {
    let relay = Relay::new(None, None, system_clock())
        .unwrap()
        .with_oblivious_relay(b)
        .with_access_log(None);
    spawn("127.0.0.1:0", relay).unwrap()
}

struct Ids {
    id: MailboxId,
    read: Token,
    write: Token,
}

fn ids(seed: u8) -> Ids {
    let mut rng = rng_from_seed([seed; 32]);
    Ids {
        id: MailboxId::generate(&mut rng),
        read: Token::generate(&mut rng),
        write: Token::generate(&mut rng),
    }
}

/// Headers and body of one request relay A sent on.
type Recorded = (String, Vec<u8>);

fn peer(line: &str) -> &str {
    line.split_whitespace()
        .next()
        .and_then(|p| p.strip_prefix("peer="))
        .unwrap_or_default()
}

#[test]
fn relay_a_sees_the_client_and_relay_b_sees_the_mailbox_never_both() {
    let b = relay_b();
    let a = relay_a(&b.url);
    let client = ObliviousMailbox::new(&a.url).unwrap();
    let m = ids(1);

    client
        .create(&m.id, &m.read.hash(), &m.write.hash())
        .unwrap();
    assert_eq!(client.put(&m.id, &m.write, b"sealed one").unwrap(), 1);
    assert_eq!(client.put(&m.id, &m.write, b"sealed two").unwrap(), 2);
    let got = client.fetch_since(&m.id, &m.read, 0).unwrap();
    assert_eq!(
        got.iter().map(|x| x.blob.clone()).collect::<Vec<_>>(),
        vec![b"sealed one".to_vec(), b"sealed two".to_vec()]
    );
    assert_eq!(client.ack(&m.id, &m.read, 2).unwrap(), 2);

    let (log_a, log_b) = (a.access_log(), b.access_log());
    println!("relay A access log:\n  {}", log_a.join("\n  "));
    println!("relay B access log:\n  {}", log_b.join("\n  "));
    let client_addrs = client.local_addresses();
    let mailbox = m.id.to_hex();
    let tokens = [m.read.to_hex(), m.write.to_hex()];

    // Relay A: every connection is the client's; no mailbox id or token.
    assert_eq!(log_a.len(), 6, "keys + create + 2 puts + fetch + ack");
    for line in &log_a {
        assert!(client_addrs.iter().any(|c| c == peer(line)), "{line}");
        assert!(
            !line.contains(&mailbox) && !tokens.iter().any(|t| line.contains(t)),
            "{line}"
        );
    }
    // Relay B: the mailbox id in every opened request, and no connection
    // from any of the client's addresses.
    let opened: Vec<_> = log_b.iter().filter(|l| l.contains(" inner ")).collect();
    assert_eq!(opened.len(), 5);
    assert!(opened.iter().all(|l| l.contains(&mailbox)));
    for line in &log_b {
        assert!(
            !client_addrs.iter().any(|c| c == peer(line)),
            "B saw the client: {line}"
        );
    }

    // The mailbox lives on B; A holds nothing.
    assert_eq!(
        HttpMailbox::new(&a.url).fetch_since(&m.id, &m.read, 0),
        Err(Error::NotFound)
    );
    assert_eq!(
        HttpMailbox::new(&b.url)
            .fetch_since(&m.id, &m.read, 0)
            .unwrap(),
        vec![]
    );
    a.stop();
    b.stop();
}

#[test]
fn tokens_still_decide_through_the_relays() {
    let b = relay_b();
    let a = relay_a(&b.url);
    let client = ObliviousMailbox::new(&a.url).unwrap();
    let m = ids(2);
    client
        .create(&m.id, &m.read.hash(), &m.write.hash())
        .unwrap();
    assert_eq!(client.put(&m.id, &m.read, b"x"), Err(Error::Unauthorized));
    assert_eq!(
        client.fetch_since(&m.id, &m.write, 0),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        client.fetch_since(&ids(3).id, &m.read, 0),
        Err(Error::NotFound)
    );
    a.stop();
    b.stop();
}

#[test]
fn relay_a_passes_on_the_bytes_and_nothing_else() {
    // A stand-in for relay B that records what A sends it.
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let port = server.server_addr().to_ip().unwrap().port();
    let seen: Arc<Mutex<Vec<Recorded>>> = Arc::default();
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
            log.lock().unwrap().push((headers, body));
            let _ = req.respond(tiny_http::Response::from_data(b"sealed answer".to_vec()));
        }
    });
    let a = relay_a(&format!("http://127.0.0.1:{port}"));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(&format!("{}{RELAY_PATH}", a.url))
        .header("Content-Type", "message/ohttp-req")
        .header("User-Agent", "client-identifying-agent/1.0")
        .header("Cookie", "session=client-cookie")
        .header("X-Forwarded-For", "203.0.113.7")
        .send(&b"opaque encapsulated request"[..])
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.into_body().read_to_vec().unwrap(), b"sealed answer");

    std::thread::sleep(Duration::from_millis(50));
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let (headers, body) = &seen[0];
    assert_eq!(body, b"opaque encapsulated request");
    // None of the client's headers, and no forwarding header naming it.
    let headers = headers.to_lowercase();
    for leak in [
        "client-identifying-agent",
        "client-cookie",
        "cookie",
        "203.0.113.7",
        "forwarded",
        "via:",
    ] {
        assert!(
            !headers.contains(leak),
            "{leak} reached relay B:\n{headers}"
        );
    }
    a.stop();
    server.unblock();
}

#[test]
fn garbage_is_refused_and_the_routes_exist_only_when_enabled() {
    let b = relay_b();
    let a = relay_a(&b.url);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let post = |url: String| {
        agent
            .post(&url)
            .send(&b"not an encapsulated request"[..])
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(post(format!("{}{RELAY_PATH}", a.url)), 400);
    assert_eq!(post(format!("{}/v1/ohttp", b.url)), 400);
    // A plain relay has neither route.
    let plain = spawn(
        "127.0.0.1:0",
        Relay::new(None, None, system_clock()).unwrap(),
    )
    .unwrap();
    assert_eq!(post(format!("{}{RELAY_PATH}", plain.url)), 404);
    assert_eq!(post(format!("{}/v1/ohttp", plain.url)), 404);
    plain.stop();
    a.stop();
    b.stop();
}
