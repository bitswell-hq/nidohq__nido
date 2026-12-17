//! A scripted IMAP client reads one message from the bridge over a real TCP
//! connection. The mail went through the real gateway path (sealed to the
//! alias), sits on the relay as ciphertext, and is opened only by the bridge.

use nido_imap_bridge::{demo, imap, Bridge};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use zeroize::Zeroizing;

const MAIL: &[u8] = include_bytes!("../fixtures/hello.eml");
const SECOND: &[u8] = b"From: b@example.org\r\nSubject: Second\r\n\r\nTwo.\r\n";
const PASSWORD: &str = "bridge-test-password";

struct Client {
    r: BufReader<TcpStream>,
    w: TcpStream,
    n: u32,
}

impl Client {
    fn connect(port: u16) -> Self {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = Client {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
            n: 0,
        };
        let greeting = c.line();
        assert!(greeting.starts_with("* OK"), "{greeting}");
        c
    }

    fn line(&mut self) -> String {
        let mut l = String::new();
        self.r.read_line(&mut l).unwrap();
        l
    }

    /// Send a command; return everything up to and including the tagged line,
    /// with literals read by their declared length.
    fn cmd(&mut self, c: &str) -> (Vec<u8>, String) {
        self.n += 1;
        let tag = format!("t{}", self.n);
        write!(self.w, "{tag} {c}\r\n").unwrap();
        let mut all = Vec::new();
        loop {
            let l = self.line();
            all.extend_from_slice(l.as_bytes());
            if let Some(rest) = l.trim_end().strip_suffix('}') {
                let n: usize = rest.rsplit('{').next().unwrap().parse().unwrap();
                let mut lit = vec![0; n];
                self.r.read_exact(&mut lit).unwrap();
                all.extend_from_slice(&lit);
                continue;
            }
            if l.starts_with(&format!("{tag} ")) {
                return (all, l);
            }
        }
    }
}

fn start() -> (u16, demo::World) {
    let (world, source, opener) = demo::world([42; 32], "quiet-otter-42", &[MAIL, SECOND]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let bridge = Bridge {
        user: world.alias.to_string(),
        password: Zeroizing::new(PASSWORD.into()),
        source: Box::new(source),
        opener,
    };
    std::thread::spawn(move || imap::serve(listener, Arc::new(bridge)));
    (port, world)
}

fn crlf(m: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, b) in m.iter().enumerate() {
        if *b == b'\n' && (i == 0 || m[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(*b);
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_client_reads_one_message_decrypted() {
    let (port, world) = start();
    let mut c = Client::connect(port);

    let (_, done) = c.cmd(&format!("LOGIN {} \"{PASSWORD}\"", world.alias));
    assert!(done.contains("OK"), "{done}");

    let (body, done) = c.cmd("SELECT INBOX");
    assert!(done.contains("OK [READ-WRITE]"), "{done}");
    assert!(contains(&body, b"* 2 EXISTS"));

    let (body, done) = c.cmd("FETCH 1 (UID RFC822.SIZE FLAGS BODY.PEEK[])");
    assert!(done.contains("OK"), "{done}");
    let expected = crlf(MAIL);
    assert!(contains(
        &body,
        format!("RFC822.SIZE {}", expected.len()).as_bytes()
    ));
    assert!(
        contains(&body, &expected),
        "the client got the plaintext message"
    );
    assert!(
        contains(&body, b"FLAGS ()"),
        "PEEK leaves the message unseen"
    );

    let (body, _) = c.cmd("UID FETCH 2 (BODY[HEADER.FIELDS (SUBJECT)])");
    assert!(contains(
        &body,
        b"* 2 FETCH (UID 2 BODY[HEADER.FIELDS (SUBJECT)] {19}\r\nSubject: Second\r\n\r\n"
    ));
    assert!(
        contains(&body, b"FLAGS (\\Seen)"),
        "a non-PEEK fetch marks it seen"
    );

    let (body, _) = c.cmd("UID SEARCH UNSEEN");
    assert!(contains(&body, b"* SEARCH 1\r\n"));

    let (_, done) = c.cmd("LOGOUT");
    assert!(done.contains("OK"));
}

#[test]
fn the_relay_holds_only_ciphertext() {
    let (_, world) = start();
    let blobs: Vec<Vec<u8>> = world
        .relay
        .with_store(|s| s.all_blobs().map(|(_, m)| m.blob.clone()).collect());
    assert_eq!(blobs.len(), 2);
    for b in blobs {
        assert!(b.starts_with(b"NIB1"));
        assert!(
            !contains(&b, b"Welcome"),
            "subject must not appear on the relay"
        );
        assert!(!contains(&b, b"Hello from Demo Notes"));
    }
}

#[test]
fn wrong_password_and_unauthenticated_commands_are_refused() {
    let (port, world) = start();
    let mut c = Client::connect(port);
    let (_, done) = c.cmd("SELECT INBOX");
    assert!(done.contains("NO"), "{done}");
    let (_, done) = c.cmd(&format!("LOGIN {} \"wrong\"", world.alias));
    assert!(done.contains("NO [AUTHENTICATIONFAILED]"), "{done}");
    let (_, done) = c.cmd("FETCH 1 BODY[]");
    assert!(done.contains("NO"), "{done}");
}

#[test]
fn a_synchronising_literal_login_works() {
    let (port, world) = start();
    let mut c = Client::connect(port);
    write!(c.w, "x LOGIN {} {{{}}}\r\n", world.alias, PASSWORD.len()).unwrap();
    assert!(c.line().starts_with('+'));
    write!(c.w, "{PASSWORD}\r\n").unwrap();
    assert!(c.line().starts_with("x OK"));
}

#[test]
fn envelope_is_refused_rather_than_faked() {
    let (port, world) = start();
    let mut c = Client::connect(port);
    c.cmd(&format!("LOGIN {} \"{PASSWORD}\"", world.alias));
    c.cmd("EXAMINE INBOX");
    let (_, done) = c.cmd("FETCH 1 (ENVELOPE)");
    assert!(done.contains("BAD"), "{done}");
}
