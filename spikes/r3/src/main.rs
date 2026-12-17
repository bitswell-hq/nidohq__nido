//! `nido-imap-bridge --demo <file.eml>... [--port N]`
//!
//! Serves the encrypted inbox over IMAP on 127.0.0.1. Only the demo source
//! exists in this spike: it needs the `test-stand-ins` feature (a fixed root
//! key and an in-process relay). A real bridge would unlock the root key with
//! the passkey and read the user's relay over HTTP.

#[cfg(feature = "test-stand-ins")]
fn main() -> std::io::Result<()> {
    use nido_imap_bridge::{demo, imap, Bridge};
    use std::net::TcpListener;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("--demo") {
        eprintln!("usage: nido-imap-bridge --demo <file.eml>... [--port N]");
        std::process::exit(2);
    }
    let mut port = 1143u16;
    let mut files = Vec::new();
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        if a == "--port" {
            port = it
                .next()
                .and_then(|p| p.parse().ok())
                .expect("--port takes a number");
        } else {
            files.push(std::fs::read(a)?);
        }
    }
    let messages: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let (world, source, opener) = demo::world([42; 32], "quiet-otter-42", &messages);
    let password = std::env::var("NIDO_BRIDGE_PASSWORD").unwrap_or_else(|_| {
        let mut b = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .expect("urandom");
        b.iter().map(|x| format!("{x:02x}")).collect()
    });
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    eprintln!(
        "TEST STAND-IN root key. IMAP on 127.0.0.1:{} user {} password {}; {} sealed message(s) for {}",
        listener.local_addr()?.port(),
        world.alias,
        password,
        messages.len(),
        world.alias
    );
    let bridge = Bridge {
        user: world.alias.to_string(),
        password: Zeroizing::new(password),
        source: Box::new(source),
        opener,
    };
    imap::serve(listener, Arc::new(bridge))
}

#[cfg(not(feature = "test-stand-ins"))]
fn main() {
    eprintln!(
        "only the demo source exists: build with --features test-stand-ins and run with --demo"
    );
    std::process::exit(2);
}
