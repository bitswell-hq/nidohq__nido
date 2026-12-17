//! `nido-inbox-relay`: hold sealed mail for mailboxes over HTTP.
//!
//! ```sh
//! nido-inbox-relay --listen 127.0.0.1:8790 --state-file relay.json
//! ```
//!
//! Built with `test-stand-ins`, `--gateway` also makes it the gateway (routing
//! table, admin API, `POST /v1/deliver`), checked by a shared admin token.

use std::path::PathBuf;

use clap::Parser;
use nido_inbox_relay::server::{spawn, system_clock, Relay};

#[derive(Parser)]
#[command(about = "Relay for Nido's encrypted alias inbox")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8790")]
    listen: String,
    /// Persist mailboxes (and routes, in gateway mode) to this JSON file.
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Also act as the gateway (needs the test-stand-ins build).
    #[arg(long)]
    gateway: bool,
    #[arg(long, default_value = nido_inbox_core::DEFAULT_MAIL_DOMAIN)]
    mail_domain: String,
    /// File holding the gateway secret (hex) that write tokens derive from.
    #[arg(long)]
    gateway_key_file: Option<PathBuf>,
    /// File holding the admin token (hex) for alias changes and replays.
    #[arg(long)]
    admin_token_file: Option<PathBuf>,
    /// Serve gated mailboxes: check their write grants on chain through
    /// this Soroban RPC endpoint (e.g. https://soroban-testnet.stellar.org).
    #[arg(long)]
    grants_rpc: Option<String>,
    /// Push gateway to ping (`POST <url>/v1/wake`, wake id only) when mail
    /// lands in a mailbox that registered a wake id.
    #[arg(long)]
    push_gateway: Option<String>,
    /// Private fetch, relay B: open Oblivious HTTP mailbox requests.
    #[arg(long)]
    oblivious_gateway: bool,
    /// Private fetch, relay A: forward Oblivious HTTP requests to relay B at
    /// this URL.
    #[arg(long)]
    oblivious_relay: Option<String>,
    /// Append one line per request (peer, method, path) to this file.
    #[arg(long)]
    access_log: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();
    let gateway = if args.gateway {
        Some(gateway_config(&args))
    } else {
        None
    };
    let mut relay =
        Relay::new(args.state_file.clone(), gateway, system_clock()).unwrap_or_else(|e| {
            eprintln!("nido-inbox-relay: {e}");
            std::process::exit(1);
        });
    if let Some(rpc) = &args.grants_rpc {
        relay = relay.with_grants(Box::new(nido_inbox_relay::grants::SorobanGrants::new(rpc)));
    }
    if let Some(url) = &args.push_gateway {
        relay = relay.with_push(url);
    }
    if args.oblivious_gateway {
        relay = relay.with_oblivious_gateway().unwrap_or_else(|e| {
            eprintln!("nido-inbox-relay: {e}");
            std::process::exit(1);
        });
    }
    if let Some(b) = &args.oblivious_relay {
        relay = relay.with_oblivious_relay(b);
    }
    if args.access_log.is_some() {
        relay = relay.with_access_log(args.access_log.clone());
    }
    let running = spawn(&args.listen, relay).unwrap_or_else(|e| {
        eprintln!("nido-inbox-relay: cannot listen on {}: {e}", args.listen);
        std::process::exit(1);
    });
    println!("nido-inbox-relay listening on {}", running.url);
    running.wait();
}

#[cfg(feature = "test-stand-ins")]
fn gateway_config(args: &Args) -> nido_inbox_relay::server::GatewayConfig {
    use nido_inbox_core::grant::MockGrantChecker;
    use nido_inbox_core::mailbox::Token;

    let read = |p: &Option<PathBuf>, what: &str| -> String {
        let p = p.as_ref().unwrap_or_else(|| {
            eprintln!("--gateway needs --{what}");
            std::process::exit(2);
        });
        std::fs::read_to_string(p)
            .unwrap_or_else(|e| {
                eprintln!("reading {}: {e}", p.display());
                std::process::exit(2);
            })
            .trim()
            .to_string()
    };
    let key = hex::decode(read(&args.gateway_key_file, "gateway-key-file")).unwrap_or_else(|_| {
        eprintln!("gateway key file must hold hex");
        std::process::exit(2);
    });
    let admin =
        Token::from_hex(&read(&args.admin_token_file, "admin-token-file")).unwrap_or_else(|_| {
            eprintln!("admin token file must hold 64 hex characters");
            std::process::exit(2);
        });
    eprintln!("gateway mode: alias changes are checked by a shared admin token (mock grant check)");
    nido_inbox_relay::server::GatewayConfig {
        mail_domain: args.mail_domain.to_ascii_lowercase(),
        gateway_key: key,
        admin: Box::new(MockGrantChecker::new(&admin)),
    }
}

#[cfg(not(feature = "test-stand-ins"))]
fn gateway_config(_: &Args) -> nido_inbox_relay::server::GatewayConfig {
    eprintln!("--gateway needs a build with --features test-stand-ins");
    std::process::exit(2);
}
