//! `nido-inbox`: Nido's encrypted alias inbox from the command line.
//!
//! ```sh
//! nido-inbox init --gateway https://nido-inbox-gateway.example.workers.dev --test-key
//! nido-inbox alias create --label "newsletter"
//! nido-inbox alias list
//! nido-inbox inbox --show-ciphertext
//! nido-inbox alias revoke quiet-otter-42
//! nido-inbox name publish willem --hex     # the record to put on chain
//! nido-inbox name send --record <hex> --text "found you by name"
//! nido-inbox msg card --qr
//! nido-inbox group create climbing --as alice
//! ```

mod check;
mod group;
mod home;
mod msg;
mod name;
mod send;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use nido_inbox_core::alias::{AliasAddress, AliasRecord, AliasStatus};
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::keys::{AeadCustody, KeyBundle, RecoveryKey, RootKey, RootKeyCustody};
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, StoredMessage, TokenHash};
use nido_inbox_core::name::name_aad;
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::{is_envelope, AliasSecretKey, HpkeSealer, MailSealer};
use nido_inbox_core::Error;
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;

use home::{prf_secret, Config, Home, Res, Unlock};
use send::Via;

#[derive(Parser)]
#[command(name = "nido-inbox", about = "Nido's encrypted alias inbox")]
struct Cli {
    /// Where the key bundle and sealed state live.
    #[arg(long, env = "NIDO_INBOX_HOME", global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a new inbox: a random root key, wrapped by the passkey (or the
    /// labelled test key) and by a recovery key shown once.
    Init {
        /// The gateway Worker's URL (also the relay unless --relay is given).
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, default_value = nido_inbox_core::DEFAULT_MAIL_DOMAIN)]
        mail_domain: String,
        /// Unlock with the labelled test key instead of a passkey.
        #[arg(long)]
        test_key: bool,
        /// File holding the gateway admin token.
        #[arg(long)]
        admin_token_file: Option<PathBuf>,
        /// Write the recovery key to this file instead of printing it.
        #[arg(long)]
        recovery_key_out: Option<PathBuf>,
        /// Replace an existing inbox in this home.
        #[arg(long)]
        force: bool,
    },
    /// Create, list and revoke aliases.
    Alias {
        #[command(subcommand)]
        command: AliasCommand,
    },
    /// A mailbox published next to a Nido name, and writing to one.
    Name {
        #[command(subcommand)]
        command: name::NameCommand,
    },
    /// Fetch, open and show mail (to aliases and to published names).
    Inbox {
        /// Only this alias (address or local part).
        #[arg(long)]
        alias: Option<String>,
        /// Also show what the relay holds: the sealed bytes, before opening.
        #[arg(long)]
        show_ciphertext: bool,
        /// Delete fetched mail from the relay after showing it.
        #[arg(long)]
        ack: bool,
        /// Print the full body, not a preview.
        #[arg(long)]
        full: bool,
    },
    /// Open the root key with the recovery key and re-wrap it for a new
    /// passkey (or the test key).
    Recover {
        /// The recovery key (or set NIDO_INBOX_RECOVERY_KEY).
        #[arg(long, env = "NIDO_INBOX_RECOVERY_KEY", hide_env_values = true)]
        recovery_key: String,
        /// Unlock with the labelled test key from now on.
        #[arg(long)]
        test_key: bool,
    },
    /// Message other Nido users: contact cards, send, read, cut off.
    Msg {
        #[command(subcommand)]
        command: msg::MsgCommand,
    },
    /// Group chats: create, invite, add, remove, send, read.
    Group {
        #[command(subcommand)]
        command: group::GroupCommand,
    },
    /// Send .eml files to an alias through a gateway, as Email Routing would.
    Send {
        /// The alias address to deliver to.
        #[arg(long)]
        to: String,
        #[arg(long, value_enum, default_value = "local")]
        via: Via,
        /// The gateway URL (defaults to this inbox's).
        #[arg(long)]
        gateway: Option<String>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Run the end-to-end gateway suite against a gateway.
    CheckGateway {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, default_value = nido_inbox_core::DEFAULT_MAIL_DOMAIN)]
        mail_domain: String,
        #[arg(long, value_enum, default_value = "local")]
        via: Via,
        /// The admin token (or set NIDO_INBOX_ADMIN_TOKEN).
        #[arg(long, env = "NIDO_INBOX_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: String,
        /// Send these .eml files instead of generated ones.
        #[arg(long)]
        eml_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AliasCommand {
    /// A new random alias, routed to a new mailbox.
    Create {
        /// A note for yourself: who you gave it to. Stays on this device.
        #[arg(long)]
        label: Option<String>,
    },
    List,
    /// Stop an alias: new mail to it bounces. Mail already received stays.
    Revoke {
        alias: String,
    },
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".nido-inbox")
}

fn err(e: Error) -> String {
    e.to_string()
}

fn main() {
    let cli = Cli::parse();
    let home = Home::new(cli.home.unwrap_or_else(default_home));
    if let Err(e) = run(&home, cli.command) {
        eprintln!("nido-inbox: {e}");
        std::process::exit(1);
    }
}

fn run(home: &Home, command: Command) -> Res<()> {
    match command {
        Command::Init {
            gateway,
            relay,
            mail_domain,
            test_key,
            admin_token_file,
            recovery_key_out,
            force,
        } => init(
            home,
            Config {
                relay: relay.unwrap_or_else(|| gateway.clone()),
                gateway,
                mail_domain: mail_domain.to_ascii_lowercase(),
                unlock: if test_key {
                    Unlock::TestKey
                } else {
                    Unlock::Passkey
                },
                admin_token_file,
            },
            recovery_key_out,
            force,
        ),
        Command::Alias { command } => match command {
            AliasCommand::Create { label } => alias_create(home, label),
            AliasCommand::List => alias_list(home),
            AliasCommand::Revoke { alias } => alias_revoke(home, &alias),
        },
        Command::Name { command } => name::run(home, command),
        Command::Inbox {
            alias,
            show_ciphertext,
            ack,
            full,
        } => inbox(home, alias.as_deref(), show_ciphertext, ack, full),
        Command::Recover {
            recovery_key,
            test_key,
        } => recover(home, &recovery_key, test_key),
        Command::Msg { command } => msg::run(home, command),
        Command::Group { command } => group::run(home, command),
        Command::Send {
            to,
            via,
            gateway,
            files,
        } => send_files(home, &to, via, gateway, &files),
        Command::CheckGateway {
            gateway,
            relay,
            mail_domain,
            via,
            admin_token,
            eml_dir,
        } => check::run(&check::CheckArgs {
            relay: relay.as_deref().unwrap_or(&gateway),
            gateway: &gateway,
            mail_domain: &mail_domain,
            admin_token: &admin_token,
            via,
            eml_dir: eml_dir.as_deref(),
        }),
    }
}

fn init(home: &Home, config: Config, recovery_out: Option<PathBuf>, force: bool) -> Res<()> {
    if home.exists() && !force {
        return Err(format!(
            "an inbox already exists at {} (use --force to replace it)",
            home.dir.display()
        ));
    }
    let mut rng = os_rng().map_err(err)?;
    let root = RootKey::generate(&mut rng);
    let salt = KeyBundle::new_prf_salt(&mut rng);
    let prf = prf_secret(config.unlock, &salt)?;
    let recovery = RecoveryKey::generate(&mut rng);
    let bundle = AeadCustody
        .wrap(&root, salt, &prf, &recovery, &mut rng)
        .map_err(err)?;
    home.save_config(&config)?;
    home.save_bundle(&bundle)?;
    home.save_state(&root, &Default::default())?;
    println!("inbox created at {}", home.dir.display());
    println!("gateway: {}  relay: {}", config.gateway, config.relay);
    match recovery_out {
        Some(path) => {
            std::fs::write(&path, recovery.to_display()).map_err(|e| e.to_string())?;
            println!("recovery key written to {}", path.display());
        }
        None => {
            println!("recovery key (shown once; keep it offline):");
            println!("  {}", recovery.to_display());
        }
    }
    Ok(())
}

fn find<'a>(records: &'a mut [AliasRecord], alias: &str) -> Res<&'a mut AliasRecord> {
    let local = alias
        .split('@')
        .next()
        .unwrap_or(alias)
        .to_ascii_lowercase();
    records
        .iter_mut()
        .find(|r| r.address.local() == local)
        .ok_or_else(|| format!("no alias {alias} in this inbox"))
}

fn alias_create(home: &Home, label: Option<String>) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let mut state = home.load_state(&root)?;
    let admin = GatewayAdmin::new(&config.gateway, &home.admin_token(&config)?);
    let relay = HttpMailbox::new(&config.relay);
    let mut rng = os_rng().map_err(err)?;
    let (address, mailbox, created) = loop {
        let address = AliasAddress::generate(&mut rng, &config.mail_domain);
        let mailbox = MailboxId::generate(&mut rng);
        match admin.create_alias(&CreateAlias {
            local: address.local().into(),
            mailbox_id: mailbox.to_hex(),
            public_key: alias_keypair(&root, &mailbox).public.to_hex(),
        }) {
            Err(Error::Conflict) => continue,
            other => break (address, mailbox, other.map_err(err)?),
        }
    };
    let write = TokenHash::from_hex(&created.write_token_hash).map_err(err)?;
    relay
        .create(
            &mailbox,
            &mailbox_read_token(&root, &mailbox).hash(),
            &write,
        )
        .map_err(|e| format!("registering the mailbox: {e}"))?;
    state.aliases.push(AliasRecord {
        address: address.clone(),
        mailbox_id: mailbox,
        label,
        created_at: now(),
        status: AliasStatus::Active,
        read_up_to: 0,
    });
    home.save_state(&root, &state)?;
    println!("{address}");
    Ok(())
}

fn alias_list(home: &Home) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let state = home.load_state(&root)?;
    if state.aliases.is_empty() {
        println!("no aliases yet: nido-inbox alias create");
    }
    for r in &state.aliases {
        let status = match r.status {
            AliasStatus::Active => "active",
            AliasStatus::Revoked => "revoked",
        };
        println!(
            "{:<40} {:<8} {}",
            r.address.to_string(),
            status,
            r.label.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

fn alias_revoke(home: &Home, alias: &str) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let mut state = home.load_state(&root)?;
    let record = find(&mut state.aliases, alias)?;
    GatewayAdmin::new(&config.gateway, &home.admin_token(&config)?)
        .revoke_alias(record.address.local())
        .map_err(err)?;
    record.status = AliasStatus::Revoked;
    let address = record.address.clone();
    home.save_state(&root, &state)?;
    println!("revoked {address}: new mail to it bounces; mail already received stays");
    Ok(())
}

fn preview(text: &str, full: bool) -> String {
    let text = text.trim();
    if full {
        return text.to_string();
    }
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > 160 {
        format!("{}...", flat.chars().take(160).collect::<String>())
    } else {
        flat
    }
}

fn show_message(raw: &[u8], full: bool) {
    match mail_parser::MessageParser::default().parse(raw) {
        Some(m) => {
            let from = m
                .from()
                .and_then(|f| f.first())
                .map(|a| match (a.name(), a.address()) {
                    (Some(n), Some(addr)) => format!("{n} <{addr}>"),
                    (None, Some(addr)) => addr.to_string(),
                    (Some(n), None) => n.to_string(),
                    (None, None) => "?".into(),
                })
                .unwrap_or_else(|| "?".into());
            println!("    From:    {from}");
            println!("    Subject: {}", m.subject().unwrap_or("(none)"));
            if let Some(d) = m.date() {
                println!("    Date:    {}", d.to_rfc3339());
            }
            let body = m
                .body_text(0)
                .map(|b| b.into_owned())
                .unwrap_or_else(|| "(no text part)".into());
            for line in preview(&body, full).lines() {
                println!("    | {line}");
            }
        }
        None => println!(
            "    (opened, but not parseable as mail: {} bytes)",
            raw.len()
        ),
    }
}

/// Show one fetched message: what the relay holds if asked, then the opened mail.
fn show_fetched(m: &StoredMessage, secret: &AliasSecretKey, aad: &[u8], show_ct: bool, full: bool) {
    println!("  #{} received {}", m.seq, m.received_at);
    if show_ct {
        let head: String = hex::encode(&m.blob[..m.blob.len().min(48)]);
        println!(
            "    relay holds {} bytes, sealed: {} ({}...)",
            m.blob.len(),
            if is_envelope(&m.blob) {
                "yes, NIB1 envelope"
            } else {
                "NO"
            },
            head
        );
    }
    match HpkeSealer.open(secret, aad, &m.blob) {
        Ok(plain) => {
            if show_ct {
                let subject = mail_parser::MessageParser::default()
                    .parse(&plain)
                    .and_then(|m| m.subject().map(str::to_string))
                    .unwrap_or_default();
                let visible = !subject.is_empty()
                    && m.blob
                        .windows(subject.len())
                        .any(|w| w == subject.as_bytes());
                println!(
                    "    subject visible in what the relay holds: {}",
                    if visible { "YES" } else { "no" }
                );
                println!("    opened with this device's alias key:");
            }
            show_message(&plain, full)
        }
        Err(e) => println!("    could not open: {e}"),
    }
}

fn inbox(home: &Home, only: Option<&str>, show_ct: bool, ack: bool, full: bool) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let mut state = home.load_state(&root)?;
    let relay = HttpMailbox::new(&config.relay);
    let only_local = only.map(|a| a.split('@').next().unwrap_or(a).to_ascii_lowercase());
    let mut total = 0;
    for record in state.aliases.iter_mut() {
        if only_local
            .as_deref()
            .is_some_and(|l| l != record.address.local())
        {
            continue;
        }
        let read = mailbox_read_token(&root, &record.mailbox_id);
        let messages = relay
            .fetch_since(&record.mailbox_id, &read, 0)
            .map_err(|e| format!("fetching {}: {e}", record.address))?;
        if messages.is_empty() {
            continue;
        }
        println!("== {} ({} message(s))", record.address, messages.len());
        let pair = alias_keypair(&root, &record.mailbox_id);
        for m in &messages {
            show_fetched(m, &pair.secret, &record.address.aad(), show_ct, full);
            total += 1;
        }
        let last = messages.last().map(|m| m.seq).unwrap_or(0);
        record.read_up_to = record.read_up_to.max(last);
        if ack {
            let n = relay
                .ack(&record.mailbox_id, &read, last)
                .map_err(|e| format!("acknowledging {}: {e}", record.address))?;
            println!("  acknowledged: the relay deleted {n} message(s)");
        }
    }
    for entry in state.names.iter_mut() {
        if only_local.as_deref().is_some_and(|l| l != entry.name) {
            continue;
        }
        let read = mailbox_read_token(&root, &entry.mailbox_id);
        let relay = HttpMailbox::new(&entry.relay);
        let messages = relay
            .fetch_since(&entry.mailbox_id, &read, 0)
            .map_err(|e| format!("fetching name {}: {e}", entry.name))?;
        if messages.is_empty() {
            continue;
        }
        println!("== name {} ({} message(s))", entry.name, messages.len());
        let pair = alias_keypair(&root, &entry.mailbox_id);
        for m in &messages {
            show_fetched(m, &pair.secret, &name_aad(&entry.name), show_ct, full);
            total += 1;
        }
        let last = messages.last().map(|m| m.seq).unwrap_or(0);
        entry.read_up_to = entry.read_up_to.max(last);
        if ack {
            let n = relay
                .ack(&entry.mailbox_id, &read, last)
                .map_err(|e| format!("acknowledging name {}: {e}", entry.name))?;
            println!("  acknowledged: the relay deleted {n} message(s)");
        }
    }
    home.save_state(&root, &state)?;
    if total == 0 {
        println!("no mail");
    }
    Ok(())
}

fn recover(home: &Home, recovery_key: &str, test_key: bool) -> Res<()> {
    let mut config = home.config()?;
    let bundle = home.bundle()?;
    let recovery = RecoveryKey::parse(recovery_key).map_err(err)?;
    let root = AeadCustody
        .recover(&bundle, &recovery)
        .map_err(|e| format!("recovery key does not open this inbox: {e}"))?;
    config.unlock = if test_key {
        Unlock::TestKey
    } else {
        Unlock::Passkey
    };
    let mut rng = os_rng().map_err(err)?;
    let salt = KeyBundle::new_prf_salt(&mut rng);
    let prf = prf_secret(config.unlock, &salt)?;
    let rewrapped = AeadCustody
        .wrap(&root, salt, &prf, &recovery, &mut rng)
        .map_err(err)?;
    // Check the state still opens before replacing anything.
    let state = home.load_state(&root)?;
    home.save_bundle(&rewrapped)?;
    home.save_config(&config)?;
    println!(
        "recovered: {} alias(es); the root key is now wrapped for the new {}",
        state.aliases.len(),
        if test_key { "test key" } else { "passkey" }
    );
    Ok(())
}

fn send_files(
    home: &Home,
    to: &str,
    via: Via,
    gateway: Option<String>,
    files: &[PathBuf],
) -> Res<()> {
    let config = home.config().ok();
    let gateway = gateway
        .or_else(|| config.as_ref().map(|c| c.gateway.clone()))
        .ok_or("no gateway: pass --gateway or run init")?;
    let admin = match (via, &config) {
        (Via::Replay, Some(c)) => Some(home.admin_token(c)?),
        (Via::Replay, None) => Some(
            std::env::var("NIDO_INBOX_ADMIN_TOKEN")
                .map_err(|_| "--via replay needs NIDO_INBOX_ADMIN_TOKEN")?,
        ),
        _ => None,
    };
    let mut rejected = 0;
    for f in files {
        let raw = std::fs::read(f).map_err(|e| format!("reading {}: {e}", f.display()))?;
        let outcome = send::send(
            &gateway,
            via,
            &send::envelope_from(&raw),
            to,
            &raw,
            admin.as_deref(),
        )?;
        match outcome {
            send::Sent::Delivered => println!("delivered  {} -> {to}", f.display()),
            send::Sent::Rejected(reason) => {
                rejected += 1;
                println!("rejected   {} -> {to}: {reason}", f.display());
            }
        }
    }
    if rejected > 0 {
        Err(format!("{rejected} message(s) rejected"))
    } else {
        Ok(())
    }
}
