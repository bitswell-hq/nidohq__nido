//! `nido-inbox name`: a mailbox published next to a Nido name, and writing to
//! one found by name.
//!
//! The record itself goes on chain with `stellar contract invoke` (see
//! `scripts/name-record-testnet.sh`); this side makes the mailbox and the
//! record, and seals and delivers mail to a record looked up by name.
//!
//! A gated mailbox (`publish --grants C...`) publishes no write token. The
//! owner runs `grant` once per contact, puts the printed token hash on chain
//! with the contract's `grant`, and hands the contact the token; `revoke` on
//! chain stops that contact's delivery.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use nido_inbox_core::alias::AliasStatus;
use nido_inbox_core::derive::mailbox_read_token;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::name::{
    is_valid_name, name_write_token, GrantedWriter, NameMailbox, NameRecord,
};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::{HpkeSealer, MailSealer};
use nido_inbox_relay::client::HttpMailbox;

use crate::home::{Home, Res};
use crate::{err, now};

#[derive(Subcommand)]
pub enum NameCommand {
    /// Make (or show again) the mailbox and record for one of your Nido
    /// names. Prints the record to publish on chain.
    Publish {
        name: String,
        /// Print the record as hex, as `stellar contract invoke` takes bytes.
        #[arg(long)]
        hex: bool,
        /// Write the record here instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Make a gated mailbox whose write grants live in this contract
        /// (`C...`). The relay must check grants (`--grants-rpc`).
        #[arg(long)]
        grants: Option<String>,
    },
    /// Hand a contact their own write token for a gated name. Prints JSON:
    /// the token (for the contact) and its hash (for the grant on chain).
    Grant {
        name: String,
        /// Who the token is for. Stays on this device.
        #[arg(long)]
        label: String,
    },
    /// List the names this inbox publishes a mailbox for.
    List,
    /// Seal a message to a name record and deliver it. Needs no inbox of
    /// your own.
    Send {
        /// The record: JSON, hex (as the chain returns it), @FILE, or - for
        /// standard input.
        #[arg(long)]
        record: String,
        /// Who it is from (a display name; not verified).
        #[arg(long, default_value = "someone")]
        from: String,
        #[arg(long, default_value = "")]
        subject: String,
        /// The message text. Ignored when .eml files are given.
        #[arg(long, default_value = "")]
        text: String,
        /// The write token the owner gave you, for a gated name.
        #[arg(long, env = "NIDO_INBOX_WRITE_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Send these .eml files as they are instead.
        files: Vec<PathBuf>,
    },
}

pub fn run(home: &Home, command: NameCommand) -> Res<()> {
    match command {
        NameCommand::Publish {
            name,
            hex,
            out,
            grants,
        } => publish(home, &name, hex, out.as_deref(), grants.as_deref()),
        NameCommand::Grant { name, label } => grant(home, &name, &label),
        NameCommand::List => list(home),
        NameCommand::Send {
            record,
            from,
            subject,
            text,
            token,
            files,
        } => send(&record, &from, &subject, &text, token.as_deref(), &files),
    }
}

fn record_for(root: &nido_inbox_core::keys::RootKey, entry: &NameMailbox) -> Res<NameRecord> {
    match &entry.grants {
        Some(c) => NameRecord::gated(root, &entry.name, &entry.relay, &entry.mailbox_id, c),
        None => NameRecord::new(root, &entry.name, &entry.relay, &entry.mailbox_id),
    }
    .map_err(err)
}

fn publish(
    home: &Home,
    name: &str,
    as_hex: bool,
    out: Option<&Path>,
    grants: Option<&str>,
) -> Res<()> {
    if !is_valid_name(name) {
        return Err(format!(
            "{name:?} is not a Nido name: 1 to 15 of a-z and 0-9, starting with a letter"
        ));
    }
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let mut state = home.load_state(&root)?;
    let existing = state
        .names
        .iter()
        .find(|n| n.name == name && n.status == AliasStatus::Active)
        .cloned();
    let entry = match existing {
        Some(e) if e.grants.as_deref() != grants => {
            return Err(format!(
                "{name} already has a {} mailbox",
                if e.grants.is_some() { "gated" } else { "open" }
            ))
        }
        Some(e) => e,
        None => {
            let mailbox = MailboxId::generate(&mut os_rng().map_err(err)?);
            let relay = HttpMailbox::new(&config.relay);
            let read = mailbox_read_token(&root, &mailbox).hash();
            match grants {
                Some(c) => relay.create_gated(&mailbox, &read, c),
                None => relay.create(&mailbox, &read, &name_write_token(&root, &mailbox).hash()),
            }
            .map_err(|e| format!("registering the name's mailbox: {e}"))?;
            let entry = NameMailbox {
                name: name.into(),
                mailbox_id: mailbox,
                relay: config.relay.clone(),
                created_at: now(),
                status: AliasStatus::Active,
                read_up_to: 0,
                grants: grants.map(str::to_string),
                writers: vec![],
            };
            state.names.push(entry.clone());
            home.save_state(&root, &state)?;
            entry
        }
    };
    let bytes = record_for(&root, &entry)?.to_bytes();
    let text = if as_hex {
        hex::encode(&bytes)
    } else {
        String::from_utf8(bytes).expect("JSON is UTF-8")
    };
    match out {
        Some(path) => std::fs::write(path, text + "\n")
            .map_err(|e| format!("writing {}: {e}", path.display()))?,
        None => println!("{text}"),
    }
    Ok(())
}

fn list(home: &Home) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let state = home.load_state(&root)?;
    if state.names.is_empty() {
        println!("no names yet: nido-inbox name publish <name>");
    }
    for n in &state.names {
        let status = match n.status {
            AliasStatus::Active => "active",
            AliasStatus::Revoked => "retired",
        };
        let kind = if n.grants.is_some() { "gated" } else { "open" };
        println!("{:<16} {:<8} {:<6} {}", n.name, status, kind, n.relay);
        for w in &n.writers {
            println!("    granted {:<20} {}", w.label, w.token_hash.to_hex());
        }
    }
    Ok(())
}

fn grant(home: &Home, name: &str, label: &str) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let mut state = home.load_state(&root)?;
    let entry = state
        .names
        .iter_mut()
        .find(|n| n.name == name && n.status == AliasStatus::Active)
        .ok_or_else(|| format!("no published name {name}"))?;
    if entry.grants.is_none() {
        return Err(format!(
            "{name} is an open mailbox: anyone with its record writes; publish with --grants to gate it"
        ));
    }
    let token = Token::generate(&mut os_rng().map_err(err)?);
    entry.writers.push(GrantedWriter {
        label: label.into(),
        token_hash: token.hash(),
        created_at: now(),
    });
    let out = serde_json::json!({
        "name": name,
        "label": label,
        "mailbox": entry.mailbox_id.to_hex(),
        "grants": entry.grants,
        "token": token.to_hex(),
        "token_hash": token.hash().to_hex(),
    });
    home.save_state(&root, &state)?;
    println!("{out}");
    Ok(())
}

/// A record given as JSON, as hex of the JSON, from a file, or on stdin.
fn read_record(arg: &str) -> Res<NameRecord> {
    let raw = if arg == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("reading the record: {e}"))?;
        s
    } else if let Some(path) = arg.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?
    } else {
        arg.to_string()
    };
    let raw = raw.trim().trim_matches('"');
    let bytes = if raw.starts_with('{') {
        raw.as_bytes().to_vec()
    } else {
        hex::decode(raw).map_err(|_| "the record is neither JSON nor hex".to_string())?
    };
    NameRecord::from_bytes(&bytes).map_err(|e| format!("not a name record: {e}"))
}

fn send(
    record: &str,
    from: &str,
    subject: &str,
    text: &str,
    token: Option<&str>,
    files: &[PathBuf],
) -> Res<()> {
    let record = read_record(record)?;
    let write = match (&record.write_token, token) {
        (_, Some(t)) => Token::from_hex(t.trim()).map_err(|_| "--token must be 64 hex".to_string())?,
        (Some(t), None) => t.clone(),
        (None, None) => {
            return Err(format!(
                "{} takes mail only from writers it granted: pass the token its owner gave you (--token)",
                record.name
            ))
        }
    };
    let messages: Vec<Vec<u8>> = if files.is_empty() {
        let clean = |s: &str| s.replace(['\r', '\n'], " ");
        vec![format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\n\r\n{}\r\n",
            clean(from),
            record.name,
            clean(subject),
            text
        )
        .into_bytes()]
    } else {
        files
            .iter()
            .map(|f| std::fs::read(f).map_err(|e| format!("reading {}: {e}", f.display())))
            .collect::<Res<_>>()?
    };
    let relay = HttpMailbox::new(&record.relay);
    let mut rng = os_rng().map_err(err)?;
    for m in &messages {
        let sealed = HpkeSealer
            .seal(&record.public_key, &record.aad(), m, &mut rng)
            .map_err(err)?;
        let seq = relay
            .put(&record.mailbox, &write, &sealed)
            .map_err(|e| format!("delivering to {}: {e}", record.name))?;
        println!(
            "delivered to {}: message #{seq}, {} sealed bytes",
            record.name,
            sealed.len()
        );
    }
    Ok(())
}
