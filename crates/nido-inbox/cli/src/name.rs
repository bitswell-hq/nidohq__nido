//! `nido-inbox name`: a mailbox published next to a Nido name, and writing to
//! one found by name.
//!
//! The record itself goes on chain with `stellar contract invoke` (see
//! `scripts/name-record-testnet.sh`); this side makes the mailbox and the
//! record, and seals and delivers mail to a record looked up by name.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use nido_inbox_core::alias::AliasStatus;
use nido_inbox_core::derive::mailbox_read_token;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId};
use nido_inbox_core::name::{is_valid_name, NameMailbox, NameRecord};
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
        /// Send these .eml files as they are instead.
        files: Vec<PathBuf>,
    },
}

pub fn run(home: &Home, command: NameCommand) -> Res<()> {
    match command {
        NameCommand::Publish { name, hex, out } => publish(home, &name, hex, out.as_deref()),
        NameCommand::List => list(home),
        NameCommand::Send {
            record,
            from,
            subject,
            text,
            files,
        } => send(&record, &from, &subject, &text, &files),
    }
}

fn publish(home: &Home, name: &str, as_hex: bool, out: Option<&Path>) -> Res<()> {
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
        Some(e) => e,
        None => {
            let mailbox = MailboxId::generate(&mut os_rng().map_err(err)?);
            let record = NameRecord::new(&root, name, &config.relay, &mailbox).map_err(err)?;
            HttpMailbox::new(&config.relay)
                .create(
                    &mailbox,
                    &mailbox_read_token(&root, &mailbox).hash(),
                    &record.write_token.hash(),
                )
                .map_err(|e| format!("registering the name's mailbox: {e}"))?;
            let entry = NameMailbox {
                name: name.into(),
                mailbox_id: mailbox,
                relay: config.relay.clone(),
                created_at: now(),
                status: AliasStatus::Active,
                read_up_to: 0,
            };
            state.names.push(entry.clone());
            home.save_state(&root, &state)?;
            entry
        }
    };
    let record = NameRecord::new(&root, name, &entry.relay, &entry.mailbox_id).map_err(err)?;
    let bytes = record.to_bytes();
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
        println!("{:<16} {:<8} {}", n.name, status, n.relay);
    }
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

fn send(record: &str, from: &str, subject: &str, text: &str, files: &[PathBuf]) -> Res<()> {
    let record = read_record(record)?;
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
            .put(&record.mailbox, &record.write_token, &sealed)
            .map_err(|e| format!("delivering to {}: {e}", record.name))?;
        println!(
            "delivered to {}: message #{seq}, {} sealed bytes",
            record.name,
            sealed.len()
        );
    }
    Ok(())
}
