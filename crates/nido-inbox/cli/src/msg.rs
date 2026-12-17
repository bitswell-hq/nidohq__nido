//! `nido-inbox msg`: Nido-to-Nido messages through the inbox's relay.
//!
//! ```sh
//! nido-inbox msg card --qr            # Bob: a single-use card to show Alice
//! nido-inbox msg add nido-card1:... --name bob
//! nido-inbox msg send bob "hello"
//! nido-inbox msg read                 # Bob: new contacts and messages
//! nido-inbox msg remove alice         # cut someone off
//! ```
//!
//! The messaging state lives in `<home>/messaging.sealed`, sealed under a key
//! derived from the inbox's root key, so it unlocks the same way the inbox does.

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Subcommand;
use nido_inbox_core::derive::messaging_state_key;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::{Inbox, Relay};
use nido_inbox_messaging::Messenger;
use nido_inbox_relay::client::HttpMailbox;

use crate::home::{Home, Res};

#[derive(Subcommand)]
pub enum MsgCommand {
    /// Make a single-use contact card for someone to import.
    Card {
        /// Also draw the card as a QR code.
        #[arg(long)]
        qr: bool,
        /// Write the card to this file instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import someone's card and say hello.
    Add {
        /// The card text, `@file` to read it from a file, or `-` for stdin.
        card: String,
        /// What to call them here.
        #[arg(long)]
        name: String,
    },
    /// Set the name people who import your cards see first.
    Name { name: String },
    /// Send a message.
    Send {
        contact: String,
        #[arg(required = true, num_args = 1..)]
        text: Vec<String>,
    },
    /// Fetch, open and acknowledge new messages.
    Read {
        /// Keep polling every this many seconds.
        #[arg(long)]
        watch: Option<u64>,
    },
    /// List contacts with their key fingerprints.
    Contacts,
    /// Show a conversation (or every conversation).
    History { contact: Option<String> },
    /// Cut a contact off: delete the mailbox they write to.
    Remove { contact: String },
    /// Show this device's key fingerprint.
    Whoami,
}

fn open(home: &Home) -> Res<Messenger> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let relay: Relay = Arc::new(HttpMailbox::new(&config.relay));
    Messenger::open(
        &home.dir.join("messaging.sealed"),
        messaging_state_key(&root),
        &config.relay,
        relay,
    )
    .map_err(|e| e.to_string())
}

fn read_card(arg: &str) -> Res<ContactCard> {
    let text = if arg == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("reading the card from stdin: {e}"))?;
        s
    } else if let Some(path) = arg.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?
    } else {
        arg.to_string()
    };
    ContactCard::parse(&text).map_err(|e| e.to_string())
}

fn qr(text: &str) -> Res<String> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build())
}

fn show(inbox: &Inbox) {
    for name in &inbox.new_contacts {
        println!("new contact: {name}");
    }
    for m in &inbox.messages {
        println!("[{}] {}", m.contact, m.text);
    }
    if inbox.skipped > 0 {
        eprintln!("skipped {} blob(s) that did not open", inbox.skipped);
    }
}

pub fn run(home: &Home, command: MsgCommand) -> Res<()> {
    let mut m = open(home)?;
    let e = |e: nido_inbox_messaging::Error| e.to_string();
    match command {
        MsgCommand::Card { qr: draw, out } => {
            let text = m.create_card().map_err(e)?.to_text();
            match out {
                Some(path) => {
                    std::fs::write(&path, &text).map_err(|e| e.to_string())?;
                    println!("card written to {} (single use)", path.display());
                }
                None => println!("{text}"),
            }
            if draw {
                println!("{}", qr(&text)?);
            }
        }
        MsgCommand::Add { card, name } => {
            let card = read_card(&card)?;
            m.add_contact(&card, &name).map_err(e)?;
            println!("added {name}; they will see you once they read their messages");
        }
        MsgCommand::Name { name } => {
            m.set_name(Some(&name)).map_err(e)?;
            println!("people who import your cards will see: {name}");
        }
        MsgCommand::Send { contact, text } => {
            let seq = m.send(&contact, &text.join(" ")).map_err(e)?;
            println!("sent to {contact} (#{seq})");
        }
        MsgCommand::Read { watch } => loop {
            let inbox = m.poll().map_err(e)?;
            show(&inbox);
            match watch {
                Some(secs) => std::thread::sleep(Duration::from_secs(secs.max(1))),
                None => {
                    if inbox.messages.is_empty() && inbox.new_contacts.is_empty() {
                        println!("no new messages");
                    }
                    break;
                }
            }
        },
        MsgCommand::Contacts => {
            let contacts = m.contacts();
            if contacts.is_empty() {
                println!("no contacts yet: nido-inbox msg card, or msg add <card>");
            }
            for c in contacts {
                println!(
                    "{:<24} {}{}",
                    c.name,
                    c.fingerprint,
                    if c.cut_off { "  (removed you)" } else { "" }
                );
            }
        }
        MsgCommand::History { contact } => {
            for msg in m.history(contact.as_deref()) {
                let who = if msg.outgoing { "me" } else { &msg.contact };
                let note = if msg.delivered {
                    ""
                } else {
                    "  (not delivered)"
                };
                println!("{} [{who}] {}{note}", msg.sent_at, msg.text);
            }
        }
        MsgCommand::Remove { contact } => {
            m.remove_contact(&contact).map_err(e)?;
            println!("removed {contact}: their mailbox is deleted, nothing more arrives");
        }
        MsgCommand::Whoami => {
            println!(
                "{}  {}",
                m.name().unwrap_or("(no name set)"),
                m.fingerprint()
            );
        }
    }
    Ok(())
}
