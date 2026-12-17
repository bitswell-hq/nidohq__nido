//! `nido-inbox msg`: Nido-to-Nido messages through the inbox's relay.
//!
//! ```sh
//! nido-inbox msg card --qr            # Bob: a single-use card to show Alice
//! nido-inbox msg add nido-card1:... --name bob
//! nido-inbox msg send bob "hello"
//! nido-inbox msg read                 # Bob: new contacts and messages
//! nido-inbox msg send alice "yes" --reply 1a2b3c4d
//! nido-inbox msg react alice 1a2b3c4d 👍
//! nido-inbox msg edit bob 5e6f7a8b "hello again"
//! nido-inbox msg delete bob 5e6f7a8b
//! nido-inbox msg timer bob 1d         # disappearing messages (off by default)
//! nido-inbox msg receipts off         # read receipts (on by default)
//! nido-inbox msg remove alice         # cut someone off
//!
//! nido-inbox --home new msg link-card --out link.txt   # a second device
//! nido-inbox msg link @link.txt --history transfer      # on the first; or fresh
//! nido-inbox --home new msg read                        # contacts (and history) arrive
//! ```
//!
//! Messages are named by the first 8 hex digits of their id (`#1a2b3c4d`),
//! shown by `read` and `history`; any unique prefix of 4 or more works.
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
use nido_inbox_messaging::chat::{format_duration, parse_duration};
use nido_inbox_messaging::messenger::{Inbox, Relay};
use nido_inbox_messaging::{ChatMessage, History, Messenger, ReceiptKind, Update};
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
        /// Reply to this message (its id or a prefix of it).
        #[arg(long)]
        reply: Option<String>,
    },
    /// React to a message, or take your reaction back with --remove.
    React {
        contact: String,
        message: String,
        #[arg(required_unless_present = "remove")]
        emoji: Option<String>,
        #[arg(long, conflicts_with = "emoji")]
        remove: bool,
    },
    /// Change the text of a message you sent (within 24 hours).
    Edit {
        contact: String,
        message: String,
        #[arg(required = true, num_args = 1..)]
        text: Vec<String>,
    },
    /// Delete a message you sent, for everyone (within 24 hours).
    Delete { contact: String, message: String },
    /// Disappearing messages for a conversation: `off`, or a time such as
    /// 30s, 5m, 8h, 1d, 1w. Both sides follow it.
    Timer { contact: String, time: String },
    /// Read receipts: `on` (the default) or `off`. Off, you send none and see
    /// none. Delivery receipts are always sent.
    Receipts { state: Option<String> },
    /// Fetch, open and acknowledge new messages, and mark them read.
    Read {
        /// Keep polling every this many seconds.
        #[arg(long)]
        watch: Option<u64>,
        /// Leave them unread: no read receipt, no disappearing timer started.
        #[arg(long)]
        keep_unread: bool,
    },
    /// List contacts with their key fingerprints.
    Contacts,
    /// Show a conversation (or every conversation).
    History { contact: Option<String> },
    /// Cut a contact off: delete the mailbox they write to.
    Remove { contact: String },
    /// Show this device's key fingerprint.
    Whoami,
    /// On a new device: a single-use card that links it to an existing one.
    LinkCard {
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// On an existing device: link the device that made this card. It gets
    /// your contacts and settings, and with `--history transfer` every
    /// message too; with `fresh` its history starts empty.
    Link {
        /// The link card, `@file`, or `-` for stdin.
        card: String,
        #[arg(long, value_parser = ["transfer", "fresh"])]
        history: String,
    },
    /// List your other linked devices.
    Devices,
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

/// A message's short name: the first 8 hex digits of its id.
fn short(id: &str) -> String {
    format!("#{}", &id[..id.len().min(8)])
}

/// `[who] (re #target) text  #id`: the form `read` prints and scripts match.
fn line(who: &str, m: &ChatMessage) -> String {
    let reply = m
        .reply_to
        .as_deref()
        .map(|r| format!("(re {}) ", short(r)))
        .unwrap_or_default();
    format!("[{who}] {reply}{}  {}", m.text, short(&m.id))
}

fn describe(u: &Update) -> String {
    match u {
        Update::Reaction {
            contact,
            target,
            emoji: Some(e),
        } => {
            format!("{contact} reacted {e} to {}", short(target))
        }
        Update::Reaction {
            contact,
            target,
            emoji: None,
        } => {
            format!("{contact} took back their reaction to {}", short(target))
        }
        Update::Edit {
            contact,
            target,
            text,
        } => {
            format!("{contact} edited {}: {text}", short(target))
        }
        Update::Delete { contact, target } => format!("{contact} deleted {}", short(target)),
        Update::Receipt {
            contact,
            receipt,
            ids,
        } => {
            let ids: Vec<_> = ids.iter().map(|i| short(i)).collect();
            let what = match receipt {
                ReceiptKind::Delivered => "received",
                ReceiptKind::Read => "read",
            };
            format!("{contact} {what} {}", ids.join(" "))
        }
        Update::Timer {
            contact,
            expires_in: Some(s),
        } => {
            format!(
                "{contact} set disappearing messages to {}",
                format_duration(*s)
            )
        }
        Update::Timer {
            contact,
            expires_in: None,
        } => {
            format!("{contact} turned off disappearing messages")
        }
        Update::DeviceAdded { contact, fingerprint } => {
            format!("{contact} connected another device: {fingerprint}")
        }
        Update::Linked { fingerprint, contacts, messages } => format!(
            "linked to your device {fingerprint}: {contacts} contact(s), {messages} message(s) restored"
        ),
        Update::Introduced { contacts } => {
            format!("your new device was introduced to {contacts} contact(s)")
        }
    }
}

fn show(inbox: &Inbox) {
    for name in &inbox.new_contacts {
        println!("new contact: {name}");
    }
    for m in &inbox.messages {
        // Outgoing: a copy of what another of our devices sent.
        let who = if m.outgoing {
            format!("me to {}", m.contact)
        } else {
            m.contact.clone()
        };
        println!("{}", line(&who, m));
    }
    for u in &inbox.updates {
        println!("{}", describe(u));
    }
    if inbox.skipped > 0 {
        eprintln!("skipped {} blob(s) that did not open", inbox.skipped);
    }
    if inbox.unsupported > 0 {
        eprintln!(
            "{} message(s) of a kind this version does not show; update to see them",
            inbox.unsupported
        );
    }
}

fn status(m: &ChatMessage, now: u64) -> String {
    let mut notes = Vec::new();
    if m.edited && !m.deleted {
        notes.push("edited".to_string());
    }
    if m.outgoing && !m.deleted {
        notes.push(
            match (m.delivered, m.receipt) {
                (false, _) => "not delivered",
                (true, None) => "sent",
                (true, Some(ReceiptKind::Delivered)) => "received",
                (true, Some(ReceiptKind::Read)) => "read",
            }
            .to_string(),
        );
    }
    match m.expires_at {
        Some(t) => notes.push(format!(
            "disappears in {}",
            format_duration(t.saturating_sub(now).max(1))
        )),
        None if m.expires_in.is_some() => notes.push("disappears once read".to_string()),
        None => {}
    }
    let mut out = String::new();
    if !m.reactions.is_empty() {
        let r: Vec<_> = m
            .reactions
            .iter()
            .map(|r| format!("{} {}", if r.from_me { "me" } else { &m.contact }, r.emoji))
            .collect();
        out.push_str(&format!("  [{}]", r.join(", ")));
    }
    if !notes.is_empty() {
        out.push_str(&format!("  ({})", notes.join(", ")));
    }
    out
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        MsgCommand::Send {
            contact,
            text,
            reply,
        } => {
            let sent = m
                .send_text(&contact, &text.join(" "), reply.as_deref())
                .map_err(e)?;
            println!("sent to {contact} {}", short(&sent.id));
        }
        MsgCommand::React {
            contact,
            message,
            emoji,
            remove,
        } => {
            let emoji = if remove { None } else { emoji };
            m.react(&contact, &message, emoji.as_deref()).map_err(e)?;
            match emoji {
                Some(emoji) => println!("reacted {emoji}"),
                None => println!("reaction taken back"),
            }
        }
        MsgCommand::Edit {
            contact,
            message,
            text,
        } => {
            m.edit(&contact, &message, &text.join(" ")).map_err(e)?;
            println!("edited");
        }
        MsgCommand::Delete { contact, message } => {
            m.delete(&contact, &message).map_err(e)?;
            println!("deleted for everyone");
        }
        MsgCommand::Timer { contact, time } => {
            let secs = match time.as_str() {
                "off" => None,
                t => Some(parse_duration(t).ok_or(format!(
                    "{t} is not a time: use off, or a number with s, m, h, d or w"
                ))?),
            };
            m.set_disappearing(&contact, secs).map_err(e)?;
            match secs {
                Some(s) => println!(
                    "disappearing messages with {contact}: {}",
                    format_duration(s)
                ),
                None => println!("disappearing messages with {contact}: off"),
            }
        }
        MsgCommand::Receipts { state } => {
            match state.as_deref() {
                Some("on") => m.set_read_receipts(true).map_err(e)?,
                Some("off") => m.set_read_receipts(false).map_err(e)?,
                Some(other) => return Err(format!("{other}: say on or off")),
                None => {}
            }
            println!(
                "read receipts: {}",
                if m.read_receipts() { "on" } else { "off" }
            );
        }
        MsgCommand::Read { watch, keep_unread } => loop {
            let inbox = m.poll().map_err(e)?;
            show(&inbox);
            if !keep_unread {
                let mut seen: Vec<&str> =
                    inbox.messages.iter().map(|x| x.contact.as_str()).collect();
                seen.dedup();
                for contact in seen {
                    m.mark_read(contact).map_err(e)?;
                }
            }
            match watch {
                Some(secs) => std::thread::sleep(Duration::from_secs(secs.max(1))),
                None => {
                    if inbox.messages.is_empty()
                        && inbox.new_contacts.is_empty()
                        && inbox.updates.is_empty()
                    {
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
                let timer = c
                    .expires_in
                    .map(|s| format!("  (disappearing: {})", format_duration(s)))
                    .unwrap_or_default();
                println!(
                    "{:<24} {}{}{timer}",
                    c.name,
                    c.fingerprint,
                    if c.cut_off { "  (removed you)" } else { "" }
                );
            }
        }
        MsgCommand::History { contact } => {
            let at = now();
            for msg in m.history(contact.as_deref()) {
                if msg.notice {
                    println!("{} -- {}", msg.sent_at, msg.text);
                    continue;
                }
                let who = if msg.outgoing { "me" } else { &msg.contact };
                let mut shown = msg.clone();
                if msg.deleted {
                    shown.text = "(deleted)".into();
                }
                println!("{} {}{}", msg.sent_at, line(who, &shown), status(&msg, at));
            }
        }
        MsgCommand::Remove { contact } => {
            m.remove_contact(&contact).map_err(e)?;
            println!("removed {contact}: their mailbox is deleted, nothing more arrives");
        }
        MsgCommand::LinkCard { qr: draw, out } => {
            let text = m.link_card().map_err(e)?.to_text();
            match out {
                Some(path) => {
                    std::fs::write(&path, &text).map_err(|e| e.to_string())?;
                    println!("link card written to {} (single use)", path.display());
                }
                None => println!("{text}"),
            }
            if draw {
                println!("{}", qr(&text)?);
            }
        }
        MsgCommand::Link { card, history } => {
            let card = read_card(&card)?;
            let history = if history == "transfer" {
                History::Transfer
            } else {
                History::Fresh
            };
            m.link_device(&card, history).map_err(e)?;
            println!(
                "linked {}: it restores {} once it reads its messages",
                nido_inbox_messaging::messenger::fingerprint(&card.identity_key),
                match history {
                    History::Transfer => "your contacts and history",
                    History::Fresh => "your contacts",
                }
            );
        }
        MsgCommand::Devices => {
            let devices = m.devices();
            println!("this device  {}", m.fingerprint());
            for d in devices {
                println!(
                    "linked       {}{}",
                    d.fingerprint,
                    if d.cut_off { "  (unlinked)" } else { "" }
                );
            }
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
