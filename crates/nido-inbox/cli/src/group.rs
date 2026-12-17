//! `nido-inbox group`: MLS group chats over the relay (see
//! `spec/inbox-groups.md`). The group state is sealed in
//! `<home>/groups.sealed` under a key derived from the root key.

use clap::Subcommand;
use nido_inbox_core::derive::groups_state_key;
use nido_inbox_groups::{link_relay, Book, Event, SealedFile};
use nido_inbox_relay::client::HttpMailbox;

use crate::home::{Home, Res};
use crate::now;

#[derive(Subcommand)]
pub enum GroupCommand {
    /// Start a group with you alone in it.
    Create {
        name: String,
        /// Your name in this group, as other members will see it.
        #[arg(long = "as")]
        identity: String,
    },
    /// Make an invite link for a group you created.
    Invite {
        name: String,
        /// Hours the link stays good for.
        #[arg(long, default_value_t = 168)]
        expires_in_hours: u64,
        /// How many people the link can admit (default: any number).
        #[arg(long)]
        uses: Option<u32>,
    },
    /// Ask to join a group through an invite link.
    Join {
        link: String,
        /// Your name in this group, as other members will see it.
        #[arg(long = "as")]
        identity: String,
        /// Your local name for the group (default: the inviter's).
        #[arg(long)]
        name: Option<String>,
    },
    /// Admit everyone who asked to join through this group's links.
    Add { name: String },
    /// Remove a member; the group moves somewhere they cannot follow.
    Remove { name: String, member: String },
    /// Send a message to the group.
    Send { name: String, text: String },
    /// Read what is new in a group.
    Read { name: String },
    /// Who is in a group.
    Members { name: String },
    /// Your groups and pending joins.
    List,
}

fn show(name: &str, events: &[Event]) {
    for e in events {
        println!("[{name}] {e}");
    }
}

pub fn run(home: &Home, command: GroupCommand) -> Res<()> {
    let config = home.config()?;
    let root = home.unlock(&config)?;
    let file = SealedFile::new(&home.dir.join("groups.sealed"), groups_state_key(&root));
    let mut book = Book::load(&file)?;
    let client_for = |book: &Book, name: &str| book.relay(name).map(|r| HttpMailbox::new(&r));
    let result = match command {
        GroupCommand::Create { name, identity } => {
            let client = HttpMailbox::new(&config.relay);
            book.create(&name, &identity, &config.relay, &client)?;
            println!("created {name}; you are {identity}");
            Ok(())
        }
        GroupCommand::Invite {
            name,
            expires_in_hours,
            uses,
        } => {
            let client = client_for(&book, &name)?;
            let link = book.invite(&name, now(), now() + expires_in_hours * 3600, uses, &client)?;
            println!("{link}");
            Ok(())
        }
        GroupCommand::Join {
            link,
            identity,
            name,
        } => {
            let client = HttpMailbox::new(&link_relay(&link)?);
            let name = book.join(&link, &identity, name.as_deref(), now(), &client)?;
            println!("asked to join {name} as {identity}; `nido-inbox group read {name}` once a member adds you");
            Ok(())
        }
        GroupCommand::Add { name } => {
            let client = client_for(&book, &name)?;
            let r = book.add(&name, &client)?;
            show(&name, &r.events);
            if r.added.is_empty() {
                println!("nobody new to add");
            } else {
                println!("added to {name}: {}", r.added.join(", "));
            }
            for who in &r.refused {
                println!("refused: {who}");
            }
            Ok(())
        }
        GroupCommand::Remove { name, member } => {
            let client = client_for(&book, &name)?;
            let events = book.remove(&name, &member, &client)?;
            show(&name, &events);
            println!("removed {member} from {name}; the group moved to a new room");
            Ok(())
        }
        GroupCommand::Send { name, text } => {
            let client = client_for(&book, &name)?;
            let events = book.send(&name, &text, &client);
            // Save what was read even if sending failed.
            let events = match events {
                Ok(e) => e,
                Err(e) => {
                    book.save(&file)?;
                    return Err(e);
                }
            };
            show(&name, &events);
            println!("sent to {name}");
            Ok(())
        }
        GroupCommand::Read { name } => {
            let client = client_for(&book, &name)?;
            let events = book.read(&name, &client)?;
            if events.is_empty() {
                println!("[{name}] nothing new");
            }
            show(&name, &events);
            Ok(())
        }
        GroupCommand::Members { name } => {
            for m in book.members(&name)? {
                println!("{m}");
            }
            Ok(())
        }
        GroupCommand::List => {
            let groups = book.list();
            if groups.is_empty() {
                println!("no groups yet: nido-inbox group create <name> --as <you>");
            }
            for g in groups {
                println!(
                    "{:<20} {:<8} as {:<16} {} member(s), epoch {}",
                    g.name, g.state, g.identity, g.members, g.epoch
                );
            }
            Ok(())
        }
    };
    book.save(&file)?;
    result
}
