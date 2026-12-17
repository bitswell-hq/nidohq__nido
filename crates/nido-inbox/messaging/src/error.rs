use std::fmt;

/// Everything that can go wrong in messaging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A relay, sealing or randomness failure from the inbox core.
    Core(nido_inbox_core::Error),
    /// The session layer refused: a bad key, a message that does not open.
    Session(String),
    /// Text that is not a contact card.
    BadCard(&'static str),
    /// The card was already answered, or its maker withdrew it.
    CardUsed,
    /// Someone already used this invite link.
    InviteUsed,
    /// The invite link's deadline has passed.
    InviteExpired,
    /// A contact name that is empty, too long, or has control characters.
    BadName,
    /// No contact by this name.
    UnknownContact(String),
    /// A contact by this name already exists.
    DuplicateContact(String),
    /// The contact's mailbox is gone: they removed you.
    CutOff(String),
    /// The local state file could not be read, opened or written.
    Storage(String),
    /// No message (or more than one) in the conversation has this id prefix.
    UnknownMessage(String),
    /// A reply, reaction, edit or delete the conversation does not allow.
    NotAllowed(String),
    /// On a newly linked device: the contact has not connected to it yet.
    NotConnected(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<nido_inbox_core::Error> for Error {
    fn from(e: nido_inbox_core::Error) -> Self {
        Error::Core(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Core(e) => write!(f, "{e}"),
            Error::Session(e) => write!(f, "session: {e}"),
            Error::BadCard(why) => write!(f, "not a contact card: {why}"),
            Error::BadName => write!(
                f,
                "a contact name is 1 to 64 characters, no control characters"
            ),
            Error::CardUsed => write!(f, "this card was already used or withdrawn"),
            Error::InviteUsed => write!(f, "this invite link was already used"),
            Error::InviteExpired => write!(f, "this invite link has expired"),
            Error::UnknownContact(n) => write!(f, "no contact named {n}"),
            Error::DuplicateContact(n) => write!(f, "a contact named {n} already exists"),
            Error::CutOff(n) => write!(
                f,
                "{n}'s mailbox is gone: they removed you, so the message was not delivered"
            ),
            Error::Storage(e) => write!(f, "state: {e}"),
            Error::UnknownMessage(id) => {
                write!(f, "no single message in this conversation has the id {id}")
            }
            Error::NotAllowed(why) => write!(f, "{why}"),
            Error::NotConnected(n) => write!(
                f,
                "{n} has not connected to this device yet: they will once they next read their messages"
            ),
        }
    }
}

impl std::error::Error for Error {}
