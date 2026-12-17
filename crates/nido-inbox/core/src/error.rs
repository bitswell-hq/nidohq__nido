use std::fmt;

/// Everything that can go wrong in the inbox core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Opening failed: the wrong key or secret, or the data was altered.
    Decrypt,
    /// Sealing or wrapping failed.
    Encrypt,
    /// Input that does not have the expected shape.
    Malformed(&'static str),
    /// An address that is not a valid alias on the configured mail domain.
    InvalidAddress(String),
    /// No route for this alias.
    UnknownAlias,
    /// The alias exists but was revoked; mail to it bounces.
    AliasRevoked,
    /// The mail is larger than the gateway seals.
    TooLarge { size: usize, limit: usize },
    /// A token or grant was missing or wrong.
    Unauthorized,
    /// No such mailbox.
    NotFound,
    /// The mailbox or alias already exists with different settings.
    Conflict,
    /// The mailbox takes no more writes: its write limit is used up.
    UsedUp,
    /// The mailbox takes no more writes: its write deadline has passed.
    Expired,
    /// The randomness source failed.
    Randomness,
    /// A relay or gateway call failed (client side).
    Transport(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decrypt => write!(f, "could not open: wrong key or altered data"),
            Error::Encrypt => write!(f, "could not seal"),
            Error::Malformed(what) => write!(f, "malformed {what}"),
            Error::InvalidAddress(a) => write!(f, "not a valid alias address: {a}"),
            Error::UnknownAlias => write!(f, "unknown alias"),
            Error::AliasRevoked => write!(f, "alias revoked"),
            Error::TooLarge { size, limit } => {
                write!(f, "message is {size} bytes; the limit is {limit}")
            }
            Error::Unauthorized => write!(f, "unauthorized"),
            Error::NotFound => write!(f, "not found"),
            Error::Conflict => write!(f, "already exists"),
            Error::UsedUp => write!(f, "this mailbox takes no more writes: already used"),
            Error::Expired => write!(f, "this mailbox takes no more writes: expired"),
            Error::Randomness => write!(f, "randomness source failed"),
            Error::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for Error {}
