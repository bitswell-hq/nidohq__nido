//! Who may change the routing table.
//!
//! The real gate is a Perch grant on the user's account: creating an alias or
//! revoking one is an action the grant must allow. Until that is wired, the
//! [`MockGrantChecker`] stand-in accepts one shared bearer credential.

#[cfg(feature = "test-stand-ins")]
use crate::mailbox::{Token, TokenHash};
use crate::Result;

/// An action on the gateway's routing table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboxAction {
    CreateAlias {
        local: String,
    },
    RevokeAlias {
        local: String,
    },
    /// Hand a raw message to the gateway outside SMTP (a replayed message
    /// for a live check).
    ReplayMail,
}

pub trait GrantChecker {
    /// `Ok(())` when `credential` allows `action`, else
    /// [`crate::Error::Unauthorized`].
    fn check(&self, credential: &str, action: &InboxAction) -> Result<()>;
}

/// Accepts one shared bearer token (hex) for every action. Stands in for a
/// Perch grant check; it cannot tell one user from another.
#[cfg(feature = "test-stand-ins")]
#[derive(Clone, Debug)]
pub struct MockGrantChecker {
    token: TokenHash,
}

#[cfg(feature = "test-stand-ins")]
impl MockGrantChecker {
    pub fn new(token: &Token) -> Self {
        Self {
            token: token.hash(),
        }
    }
}

#[cfg(feature = "test-stand-ins")]
impl GrantChecker for MockGrantChecker {
    fn check(&self, credential: &str, _action: &InboxAction) -> Result<()> {
        let presented = Token::from_hex(credential).map_err(|_| crate::Error::Unauthorized)?;
        if self.token.matches(&presented) {
            Ok(())
        } else {
            Err(crate::Error::Unauthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;
    use crate::Error;

    #[test]
    fn mock_checker_accepts_only_its_token() {
        let mut rng = rng_from_seed([2; 32]);
        let token = Token::generate(&mut rng);
        let checker = MockGrantChecker::new(&token);
        let action = InboxAction::CreateAlias {
            local: "quiet-otter-42".into(),
        };
        checker.check(&token.to_hex(), &action).unwrap();
        let other = Token::generate(&mut rng);
        assert_eq!(
            checker.check(&other.to_hex(), &action),
            Err(Error::Unauthorized)
        );
        assert_eq!(checker.check("", &action), Err(Error::Unauthorized));
    }
}
