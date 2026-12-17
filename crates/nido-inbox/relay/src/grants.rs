//! Write grants on chain: a gated mailbox takes a message only while the
//! writer's token is granted in the mailbox's grants contract
//! (`contracts/inbox-record`, `grant` / `revoke`).
//!
//! The relay reads the grant's ledger entry directly with Soroban RPC's
//! `getLedgerEntries`: the contract keeps one persistent entry per live
//! grant, keyed `Grant(mailbox id, sha256(token))`, and removes it on
//! revoke. No transaction is built or signed, and nothing is cached, so a
//! revoke takes effect on the next write after the ledger that holds it.

use std::str::FromStr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nido_inbox_core::mailbox::{MailboxId, TokenHash};
use nido_inbox_core::{Error, Result};
use stellar_xdr::{
    ContractDataDurability, LedgerKey, LedgerKeyContractData, Limits, ScAddress, ScBytes, ScVal,
    ScVec, WriteXdr,
};

/// Answers whether a token may write to a gated mailbox.
pub trait GrantLookup: Send {
    fn is_granted(&self, contract: &str, mailbox: &MailboxId, token: &TokenHash) -> Result<bool>;
}

/// Checks that `contract` is a contract address (`C...`).
pub fn check_contract(contract: &str) -> Result<()> {
    match ScAddress::from_str(contract) {
        Ok(ScAddress::Contract(_)) => Ok(()),
        _ => Err(Error::Malformed("grants contract address")),
    }
}

/// The ledger key of the grant entry, base64 XDR as RPC takes it.
pub fn grant_ledger_key(contract: &str, mailbox: &MailboxId, token: &TokenHash) -> Result<String> {
    let address =
        ScAddress::from_str(contract).map_err(|_| Error::Malformed("grants contract address"))?;
    let bytes = |b: Vec<u8>| -> Result<ScVal> {
        Ok(ScVal::Bytes(ScBytes(
            b.try_into().map_err(|_| Error::Malformed("grant key"))?,
        )))
    };
    let hash = hex::decode(token.to_hex()).expect("hex from to_hex");
    // `Key::Grant(BytesN<32>, BytesN<32>)`: a contracttype enum variant with
    // fields is a vector of its name and the fields.
    let key = ScVal::Vec(Some(ScVec(
        vec![
            ScVal::Symbol("Grant".try_into().expect("a valid symbol")),
            bytes(mailbox.as_bytes().to_vec())?,
            bytes(hash)?,
        ]
        .try_into()
        .map_err(|_| Error::Malformed("grant key"))?,
    )));
    let ledger_key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: address,
        key,
        durability: ContractDataDurability::Persistent,
    });
    let xdr = ledger_key
        .to_xdr(Limits::none())
        .map_err(|_| Error::Malformed("grant key"))?;
    Ok(STANDARD.encode(xdr))
}

/// [`GrantLookup`] over a Soroban RPC endpoint.
pub struct SorobanGrants {
    rpc: String,
    agent: ureq::Agent,
}

impl SorobanGrants {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc: rpc_url.to_string(),
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(10)))
                .http_status_as_error(false)
                .build()
                .into(),
        }
    }
}

#[derive(serde::Deserialize)]
struct RpcReply {
    result: Option<Entries>,
    error: Option<serde_json::Value>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entries {
    #[serde(default)]
    entries: Vec<Entry>,
    latest_ledger: u64,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    live_until_ledger_seq: Option<u64>,
}

impl GrantLookup for SorobanGrants {
    fn is_granted(&self, contract: &str, mailbox: &MailboxId, token: &TokenHash) -> Result<bool> {
        let key = grant_ledger_key(contract, mailbox, token)?;
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getLedgerEntries",
            "params": { "keys": [key] },
        });
        let reply: RpcReply = self
            .agent
            .post(&self.rpc)
            .send_json(&body)
            .map_err(|e| Error::Transport(format!("grants RPC: {e}")))?
            .body_mut()
            .read_json()
            .map_err(|e| Error::Transport(format!("grants RPC reply: {e}")))?;
        let entries = match (reply.result, reply.error) {
            (Some(r), None) => r,
            (_, e) => return Err(Error::Transport(format!("grants RPC error: {e:?}"))),
        };
        // An entry past its TTL is archived: not a live grant.
        Ok(entries.entries.iter().any(|e| {
            e.live_until_ledger_seq
                .is_none_or(|until| until >= entries.latest_ledger)
        }))
    }
}

/// [`GrantLookup`] from a fixed set, for tests.
#[derive(Default)]
pub struct MemoryGrants(pub std::sync::Arc<std::sync::Mutex<Vec<(String, MailboxId, String)>>>);

impl GrantLookup for MemoryGrants {
    fn is_granted(&self, contract: &str, mailbox: &MailboxId, token: &TokenHash) -> Result<bool> {
        let set = self.0.lock().expect("grants lock");
        Ok(set
            .iter()
            .any(|(c, m, t)| c == contract && m == mailbox && *t == token.to_hex()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nido_inbox_core::mailbox::Token;

    const CONTRACT: &str = "CA5WWZA4DQPGP7QZC4SEV6RLORMCNLEFUOR3JZ2EWNNZBIKTVLX4JG6Q";

    #[test]
    fn the_ledger_key_names_the_contracts_grant_entry() {
        let mailbox = MailboxId::from_bytes([1; 32]);
        let token = Token::from_bytes([2; 32]).hash();
        let key = STANDARD
            .decode(grant_ledger_key(CONTRACT, &mailbox, &token).unwrap())
            .unwrap();
        // LedgerKey::ContractData, contract address, then the Vec key.
        assert_eq!(&key[..4], &[0, 0, 0, 6]);
        let grant = b"Grant";
        assert!(key.windows(grant.len()).any(|w| w == grant));
        assert!(key.windows(32).any(|w| w == [1u8; 32]));
        let hash = hex::decode(token.to_hex()).unwrap();
        assert!(key.windows(32).any(|w| w == hash.as_slice()));
        // Durability: persistent (1), last.
        assert_eq!(&key[key.len() - 4..], &[0, 0, 0, 1]);
    }

    #[test]
    fn only_contract_addresses_are_accepted() {
        assert!(check_contract(CONTRACT).is_ok());
        assert!(
            check_contract("GBVBFFMTLE2FCNDGUEBPYTPZXTKU3DV7L5XK7CMRLXKOUGFNMCG3NTEG").is_err()
        );
        assert!(check_contract("nope").is_err());
    }
}
