//! Blind flag counting for the inbox relay, with TFHE-rs.
//!
//! - The recipient makes a TFHE key set once. It keeps the client key,
//!   publishes a compact public key, and hands the relay a compressed
//!   server key (evaluation key). The server key cannot decrypt.
//! - A sender, or another of the recipient's devices, encrypts a one-bit
//!   flag ("urgent", "unread", "from a contact") to the compact public key
//!   and attaches it to the sealed message.
//! - The relay sums the flags of the messages waiting in a mailbox under
//!   encryption and stores one ciphertext: the count.
//! - The recipient decrypts the count, for example to decide whether a
//!   push is worth a wake-up, without the relay learning which messages,
//!   or how many, were flagged.

use std::io::Cursor;

use tfhe::prelude::*;
use tfhe::safe_serialization::{safe_deserialize, safe_serialize};
use tfhe::{
    set_server_key, ClientKey, CompactCiphertextList, CompactPublicKey, CompressedServerKey,
    ConfigBuilder, FheBool, FheUint16, ServerKey,
};

/// Upper bound on any one serialized object (server keys are the largest).
const LIMIT: u64 = 1 << 30;

fn ser<T: serde::Serialize + tfhe::Versionize + tfhe::named::Named>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    safe_serialize(v, &mut out, LIMIT).expect("serialise");
    out
}

fn de<T>(bytes: &[u8]) -> Result<T, String>
where
    T: serde::de::DeserializeOwned + tfhe::Unversionize + tfhe::named::Named,
{
    safe_deserialize(Cursor::new(bytes), LIMIT)
}

/// The recipient's key set. Only the recipient holds this.
pub struct RecipientKeys {
    client: ClientKey,
}

/// What the recipient publishes or hands out: neither part decrypts.
pub struct Published {
    /// For senders: encrypt flags to the recipient.
    pub compact_public_key: Vec<u8>,
    /// For the relay: evaluate on the recipient's ciphertexts.
    pub compressed_server_key: Vec<u8>,
}

impl RecipientKeys {
    /// Default TFHE-rs parameters: 128-bit security, failure probability
    /// at most 2^-128 per bootstrap.
    pub fn generate() -> Self {
        let config = ConfigBuilder::default().build();
        Self {
            client: ClientKey::generate(config),
        }
    }

    pub fn publish(&self) -> Published {
        Published {
            compact_public_key: ser(&CompactPublicKey::new(&self.client)),
            compressed_server_key: ser(&CompressedServerKey::new(&self.client)),
        }
    }

    pub fn client_key_bytes(&self) -> Vec<u8> {
        ser(&self.client)
    }

    /// Decrypt the relay's encrypted count.
    pub fn decrypt_count(&self, count: &[u8]) -> Result<u16, String> {
        let c: FheUint16 = de(count)?;
        Ok(c.decrypt(&self.client))
    }

    /// Decrypt one flag (for tests and the recipient's own devices).
    pub fn decrypt_flag(&self, flag: &FheBool) -> bool {
        flag.decrypt(&self.client)
    }
}

/// Sender side: one flag for one message, as a compact ciphertext list.
pub fn encrypt_flag(compact_public_key: &[u8], flagged: bool) -> Result<Vec<u8>, String> {
    encrypt_flags(compact_public_key, &[flagged])
}

/// Several flags packed into one list (a device flagging a batch).
pub fn encrypt_flags(compact_public_key: &[u8], flags: &[bool]) -> Result<Vec<u8>, String> {
    let pk: CompactPublicKey = de(compact_public_key)?;
    let mut b = CompactCiphertextList::builder(&pk);
    for &f in flags {
        b.push(f);
    }
    Ok(ser(&b.build_packed()))
}

/// The relay's view: a server key, and nothing that decrypts.
pub struct Relay {
    key: ServerKey,
}

impl Relay {
    /// Takes the compressed server key the recipient handed over.
    pub fn new(compressed_server_key: &[u8]) -> Result<Self, String> {
        let c: CompressedServerKey = de(compressed_server_key)?;
        Ok(Self {
            key: c.decompress(),
        })
    }

    /// Install the key on this thread (TFHE-rs keeps it thread-local).
    pub fn activate(&self) {
        set_server_key(self.key.clone());
    }

    /// Expand flag lists into encrypted booleans. Call after `activate`.
    pub fn expand(&self, lists: &[Vec<u8>]) -> Result<Vec<FheBool>, String> {
        let mut out = Vec::new();
        for bytes in lists {
            let list: CompactCiphertextList = de(bytes)?;
            let ex = list.expand().map_err(|e| e.to_string())?;
            for i in 0..ex.len() {
                let f: FheBool = ex
                    .get(i)
                    .map_err(|e| e.to_string())?
                    .ok_or("missing entry")?;
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Sum flags under encryption; returns the serialized encrypted count.
    pub fn count(&self, flags: &[FheBool]) -> Vec<u8> {
        let ones: Vec<FheUint16> = flags
            .iter()
            .map(|f| FheUint16::cast_from(f.clone()))
            .collect();
        let refs: Vec<&FheUint16> = ones.iter().collect();
        let total = FheUint16::sum(&refs);
        ser(&total)
    }

    /// Add one more flag to a running encrypted count (mail arriving one
    /// at a time).
    pub fn add_to_count(&self, count: &[u8], flag: &FheBool) -> Result<Vec<u8>, String> {
        let c: FheUint16 = de(count)?;
        Ok(ser(&(c + FheUint16::cast_from(flag.clone()))))
    }

    /// An encrypted zero, to start a running count.
    pub fn zero(&self) -> Vec<u8> {
        ser(&FheUint16::encrypt_trivial(0u16))
    }
}
