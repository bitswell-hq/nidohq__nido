//! Serde helpers: byte strings as lowercase hex in JSON.

use serde::{de, Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer, T: AsRef<[u8]>>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(d: D) -> Result<T, D::Error> {
    let s = String::deserialize(d)?;
    let v = hex::decode(&s).map_err(de::Error::custom)?;
    T::try_from(v).map_err(|_| de::Error::custom("wrong byte length"))
}

/// Decode exactly `N` bytes of hex.
pub fn decode_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v = hex::decode(s.trim()).ok()?;
    v.try_into().ok()
}
