//! Base64 serde helpers for protocol binary fields (RFC 4648 standard padded).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serializer};

fn serialize_bytes<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&STANDARD.encode(bytes))
}

fn deserialize_vec<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let encoded = String::deserialize(deserializer)?;
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(D::Error::custom)?;
    if STANDARD.encode(&decoded) != encoded {
        return Err(D::Error::custom("non-canonical base64 encoding"));
    }
    Ok(decoded)
}

fn serialize_array<const N: usize, S>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_bytes(bytes, serializer)
}

fn deserialize_fixed<'de, const N: usize, D>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    let encoded = String::deserialize(deserializer)?;
    let expected_len = N.div_ceil(3) * 4;
    if encoded.len() != expected_len {
        return Err(D::Error::custom(format!(
            "expected {N} base64-decoded bytes"
        )));
    }
    let bytes = STANDARD
        .decode(encoded.as_bytes())
        .map_err(D::Error::custom)?;
    let array = bytes.try_into().map_err(|_| {
        D::Error::custom(format!("expected {N} base64-decoded bytes"))
    })?;
    if STANDARD.encode(array) != encoded {
        return Err(D::Error::custom("non-canonical base64 encoding"));
    }
    Ok(array)
}

fn deserialize_array<'de, const N: usize, D>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_fixed(deserializer)
}

pub(crate) mod array12 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8; 12], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_array(value, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 12], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_array(deserializer)
    }
}

pub(crate) mod array16 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_array(value, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_array(deserializer)
    }
}

pub(crate) mod array32 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_array(value, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_array(deserializer)
    }
}

pub(crate) mod option_array16 {
    use super::*;

    pub(crate) fn serialize<S>(value: &Option<[u8; 16]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serialize_array(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 16]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = Option::<String>::deserialize(deserializer)?;
        match encoded {
            None => Ok(None),
            Some(encoded) => {
                if encoded.len() != 24 {
                    return Err(D::Error::custom("expected 16 base64-decoded bytes"));
                }
                let bytes = STANDARD
                    .decode(encoded.as_bytes())
                    .map_err(D::Error::custom)?;
                let array = bytes.try_into().map_err(|_| {
                    D::Error::custom("expected 16 base64-decoded bytes")
                })?;
                if STANDARD.encode(array) != encoded {
                    return Err(D::Error::custom("non-canonical base64 encoding"));
                }
                Ok(Some(array))
            }
        }
    }
}

pub(crate) mod vec_u8 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_bytes(value, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_vec(deserializer)
    }
}
