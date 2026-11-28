//! Strict input, RFC 4648 Base64, duplicate-key-rejecting JSON, MAC, IPv4, and port validators.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

pub const MAX_CHALLENGE_LEN: usize = 4096;
pub const MAX_ACK_ITEMS: usize = 64;
pub const MAX_FAILURE_ITEMS: usize = 64;
pub const MAX_INNER_PLAINTEXT_BYTES: usize = 16 * 1024;
pub const MAX_DEVICE_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub message: String,
}

impl ValidationError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ValidationError {}

/// RFC 4648 standard Base64 with '=' padding.
pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode RFC 4648 standard Base64 with strict canonical re-encoding check.
pub fn b64_decode_strict(
    text: &str,
    max_text_len: Option<usize>,
    exact_bytes: Option<usize>,
    min_bytes: Option<usize>,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, ValidationError> {
    if text.is_empty() {
        return Err(ValidationError::new("base64 input must be non-empty"));
    }
    if let Some(limit) = max_text_len {
        if text.len() > limit {
            return Err(ValidationError::new("base64 text exceeds maximum length"));
        }
    }
    if !text.len().is_multiple_of(4) {
        return Err(ValidationError::new(
            "base64 length must be a multiple of 4",
        ));
    }
    if !text.is_ascii() {
        return Err(ValidationError::new(
            "base64 must contain ASCII characters only",
        ));
    }

    let decoded = STANDARD
        .decode(text.as_bytes())
        .map_err(|_| ValidationError::new("invalid base64 encoding"))?;

    if b64_encode(&decoded) != text {
        return Err(ValidationError::new("non-canonical base64 encoding"));
    }
    if let Some(exact) = exact_bytes {
        if decoded.len() != exact {
            return Err(ValidationError::new(format!(
                "expected exactly {exact} decoded bytes"
            )));
        }
    }
    if let Some(min) = min_bytes {
        if decoded.len() < min {
            return Err(ValidationError::new(format!(
                "expected at least {min} decoded bytes"
            )));
        }
    }
    if let Some(max) = max_bytes {
        if decoded.len() > max {
            return Err(ValidationError::new(format!(
                "expected at most {max} decoded bytes"
            )));
        }
    }
    Ok(decoded)
}

/// Wrapper value deserialized with strict duplicate-key rejection at all nesting levels.
struct StrictJsonValue(Value);

impl<'de> serde::Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(|n| StrictJsonValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    vec.push(elem.0);
                }
                Ok(StrictJsonValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = Map::new();
                while let Some((key, val)) = map.next_entry::<String, StrictJsonValue>()? {
                    if obj.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    obj.insert(key, val.0);
                }
                Ok(StrictJsonValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Parse strict UTF-8 JSON object rejecting duplicate keys, trailing garbage, and non-objects.
pub fn parse_strict_json_object(raw: &[u8]) -> Result<BTreeMap<String, Value>, ValidationError> {
    let text =
        std::str::from_utf8(raw).map_err(|_| ValidationError::new("invalid UTF-8 encoding"))?;

    let mut de = serde_json::Deserializer::from_str(text);
    let parsed = <StrictJsonValue as serde::Deserialize>::deserialize(&mut de)
        .map_err(|e| ValidationError::new(format!("malformed JSON body: {e}")))?;
    de.end()
        .map_err(|_| ValidationError::new("trailing data after JSON object"))?;

    match parsed.0 {
        Value::Object(map) => Ok(map.into_iter().collect()),
        _ => Err(ValidationError::new(
            "JSON top-level value must be an object",
        )),
    }
}

/// Extract strict integer (rejecting booleans, floats, strings, nulls).
pub fn as_strict_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// Validate client_id syntax: ^[a-z0-9][a-z0-9_-]{0,63}$
pub fn validate_client_id(value: &str) -> Result<&str, ValidationError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ValidationError::new("invalid client_id length"));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ValidationError::new("invalid client_id start character"));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(ValidationError::new("invalid client_id character"));
        }
    }
    Ok(value)
}

/// Validate task_id syntax: lowercase canonical UUID (matches the server's `TASK_RE`).
pub fn validate_task_id(value: &str) -> Result<&str, ValidationError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(ValidationError::new("invalid task_id length"));
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(ValidationError::new("invalid task_id character"));
            }
        } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(ValidationError::new("invalid task_id character"));
        }
    }
    Ok(value)
}

/// Validate and parse target MAC into 6 raw bytes (rejects all-zero and multicast/broadcast).
/// Accepts: `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, `aabbccddeeff`.
pub fn parse_unicast_mac(value: &str) -> Result<[u8; 6], ValidationError> {
    let bytes = value.as_bytes();
    let mut hex = [0u8; 12];

    if bytes.len() == 17 {
        let sep = bytes[2];
        if sep != b':' && sep != b'-' {
            return Err(ValidationError::new("invalid MAC separator"));
        }
        for i in 0..6 {
            let base = i * 3;
            if i < 5 && bytes[base + 2] != sep {
                return Err(ValidationError::new("inconsistent MAC separator"));
            }
            hex[i * 2] = bytes[base];
            hex[i * 2 + 1] = bytes[base + 1];
        }
    } else if bytes.len() == 12 {
        hex.copy_from_slice(bytes);
    } else {
        return Err(ValidationError::new("invalid MAC address format"));
    }

    let mut mac = [0u8; 6];
    for i in 0..6 {
        let hi = hex_nibble(hex[i * 2])?;
        let lo = hex_nibble(hex[i * 2 + 1])?;
        mac[i] = (hi << 4) | lo;
    }

    if mac == [0u8; 6] {
        return Err(ValidationError::new("MAC address must not be all zeros"));
    }
    if (mac[0] & 0x01) != 0 {
        return Err(ValidationError::new(
            "MAC address must be a unicast address",
        ));
    }
    Ok(mac)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn hex_nibble(b: u8) -> Result<u8, ValidationError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ValidationError::new("invalid hex digit in MAC address")),
    }
}

/// Accept `255.255.255.255` or directed broadcast `*.255`.
/// Reject non-canonical formatting, `0.0.0.0/8`, loopback, multicast,
/// unspecified, and the reserved class-E `240.0.0.0/4` block. Other special-use
/// ranges (e.g. `169.254/16`, `100.64/10`) are deliberately allowed because
/// they can be legitimate LAN broadcast addresses on appliance networks.
pub fn validate_broadcast_ipv4(value: &str) -> Result<Ipv4Addr, ValidationError> {
    let addr: Ipv4Addr = value
        .parse()
        .map_err(|_| ValidationError::new("invalid IPv4 address"))?;

    // Reject non-canonical formatting (whitespace, leading zeros, etc.)
    if addr.to_string() != value {
        return Err(ValidationError::new("non-canonical IPv4 address"));
    }

    if addr == Ipv4Addr::BROADCAST {
        return Ok(addr);
    }

    let octets = addr.octets();
    if octets[3] != 255 {
        return Err(ValidationError::new(
            "broadcast_ipv4 must be 255.255.255.255 or end with .255",
        ));
    }
    if octets[0] == 0 {
        return Err(ValidationError::new(
            "broadcast_ipv4 must not be in 0.0.0.0/8",
        ));
    }
    if addr.is_loopback() || addr.is_multicast() || addr.is_unspecified() || octets[0] >= 240 {
        return Err(ValidationError::new(
            "broadcast_ipv4 must not be loopback, multicast, or reserved",
        ));
    }

    Ok(addr)
}

/// Validate UDP port in 1..=65535.
pub fn validate_port(value: i64) -> Result<u16, ValidationError> {
    if (1..=65535).contains(&value) {
        Ok(value as u16)
    } else {
        Err(ValidationError::new(
            "port must be an integer between 1 and 65535",
        ))
    }
}
