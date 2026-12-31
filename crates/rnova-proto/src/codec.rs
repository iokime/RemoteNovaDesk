// SPDX-License-Identifier: Apache-2.0
//! Canonical CBOR helpers enforcing deterministic encoding (RFC 8949 §4.2)
//! and rejecting trailing garbage bytes on decode.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::Cursor;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("CBOR serialization error: {0}")]
    CborEncode(String),
    #[error("CBOR deserialization error: {0}")]
    CborDecode(String),
    #[error("trailing bytes detected after CBOR payload ({0} bytes)")]
    TrailingBytes(usize),
    #[error("invalid binary input frame: {0}")]
    InvalidInputFrame(String),
    #[error("invalid preset override: {0}")]
    InvalidOverride(String),
    #[error("unsafe file path rejected: {0}")]
    UnsafePath(String),
    #[error("message too large ({len} > {max} bytes)")]
    MessageTooLarge { len: usize, max: usize },
}

/// Encode any `Serialize` value into CBOR bytes.
///
/// For structs with fixed field declaration order and sorted maps (`BTreeMap`),
/// `ciborium` produces deterministic output suitable for cryptographic signing.
pub fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    let mut buf = Vec::with_capacity(128);
    ciborium::into_writer(value, &mut buf).map_err(|e| ProtoError::CborEncode(e.to_string()))?;
    Ok(buf)
}

/// Decode a CBOR value strictly: rejects malformed payloads AND trailing bytes.
pub fn from_cbor_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtoError> {
    let mut cursor = Cursor::new(bytes);
    let value: T =
        ciborium::from_reader(&mut cursor).map_err(|e| ProtoError::CborDecode(e.to_string()))?;
    let consumed = cursor.position() as usize;
    if consumed != bytes.len() {
        return Err(ProtoError::TrailingBytes(bytes.len() - consumed));
    }
    Ok(value)
}

/// Maximum size for a single signaling frame over WebSocket (16 KiB).
pub const MAX_SIGNALING_FRAME_BYTES: usize = 16 * 1024;

/// Maximum size for a single control DataChannel message (256 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 256 * 1024;

/// Protocol version identifier.
pub const PROTOCOL_VERSION: u8 = 1;
