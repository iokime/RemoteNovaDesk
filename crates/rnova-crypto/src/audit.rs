// SPDX-License-Identifier: Apache-2.0
//! Tamper-evident append-only JSONL audit logger with BLAKE3 hash chaining
//! and optional periodic ECDSA P-256 checkpoints.

use crate::identity::{verify_p256_signature, CryptoError, IdentitySigner};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub event: String,
    pub details: serde_json::Value,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_sig_hex: Option<String>,
}

fn compute_entry_hash(
    seq: u64,
    timestamp_unix: i64,
    event: &str,
    details: &serde_json::Value,
    prev_hash_hex: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"RND-v1-audit|");
    hasher.update(&seq.to_be_bytes());
    hasher.update(&timestamp_unix.to_be_bytes());
    hasher.update(event.as_bytes());
    hasher.update(b"|");
    hasher.update(details.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash_hex.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub struct AuditLog {
    path: PathBuf,
    seq: u64,
    last_hash_hex: String,
}

impl AuditLog {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn open(path: impl Into<PathBuf>) -> Result<Self, CryptoError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut seq = 0u64;
        let mut last_hash_hex = Self::GENESIS_HASH.to_string();
        if path.exists() {
            let file = std::fs::File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(&line)
                    .map_err(|e| CryptoError::AuditError(format!("corrupt audit line: {e}")))?;
                seq = entry.seq + 1;
                last_hash_hex = entry.entry_hash_hex;
            }
        }
        Ok(Self {
            path,
            seq,
            last_hash_hex,
        })
    }

    pub fn append(
        &mut self,
        timestamp_unix: i64,
        event: &str,
        details: serde_json::Value,
        checkpoint_signer: Option<&dyn IdentitySigner>,
    ) -> Result<AuditEntry, CryptoError> {
        let entry_hash_hex = compute_entry_hash(
            self.seq,
            timestamp_unix,
            event,
            &details,
            &self.last_hash_hex,
        );
        let checkpoint_sig_hex = match checkpoint_signer {
            Some(signer) => {
                let sig = signer.sign(entry_hash_hex.as_bytes())?;
                Some(hex::encode(sig))
            }
            None => None,
        };
        let entry = AuditEntry {
            seq: self.seq,
            timestamp_unix,
            event: event.to_string(),
            details,
            prev_hash_hex: self.last_hash_hex.clone(),
            entry_hash_hex: entry_hash_hex.clone(),
            checkpoint_sig_hex,
        };
        let mut line =
            serde_json::to_string(&entry).map_err(|e| CryptoError::AuditError(e.to_string()))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        self.seq += 1;
        self.last_hash_hex = entry_hash_hex;
        Ok(entry)
    }

    /// Verify the entire BLAKE3 hash chain (and optional checkpoint signatures).
    pub fn verify_chain(
        path: &Path,
        checkpoint_pubkey_sec1: Option<&[u8]>,
    ) -> Result<u64, CryptoError> {
        let file = std::fs::File::open(path)?;
        let mut expected_prev = Self::GENESIS_HASH.to_string();
        let mut expected_seq = 0u64;
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| CryptoError::AuditError(format!("invalid json: {e}")))?;
            if entry.seq != expected_seq {
                return Err(CryptoError::AuditError(format!(
                    "sequence gap: expected {expected_seq}, got {}",
                    entry.seq
                )));
            }
            if entry.prev_hash_hex != expected_prev {
                return Err(CryptoError::AuditError(format!(
                    "broken prev_hash link at seq {}",
                    entry.seq
                )));
            }
            let recomputed = compute_entry_hash(
                entry.seq,
                entry.timestamp_unix,
                &entry.event,
                &entry.details,
                &entry.prev_hash_hex,
            );
            if entry.entry_hash_hex != recomputed {
                return Err(CryptoError::AuditError(format!(
                    "tampered entry hash at seq {}",
                    entry.seq
                )));
            }
            if let (Some(pk), Some(sig_hex)) =
                (checkpoint_pubkey_sec1, entry.checkpoint_sig_hex.as_deref())
            {
                let sig = hex::decode(sig_hex)
                    .map_err(|e| CryptoError::AuditError(format!("bad checkpoint hex: {e}")))?;
                verify_p256_signature(pk, entry.entry_hash_hex.as_bytes(), &sig)?;
            }
            expected_prev = entry.entry_hash_hex;
            expected_seq += 1;
        }
        Ok(expected_seq)
    }
}
