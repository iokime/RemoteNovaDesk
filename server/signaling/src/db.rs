// SPDX-License-Identifier: Apache-2.0
//! Embedded SQLite WAL persistence for opt-in `AUTH_MODE=accounts`.
//!
//! Stores ONLY:
//! - Hashed OTP challenges (`HMAC-SHA256`, never plaintext codes)
//! - Opaque session token hashes
//! - Opaque client-encrypted E2EE Key Vault blobs (`EncryptedVault`)
//! - Opaque client-encrypted device directory metadata (names/groups/WOL MACs)

use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("not found")]
    NotFound,
    #[error("vault version conflict (expected {expected}, current {current})")]
    VersionConflict { expected: u64, current: u64 },
    #[error("invalid or expired OTP")]
    InvalidOtp,
    #[error("too many OTP attempts")]
    OtpLocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    pub version: u64,
    pub blob_json: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDirEntry {
    pub device_id: String,
    pub meta_ciphertext_b64: String,
    pub updated_at: i64,
}

#[derive(Clone)]
pub struct AccountsDb {
    conn: Arc<Mutex<Connection>>,
    pepper: Arc<Vec<u8>>,
}

impl AccountsDb {
    pub fn open(path: &Path, pepper: Vec<u8>) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        Self::init(conn, pepper)
    }

    pub fn open_in_memory(pepper: Vec<u8>) -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, pepper)
    }

    fn init(conn: Connection, pepper: Vec<u8>) -> Result<Self, DbError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS accounts (
                 id TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 subject_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS otp_challenges (
                 id TEXT PRIMARY KEY,
                 dest_hash TEXT NOT NULL,
                 code_hmac BLOB NOT NULL,
                 expires_at INTEGER NOT NULL,
                 attempts_left INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sessions (
                 token_hash TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vaults (
                 account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                 version INTEGER NOT NULL,
                 blob_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS device_directory (
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 device_id TEXT NOT NULL,
                 meta_ciphertext_b64 TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (account_id, device_id)
             );",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            pepper: Arc::new(pepper),
        })
    }

    pub fn hash_value(&self, domain: &[u8], value: &str) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.pepper).expect("hmac key");
        mac.update(domain);
        mac.update(b"|");
        mac.update(value.trim().to_ascii_lowercase().as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    pub fn hash_hex(&self, domain: &[u8], value: &str) -> String {
        hex::encode(self.hash_value(domain, value))
    }

    /// Create or fetch an account for `(provider, subject)` and mint a revocable session token.
    pub fn upsert_account_and_create_session(
        &self,
        provider: &str,
        subject: &str,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<(String, String), DbError> {
        let subject_hash = self.hash_hex(format!("subj:{provider}").as_bytes(), subject);
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM accounts WHERE subject_hash = ?1",
                params![subject_hash],
                |r| r.get(0),
            )
            .optional()?;
        let account_id = match existing {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                conn.execute(
                    "INSERT INTO accounts (id, provider, subject_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
                    params![id, provider, subject_hash, now_unix],
                )?;
                id
            }
        };
        let mut token_bytes = [0u8; 32];
        getrandom::fill(&mut token_bytes).expect("csprng");
        let token = hex::encode(token_bytes);
        let token_hash = self.hash_hex(b"sess", &token);
        conn.execute(
            "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?1, ?2, ?3)",
            params![token_hash, account_id, now_unix + ttl_secs],
        )?;
        Ok((account_id, token))
    }

    pub fn resolve_session(&self, token: &str, now_unix: i64) -> Result<String, DbError> {
        let token_hash = self.hash_hex(b"sess", token);
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT account_id, expires_at FROM sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((acct, exp)) if exp >= now_unix => Ok(acct),
            _ => Err(DbError::NotFound),
        }
    }

    /// Store a CSPRNG OTP challenge hashed via HMAC-SHA256 (max 3 attempts, 10 min TTL).
    pub fn store_otp_challenge(
        &self,
        destination: &str,
        code: &str,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<String, DbError> {
        let id = uuid::Uuid::new_v4().to_string();
        let dest_hash = self.hash_hex(b"otp-dest", destination);
        let code_hmac = self.hash_value(format!("otp:{id}").as_bytes(), code);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM otp_challenges WHERE expires_at < ?1",
            params![now_unix],
        )?;
        conn.execute(
            "INSERT INTO otp_challenges (id, dest_hash, code_hmac, expires_at, attempts_left) VALUES (?1, ?2, ?3, ?4, 3)",
            params![id, dest_hash, code_hmac, now_unix + ttl_secs],
        )?;
        Ok(id)
    }

    /// Verify an OTP code in constant time; burns the challenge on success or 3 failures.
    pub fn verify_otp_challenge(
        &self,
        challenge_id: &str,
        destination: &str,
        code: &str,
        now_unix: i64,
    ) -> Result<(String, String), DbError> {
        let dest_hash = self.hash_hex(b"otp-dest", destination);
        let expected_mac = self.hash_value(format!("otp:{challenge_id}").as_bytes(), code);
        let (ok, locked) = {
            let conn = self.conn.lock().unwrap();
            let row: Option<(String, Vec<u8>, i64, i64)> = conn
                .query_row(
                    "SELECT dest_hash, code_hmac, expires_at, attempts_left FROM otp_challenges WHERE id = ?1",
                    params![challenge_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((stored_dest, stored_hmac, exp, attempts)) = row else {
                return Err(DbError::InvalidOtp);
            };
            if exp < now_unix {
                conn.execute(
                    "DELETE FROM otp_challenges WHERE id = ?1",
                    params![challenge_id],
                )?;
                return Err(DbError::InvalidOtp);
            }
            if attempts <= 0 {
                conn.execute(
                    "DELETE FROM otp_challenges WHERE id = ?1",
                    params![challenge_id],
                )?;
                return Err(DbError::OtpLocked);
            }
            let dest_ok: bool = stored_dest.as_bytes().ct_eq(dest_hash.as_bytes()).into();
            let code_ok: bool = stored_hmac.as_slice().ct_eq(expected_mac.as_slice()).into();
            if dest_ok && code_ok {
                conn.execute(
                    "DELETE FROM otp_challenges WHERE id = ?1",
                    params![challenge_id],
                )?;
                (true, false)
            } else {
                let next = attempts - 1;
                if next <= 0 {
                    conn.execute(
                        "DELETE FROM otp_challenges WHERE id = ?1",
                        params![challenge_id],
                    )?;
                    (false, true)
                } else {
                    conn.execute(
                        "UPDATE otp_challenges SET attempts_left = ?1 WHERE id = ?2",
                        params![next, challenge_id],
                    )?;
                    (false, false)
                }
            }
        };
        if locked {
            return Err(DbError::OtpLocked);
        }
        if !ok {
            return Err(DbError::InvalidOtp);
        }
        self.upsert_account_and_create_session("otp", destination, now_unix, 7 * 86_400)
    }

    pub fn get_vault(&self, account_id: &str) -> Result<Option<VaultRecord>, DbError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT version, blob_json, updated_at FROM vaults WHERE account_id = ?1",
                params![account_id],
                |r| {
                    Ok(VaultRecord {
                        version: r.get::<_, i64>(0)? as u64,
                        blob_json: r.get(1)?,
                        updated_at: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Optimistic-concurrency vault write (`expected_version` must equal current DB version).
    pub fn put_vault(
        &self,
        account_id: &str,
        expected_version: u64,
        blob_json: &str,
        now_unix: i64,
    ) -> Result<u64, DbError> {
        let conn = self.conn.lock().unwrap();
        let current: u64 = conn
            .query_row(
                "SELECT version FROM vaults WHERE account_id = ?1",
                params![account_id],
                |r| Ok(r.get::<_, i64>(0)? as u64),
            )
            .optional()?
            .unwrap_or(0);
        if current != expected_version {
            return Err(DbError::VersionConflict {
                expected: expected_version,
                current,
            });
        }
        let next = current + 1;
        conn.execute(
            "INSERT INTO vaults (account_id, version, blob_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET
               version = excluded.version,
               blob_json = excluded.blob_json,
               updated_at = excluded.updated_at",
            params![account_id, next as i64, blob_json, now_unix],
        )?;
        Ok(next)
    }

    pub fn list_devices(&self, account_id: &str) -> Result<Vec<DeviceDirEntry>, DbError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, meta_ciphertext_b64, updated_at FROM device_directory WHERE account_id = ?1 ORDER BY updated_at DESC",
        )?;
        let iter = stmt.query_map(params![account_id], |r| {
            Ok(DeviceDirEntry {
                device_id: r.get(0)?,
                meta_ciphertext_b64: r.get(1)?,
                updated_at: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn put_device(
        &self,
        account_id: &str,
        device_id: &str,
        meta_ciphertext_b64: &str,
        now_unix: i64,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO device_directory (account_id, device_id, meta_ciphertext_b64, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id, device_id) DO UPDATE SET
               meta_ciphertext_b64 = excluded.meta_ciphertext_b64,
               updated_at = excluded.updated_at",
            params![account_id, device_id, meta_ciphertext_b64, now_unix],
        )?;
        Ok(())
    }

    pub fn delete_device(&self, account_id: &str, device_id: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM device_directory WHERE account_id = ?1 AND device_id = ?2",
            params![account_id, device_id],
        )?;
        Ok(n > 0)
    }
}
