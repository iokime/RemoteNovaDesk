// SPDX-License-Identifier: Apache-2.0
//! Zero-Knowledge E2EE Cloud Key Vault (`Argon2id` + `AES-256-GCM` + `WebAuthn PRF` HKDF).

use crate::identity::CryptoError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: [u8; 16],
}

impl KdfParams {
    /// Production OWASP/RFC 9106 Argon2id parameters (`m=64 MiB, t=3, p=1`).
    pub fn production() -> Result<Self, CryptoError> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;
        Ok(Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt,
        })
    }

    /// Fast parameters strictly for unit tests.
    pub fn for_tests() -> Self {
        Self {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
            salt: [0x5Au8; 16],
        }
    }
}

/// Opaque encrypted vault blob stored on `rnova-signal` (`AUTH_MODE=accounts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVault {
    pub version: u64,
    pub account_id: String,
    pub kdf: KdfParams,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn vault_aad(account_id: &str, version: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + account_id.len());
    aad.extend_from_slice(b"RND-v1-vault|");
    aad.extend_from_slice(account_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(&version.to_be_bytes());
    aad
}

fn derive_argon2id_key(
    passphrase: &str,
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| CryptoError::InvalidKey(format!("bad Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &kdf.salt, &mut *key)
        .map_err(|e| CryptoError::InvalidKey(format!("Argon2id failed: {e}")))?;
    Ok(key)
}

/// Derive a 256-bit wrapping key from a WebAuthn PRF 32-byte output.
pub fn derive_webauthn_prf_key(prf_output: &[u8; 32], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), prf_output);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"RND-v1-browser-vault", &mut *key)
        .expect("valid HKDF length");
    key
}

impl EncryptedVault {
    pub fn seal(
        account_id: &str,
        version: u64,
        passphrase: &str,
        kdf: KdfParams,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        let key = derive_argon2id_key(passphrase, &kdf)?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;
        let aad = vault_aad(account_id, version);
        let cipher = Aes256Gcm::new((&*key).into());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::HandshakeFailed("vault encrypt failed".into()))?;
        Ok(Self {
            version,
            account_id: account_id.to_string(),
            kdf,
            nonce,
            ciphertext,
        })
    }

    pub fn open(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key = derive_argon2id_key(passphrase, &self.kdf)?;
        let aad = vault_aad(&self.account_id, self.version);
        let cipher = Aes256Gcm::new((&*key).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::VaultDecryptFailed)?;
        Ok(Zeroizing::new(pt))
    }
}
