// SPDX-License-Identifier: Apache-2.0
//! ECDSA P-256 device identity signers (in-memory software + Windows TPM 2.0 CNG).

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("signing failed: {0}")]
    SignFailed(String),
    #[error("signature verification failed: {0}")]
    VerifyFailed(String),
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("replay or stale timestamp detected: {0}")]
    ReplayDetected(String),
    #[error("SDP pinning violation: {0}")]
    SdpPinningFailed(String),
    #[error("certificate error: {0}")]
    CertError(String),
    #[error("CRL error: {0}")]
    CrlError(String),
    #[error("pairing error: {0}")]
    PairingError(String),
    #[error("vault decryption failed")]
    VaultDecryptFailed,
    #[error("audit log error: {0}")]
    AuditError(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] rnova_proto::ProtoError),
}

/// Protection level reported by the underlying key store (displayed in UI badges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtectionLevel {
    HardwareTpm,
    SoftwareKsp,
    InMemoryEphemeral,
}

/// Uniform ECDSA P-256 (SHA-256, low-S normalized) signing abstraction.
/// Hardware implementations (Windows TPM CNG, Android StrongBox) never expose raw private bytes.
pub trait IdentitySigner: Send + Sync {
    fn public_key_sec1(&self) -> &[u8];
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn protection_level(&self) -> KeyProtectionLevel;
}

/// Compute a 16-byte routing ID from a compressed SEC1 public key using BLAKE3.
pub fn device_id_from_pubkey(pubkey_sec1: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(pubkey_sec1);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Compute a compact human-readable host routing ID (`base58`-like or hex prefix).
pub fn host_routing_id(pubkey_sec1: &[u8]) -> String {
    let id = device_id_from_pubkey(pubkey_sec1);
    hex::encode(id)
}

/// Verify a low-S normalized ECDSA P-256 (SHA-256) signature against a SEC1 public key.
pub fn verify_p256_signature(
    pubkey_sec1: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_sec1_bytes(pubkey_sec1)
        .map_err(|e| CryptoError::InvalidKey(format!("invalid P-256 SEC1 pubkey: {e}")))?;
    let sig = Signature::from_slice(sig_bytes)
        .map_err(|e| CryptoError::VerifyFailed(format!("invalid P-256 signature encoding: {e}")))?;
    // Reject high-S malleable signatures strictly.
    if sig.normalize_s() != sig {
        return Err(CryptoError::VerifyFailed(
            "non-normalized (high-S) ECDSA signature rejected".into(),
        ));
    }
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::VerifyFailed("ECDSA P-256 signature mismatch".into()))
}

/// Pure-Rust in-memory ECDSA P-256 signer (used for ephemeral sessions, tests, and fallback).
pub struct InMemoryP256Signer {
    signing_key: SigningKey,
    pubkey_sec1: Vec<u8>,
}

impl fmt::Debug for InMemoryP256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryP256Signer")
            .field("pubkey_sec1", &hex::encode(&self.pubkey_sec1))
            .finish()
    }
}

impl InMemoryP256Signer {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|e| CryptoError::SignFailed(e.to_string()))?;
        let signing_key = SigningKey::from_bytes(&(*raw).into())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let vk = signing_key.verifying_key();
        let pubkey_sec1 = vk.to_sec1_point(true).as_bytes().to_vec();
        Ok(Self {
            signing_key,
            pubkey_sec1,
        })
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let signing_key = SigningKey::from_bytes(bytes.into())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let vk = signing_key.verifying_key();
        let pubkey_sec1 = vk.to_sec1_point(true).as_bytes().to_vec();
        Ok(Self {
            signing_key,
            pubkey_sec1,
        })
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&self.signing_key.to_bytes());
        out
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        self.signing_key.verifying_key()
    }
}

impl IdentitySigner for InMemoryP256Signer {
    fn public_key_sec1(&self) -> &[u8] {
        &self.pubkey_sec1
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig: Signature = self.signing_key.sign(message);
        let sig = sig.normalize_s();
        Ok(sig.to_bytes().to_vec())
    }

    fn protection_level(&self) -> KeyProtectionLevel {
        KeyProtectionLevel::InMemoryEphemeral
    }
}

/// Windows CNG (TPM 2.0 `MS_PLATFORM_CRYPTO_PROVIDER`) identity probe & signer.
#[cfg(windows)]
pub mod windows_cng {
    use super::{CryptoError, IdentitySigner, KeyProtectionLevel};
    use p256::ecdsa::Signature;
    use p256::Sec1Point;
    use sha2::{Digest, Sha256};
    use windows::core::w;
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenKey, NCryptOpenStorageProvider, NCryptSignHash, BCRYPT_ECCPUBLIC_BLOB,
        BCRYPT_ECDSA_P256_ALGORITHM, CERT_KEY_SPEC, MS_KEY_STORAGE_PROVIDER,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_MACHINE_KEY_FLAG,
        NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
    };

    /// Probe whether the machine can open Microsoft Platform Crypto Provider (TPM 2.0).
    pub fn probe_tpm_available() -> bool {
        unsafe {
            let mut prov = NCRYPT_PROV_HANDLE::default();
            let status = NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0);
            if status.is_ok() {
                let _ = NCryptFreeObject(prov.into());
                true
            } else {
                false
            }
        }
    }

    pub struct WindowsCngSigner {
        prov_name: PCWSTR,
        key_name: Vec<u16>,
        flags: NCRYPT_FLAGS,
        pubkey_sec1: Vec<u8>,
        level: KeyProtectionLevel,
    }

    // Handles are re-opened per sign call (thread-safe and stateless across threads).
    unsafe impl Send for WindowsCngSigner {}
    unsafe impl Sync for WindowsCngSigner {}

    impl WindowsCngSigner {
        /// Open or create a persisted ECDSA P-256 key in TPM 2.0 (falling back to Software KSP).
        pub fn open_or_create(key_name: &str, machine_store: bool) -> Result<Self, CryptoError> {
            let base_flags = if machine_store {
                NCRYPT_MACHINE_KEY_FLAG
            } else {
                NCRYPT_FLAGS(0)
            };
            let wide_name: Vec<u16> = key_name.encode_utf16().chain(std::iter::once(0)).collect();

            if let Ok(pubkey_sec1) =
                Self::try_open_or_create(MS_PLATFORM_CRYPTO_PROVIDER, &wide_name, base_flags)
            {
                return Ok(Self {
                    prov_name: MS_PLATFORM_CRYPTO_PROVIDER,
                    key_name: wide_name,
                    flags: base_flags,
                    pubkey_sec1,
                    level: KeyProtectionLevel::HardwareTpm,
                });
            }

            let pubkey_sec1 =
                Self::try_open_or_create(MS_KEY_STORAGE_PROVIDER, &wide_name, base_flags)?;
            Ok(Self {
                prov_name: MS_KEY_STORAGE_PROVIDER,
                key_name: wide_name,
                flags: base_flags,
                pubkey_sec1,
                level: KeyProtectionLevel::SoftwareKsp,
            })
        }

        fn try_open_or_create(
            prov_name: PCWSTR,
            wide_name: &[u16],
            flags: NCRYPT_FLAGS,
        ) -> Result<Vec<u8>, CryptoError> {
            unsafe {
                let mut prov = NCRYPT_PROV_HANDLE::default();
                NCryptOpenStorageProvider(&mut prov, prov_name, 0).map_err(|e| {
                    CryptoError::InvalidKey(format!("NCryptOpenStorageProvider failed: {e}"))
                })?;

                let mut key = NCRYPT_KEY_HANDLE::default();
                let open_res = NCryptOpenKey(
                    prov,
                    &mut key,
                    PCWSTR(wide_name.as_ptr()),
                    CERT_KEY_SPEC(0),
                    flags | NCRYPT_SILENT_FLAG,
                );
                if open_res.is_err() {
                    NCryptCreatePersistedKey(
                        prov,
                        &mut key,
                        BCRYPT_ECDSA_P256_ALGORITHM,
                        PCWSTR(wide_name.as_ptr()),
                        CERT_KEY_SPEC(0),
                        flags,
                    )
                    .map_err(|e| {
                        let _ = NCryptFreeObject(prov.into());
                        CryptoError::InvalidKey(format!("NCryptCreatePersistedKey failed: {e}"))
                    })?;
                    if let Err(e) = NCryptFinalizeKey(key, flags | NCRYPT_SILENT_FLAG) {
                        let _ = NCryptFreeObject(key.into());
                        let _ = NCryptFreeObject(prov.into());
                        return Err(CryptoError::InvalidKey(format!(
                            "NCryptFinalizeKey failed: {e}"
                        )));
                    }
                }

                // Export BCRYPT_ECCKEY_BLOB (8-byte header + 32B X + 32B Y)
                let mut needed = 0u32;
                let size_res = NCryptExportKey(
                    key,
                    None,
                    BCRYPT_ECCPUBLIC_BLOB,
                    None,
                    None,
                    &mut needed,
                    NCRYPT_SILENT_FLAG,
                );
                if let Err(e) = size_res {
                    let _ = NCryptFreeObject(key.into());
                    let _ = NCryptFreeObject(prov.into());
                    return Err(CryptoError::InvalidKey(format!(
                        "NCryptExportKey size failed: {e}"
                    )));
                }
                let mut blob = vec![0u8; needed as usize];
                let exp_res = NCryptExportKey(
                    key,
                    None,
                    BCRYPT_ECCPUBLIC_BLOB,
                    None,
                    Some(&mut blob),
                    &mut needed,
                    NCRYPT_SILENT_FLAG,
                );
                let _ = NCryptFreeObject(key.into());
                let _ = NCryptFreeObject(prov.into());
                exp_res
                    .map_err(|e| CryptoError::InvalidKey(format!("NCryptExportKey failed: {e}")))?;

                if blob.len() < 8 + 64 {
                    return Err(CryptoError::InvalidKey("unexpected ECC blob size".into()));
                }
                let mut x = [0u8; 32];
                let mut y = [0u8; 32];
                x.copy_from_slice(&blob[8..40]);
                y.copy_from_slice(&blob[40..72]);
                let uncompressed = Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
                Ok(uncompressed.compress().as_bytes().to_vec())
            }
        }
    }

    impl IdentitySigner for WindowsCngSigner {
        fn public_key_sec1(&self) -> &[u8] {
            &self.pubkey_sec1
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
            let digest = Sha256::digest(message);
            unsafe {
                let mut prov = NCRYPT_PROV_HANDLE::default();
                NCryptOpenStorageProvider(&mut prov, self.prov_name, 0).map_err(|e| {
                    CryptoError::SignFailed(format!("NCryptOpenStorageProvider failed: {e}"))
                })?;
                let mut key = NCRYPT_KEY_HANDLE::default();
                if let Err(e) = NCryptOpenKey(
                    prov,
                    &mut key,
                    PCWSTR(self.key_name.as_ptr()),
                    CERT_KEY_SPEC(0),
                    self.flags | NCRYPT_SILENT_FLAG,
                ) {
                    let _ = NCryptFreeObject(prov.into());
                    return Err(CryptoError::SignFailed(format!(
                        "NCryptOpenKey failed: {e}"
                    )));
                }

                let mut sig_buf = [0u8; 64];
                let mut sig_len = 0u32;
                let res = NCryptSignHash(
                    key,
                    None,
                    &digest,
                    Some(&mut sig_buf),
                    &mut sig_len,
                    NCRYPT_SILENT_FLAG,
                );
                let _ = NCryptFreeObject(key.into());
                let _ = NCryptFreeObject(prov.into());
                res.map_err(|e| CryptoError::SignFailed(format!("NCryptSignHash failed: {e}")))?;

                if sig_len != 64 {
                    return Err(CryptoError::SignFailed(format!(
                        "unexpected P-256 signature length: {sig_len}"
                    )));
                }
                let sig = Signature::from_slice(&sig_buf)
                    .map_err(|e| CryptoError::SignFailed(e.to_string()))?;
                let sig = sig.normalize_s();
                Ok(sig.to_bytes().to_vec())
            }
        }

        fn protection_level(&self) -> KeyProtectionLevel {
            self.level
        }
    }

    pub fn default_host_key_name() -> &'static str {
        // Use a scoped name to avoid colliding with unrelated software.
        "RemoteNovaDesk_Host_Identity_P256_v1"
    }

    pub fn default_provider_hint() -> &'static str {
        if probe_tpm_available() {
            "TPM 2.0 (MS_PLATFORM_CRYPTO_PROVIDER)"
        } else {
            "Software KSP (MS_KEY_STORAGE_PROVIDER)"
        }
    }

    #[allow(dead_code)]
    const _UNUSED: PCWSTR = w!("RemoteNovaDesk");
}
