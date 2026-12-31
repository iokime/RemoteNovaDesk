// SPDX-License-Identifier: Apache-2.0
//! Hybrid Fleet PKI: compact `COSE_Sign1` / canonical CBOR delegated device certificates
//! and monotonic anti-rollback signed CRLs (no X.509 ASN.1 bloat).

use crate::identity::{verify_p256_signature, CryptoError, IdentitySigner, InMemoryP256Signer};
use coset::{iana, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder};
use rnova_proto::{from_cbor_strict, to_cbor, CapabilityFlags, DeviceClass};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedHosts {
    Any,
    List(Vec<[u8; 16]>),
}

impl AllowedHosts {
    pub fn permits(&self, host_id: &[u8; 16]) -> bool {
        match self {
            AllowedHosts::Any => true,
            AllowedHosts::List(ids) => ids.iter().any(|id| id == host_id),
        }
    }
}

/// Canonical CBOR delegated device certificate payload wrapped inside `COSE_Sign1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedCert {
    pub version: u8,
    pub cert_id: u64,
    pub subject_device_id: [u8; 16],
    pub subject_pubkey_sec1: Vec<u8>,
    pub device_class: DeviceClass,
    pub allowed_hosts: AllowedHosts,
    pub capabilities: CapabilityFlags,
    pub not_before: i64,
    pub not_after: i64,
    pub min_crl_epoch: u64,
}

/// Canonical CBOR Certificate Revocation List payload wrapped inside `COSE_Sign1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCrlPayload {
    pub owner_id: [u8; 16],
    pub epoch: u64,
    pub issued_at: i64,
    pub next_update: i64,
    pub revoked_cert_ids: BTreeSet<u64>,
    pub revoked_pubkeys_sec1: BTreeSet<Vec<u8>>,
}

/// Owner Root Key (held offline / YubiKey / primary native device — NEVER in browsers!).
pub struct OwnerRootKey {
    signer: InMemoryP256Signer,
    owner_id: [u8; 16],
}

impl OwnerRootKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let signer = InMemoryP256Signer::generate()?;
        let owner_id = crate::identity::device_id_from_pubkey(signer.public_key_sec1());
        Ok(Self { signer, owner_id })
    }

    pub fn from_signer(signer: InMemoryP256Signer) -> Self {
        let owner_id = crate::identity::device_id_from_pubkey(signer.public_key_sec1());
        Self { signer, owner_id }
    }

    pub fn public_key_sec1(&self) -> &[u8] {
        self.signer.public_key_sec1()
    }

    pub fn owner_id(&self) -> &[u8; 16] {
        &self.owner_id
    }

    /// Mint a `COSE_Sign1` delegated certificate. Enforces browser TTL and capability caps.
    pub fn sign_cert(&self, cert: &DelegatedCert) -> Result<Vec<u8>, CryptoError> {
        if cert.version != 1 {
            return Err(CryptoError::CertError("unsupported cert version".into()));
        }
        let ttl = cert.not_after.saturating_sub(cert.not_before);
        if ttl <= 0 || ttl > cert.device_class.max_ttl_seconds() {
            return Err(CryptoError::CertError(format!(
                "TTL {ttl}s exceeds max {}s for {:?}",
                cert.device_class.max_ttl_seconds(),
                cert.device_class
            )));
        }
        if cert.device_class.is_browser()
            && !CapabilityFlags::BROWSER_MAX.contains(cert.capabilities)
        {
            return Err(CryptoError::CertError(
                "browser certificates cannot carry ADMIN, PAIR, SECURE_DESKTOP, or POWER_CTRL"
                    .into(),
            ));
        }
        let payload = to_cbor(cert)?;
        sign_cose_p256(&self.signer, payload)
    }

    /// Mint a monotonic signed CRL wrapped in `COSE_Sign1`.
    pub fn sign_crl(&self, crl: &SignedCrlPayload) -> Result<Vec<u8>, CryptoError> {
        let payload = to_cbor(crl)?;
        sign_cose_p256(&self.signer, payload)
    }
}

fn sign_cose_p256(signer: &dyn IdentitySigner, payload: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .build();
    let cose = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .try_create_signature(&[], |tbs| signer.sign(tbs))
        .map_err(|e| CryptoError::SignFailed(format!("COSE_Sign1 error: {e}")))?
        .build();
    cose.to_vec()
        .map_err(|e| CryptoError::CertError(format!("COSE encode failed: {e}")))
}

fn verify_cose_p256(root_pubkey_sec1: &[u8], cose_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cose = CoseSign1::from_slice(cose_bytes)
        .map_err(|e| CryptoError::CertError(format!("COSE decode failed: {e}")))?;
    if cose.protected.header.alg != Some(coset::Algorithm::Assigned(iana::Algorithm::ES256)) {
        return Err(CryptoError::CertError(
            "COSE_Sign1 algorithm must be ES256".into(),
        ));
    }
    cose.verify_signature(&[], |sig, tbs| {
        verify_p256_signature(root_pubkey_sec1, tbs, sig)
    })
    .map_err(|_| CryptoError::VerifyFailed("COSE_Sign1 root signature invalid".into()))?;
    cose.payload
        .ok_or_else(|| CryptoError::CertError("COSE_Sign1 missing payload".into()))
}

/// Host-side persistent trust store enforcing pinned `PK_root`, anti-rollback CRL epochs,
/// TTL checks, host scoping, and capability bitmasks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostTrustStore {
    pub host_device_id: [u8; 16],
    pub owner_root_pubkey_sec1: Vec<u8>,
    pub max_seen_crl_epoch: u64,
    pub crl_next_update: i64,
    pub revoked_cert_ids: BTreeSet<u64>,
    pub revoked_pubkeys_sec1: BTreeSet<Vec<u8>>,
    pub strict_crl_freshness: bool,
    pub crl_grace_secs: i64,
}

impl HostTrustStore {
    pub fn new(host_device_id: [u8; 16], owner_root_pubkey_sec1: Vec<u8>) -> Self {
        Self {
            host_device_id,
            owner_root_pubkey_sec1,
            max_seen_crl_epoch: 0,
            crl_next_update: i64::MAX / 2,
            revoked_cert_ids: BTreeSet::new(),
            revoked_pubkeys_sec1: BTreeSet::new(),
            strict_crl_freshness: false,
            crl_grace_secs: 3600,
        }
    }

    pub fn save_json(&self, path: &Path) -> Result<(), CryptoError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json =
            serde_json::to_vec_pretty(self).map_err(|e| CryptoError::CertError(e.to_string()))?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_json(path: &Path) -> Result<Self, CryptoError> {
        let data = std::fs::read(path)?;
        serde_json::from_slice(&data).map_err(|e| CryptoError::CertError(e.to_string()))
    }

    /// Verify and apply a signed CRL (e.g., stapled by a client inside Noise Msg 3).
    /// Rejects any CRL with `epoch < max_seen_crl_epoch` (anti-rollback against hostile VPS).
    pub fn ingest_crl(&mut self, crl_cose: &[u8]) -> Result<u64, CryptoError> {
        let payload = verify_cose_p256(&self.owner_root_pubkey_sec1, crl_cose)?;
        let crl: SignedCrlPayload = from_cbor_strict(&payload)?;
        let expected_owner = crate::identity::device_id_from_pubkey(&self.owner_root_pubkey_sec1);
        if crl.owner_id != expected_owner {
            return Err(CryptoError::CrlError("CRL owner_id mismatch".into()));
        }
        if crl.epoch < self.max_seen_crl_epoch {
            return Err(CryptoError::CrlError(format!(
                "CRL rollback rejected (received epoch {} < max seen {})",
                crl.epoch, self.max_seen_crl_epoch
            )));
        }
        if crl.epoch > self.max_seen_crl_epoch {
            self.max_seen_crl_epoch = crl.epoch;
            self.crl_next_update = crl.next_update;
            self.revoked_cert_ids.extend(crl.revoked_cert_ids);
            self.revoked_pubkeys_sec1.extend(crl.revoked_pubkeys_sec1);
        }
        Ok(self.max_seen_crl_epoch)
    }

    /// Locally revoke a certificate or public key immediately on the host.
    pub fn revoke_local_pubkey(&mut self, pubkey_sec1: Vec<u8>) {
        self.revoked_pubkeys_sec1.insert(pubkey_sec1);
    }

    /// Verify a client's `COSE_Sign1` delegated certificate (plus optional stapled CRL).
    pub fn verify_client_cert(
        &mut self,
        cert_cose: &[u8],
        presented_pubkey_sec1: &[u8],
        stapled_crl_cose: Option<&[u8]>,
        now_unix: i64,
    ) -> Result<DelegatedCert, CryptoError> {
        if let Some(crl_bytes) = stapled_crl_cose {
            self.ingest_crl(crl_bytes)?;
        }
        if self.strict_crl_freshness
            && now_unix > self.crl_next_update.saturating_add(self.crl_grace_secs)
        {
            return Err(CryptoError::CrlError(
                "strict CRL freshness violated: CRL expired".into(),
            ));
        }

        let payload = verify_cose_p256(&self.owner_root_pubkey_sec1, cert_cose)?;
        let cert: DelegatedCert = from_cbor_strict(&payload)?;

        if cert.version != 1 {
            return Err(CryptoError::CertError("unsupported cert version".into()));
        }
        if !bool::from(cert.subject_pubkey_sec1.ct_eq(presented_pubkey_sec1)) {
            return Err(CryptoError::VerifyFailed(
                "certificate subject pubkey does not match Noise peer pubkey".into(),
            ));
        }
        if now_unix < cert.not_before || now_unix > cert.not_after {
            return Err(CryptoError::CertError(
                "certificate expired or not yet valid".into(),
            ));
        }
        if cert.device_class.is_browser()
            && !CapabilityFlags::BROWSER_MAX.contains(cert.capabilities)
        {
            return Err(CryptoError::CertError(
                "browser certificate contains forbidden elevated capabilities".into(),
            ));
        }
        if !cert.allowed_hosts.permits(&self.host_device_id) {
            return Err(CryptoError::CertError(
                "certificate is not scoped for this host".into(),
            ));
        }
        if cert.min_crl_epoch > self.max_seen_crl_epoch {
            return Err(CryptoError::CrlError(format!(
                "host CRL epoch {} is behind certificate min_crl_epoch {}",
                self.max_seen_crl_epoch, cert.min_crl_epoch
            )));
        }
        if self.revoked_cert_ids.contains(&cert.cert_id)
            || self
                .revoked_pubkeys_sec1
                .contains(&cert.subject_pubkey_sec1)
        {
            return Err(CryptoError::CrlError(format!(
                "certificate {} or key is revoked",
                cert.cert_id
            )));
        }
        Ok(cert)
    }
}
