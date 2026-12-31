// SPDX-License-Identifier: Apache-2.0
//! Plane-A Account Client: Google OIDC + PKCE, Email OTP, opt-in SMS OTP,
//! Zero-Knowledge `Argon2id` + `AES-256-GCM` E2EE Key Vault sync, and encrypted device list.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rnova_crypto::vault::{EncryptedVault, KdfParams};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub service: String,
    pub version: String,
    pub auth_mode: String,
    pub google_oidc: bool,
    pub email_otp: bool,
    pub smtp_configured: bool,
    pub sms_otp: bool,
    pub emergency_turn: bool,
    pub active_connections: usize,
    pub online_hosts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtpChallenge {
    pub challenge_id: String,
    pub message: String,
    pub ttl_secs: u64,
    pub security_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub account_id: String,
    pub session_token: String,
    pub plane: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetDeviceEntry {
    pub id: String,
    pub label: String,
    pub host_id: String,
    pub mac_address: Option<String>,
    pub relay_url: Option<String>,
}

/// Convert `ws(s)://host[:port]/v1/ws` to `http(s)://host[:port]`.
pub fn normalize_http_base(relay_ws_url: &str) -> String {
    let trimmed = relay_ws_url.trim().trim_end_matches('/');
    let without_path = if let Some(idx) = trimmed.find("/v1/ws") {
        &trimmed[..idx]
    } else {
        trimmed
    };
    if let Some(rest) = without_path.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = without_path.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        without_path.to_string()
    }
}

/// HTTP client for Plane-A account auth & Zero-Knowledge E2EE Vault on `rnova-signal`.
#[derive(Clone)]
pub struct AccountClient {
    http: reqwest::Client,
    base_url: String,
}

impl AccountClient {
    pub fn new(relay_ws_url: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url: normalize_http_base(relay_ws_url),
        }
    }

    pub fn google_start_url(
        &self,
        code_challenge: &str,
        state: &str,
        redirect_uri: &str,
    ) -> String {
        format!(
            "{}/v1/auth/google/start?code_challenge={}&state={}&redirect_uri={}",
            self.base_url, code_challenge, state, redirect_uri
        )
    }

    pub async fn fetch_info(&self) -> anyhow::Result<ServerInfo> {
        let resp = self
            .http
            .get(format!("{}/v1/info", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("HTTP {}", resp.status());
        }
        Ok(resp.json().await?)
    }

    pub async fn request_otp(
        &self,
        channel: &str,
        destination: &str,
    ) -> anyhow::Result<OtpChallenge> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/otp/request", self.base_url))
            .json(&serde_json::json!({
                "channel": channel,
                "destination": destination,
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            anyhow::bail!("OTP request failed: {txt}");
        }
        Ok(resp.json().await?)
    }

    pub async fn verify_otp(
        &self,
        challenge_id: &str,
        destination: &str,
        code: &str,
    ) -> anyhow::Result<AuthSession> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/otp/verify", self.base_url))
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "destination": destination,
                "code": code,
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            anyhow::bail!("OTP verify failed: {txt}");
        }
        Ok(resp.json().await?)
    }

    /// Fetch and decrypt the user's E2EE fleet vault locally using `Argon2id` + `AES-256-GCM`.
    pub async fn fetch_and_unlock_vault(
        &self,
        session: &AuthSession,
        master_passphrase: &str,
    ) -> anyhow::Result<(u64, Vec<FleetDeviceEntry>)> {
        let resp = self
            .http
            .get(format!("{}/v1/vault", self.base_url))
            .bearer_auth(&session.session_token)
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok((0, Vec::new()));
        }
        if !resp.status().is_success() {
            anyhow::bail!("vault fetch failed: HTTP {}", resp.status());
        }
        let body: serde_json::Value = resp.json().await?;
        let version = body["version"].as_u64().unwrap_or(0);
        let blob_json = body["blob_json"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing blob_json"))?;
        let vault: EncryptedVault = serde_json::from_str(blob_json)?;
        let plaintext = vault.open(master_passphrase)?;
        let devices: Vec<FleetDeviceEntry> = serde_json::from_slice(&plaintext)?;
        Ok((version, devices))
    }

    /// Encrypt and upload the user's E2EE fleet vault using optimistic concurrency versioning.
    pub async fn save_encrypted_vault(
        &self,
        session: &AuthSession,
        master_passphrase: &str,
        expected_version: u64,
        devices: &[FleetDeviceEntry],
    ) -> anyhow::Result<u64> {
        let pt = serde_json::to_vec(devices)?;
        let next_ver = expected_version + 1;
        let vault = EncryptedVault::seal(
            &session.account_id,
            next_ver,
            master_passphrase,
            KdfParams::production()?,
            &pt,
        )?;
        let blob_json = serde_json::to_string(&vault)?;
        let resp = self
            .http
            .put(format!("{}/v1/vault", self.base_url))
            .bearer_auth(&session.session_token)
            .json(&serde_json::json!({
                "expected_version": expected_version,
                "blob_json": blob_json,
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("vault save failed: HTTP {}", resp.status());
        }
        let out: serde_json::Value = resp.json().await?;
        Ok(out["version"].as_u64().unwrap_or(next_ver))
    }

    /// Save an opaque encrypted device record (metadata ciphertext only).
    pub async fn put_device_meta(
        &self,
        session: &AuthSession,
        device_id: &str,
        ciphertext: &[u8],
    ) -> anyhow::Result<()> {
        let resp = self
            .http
            .put(format!("{}/v1/devices/{device_id}", self.base_url))
            .bearer_auth(&session.session_token)
            .json(&serde_json::json!({
                "meta_ciphertext_b64": B64.encode(ciphertext),
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("put_device failed: HTTP {}", resp.status());
        }
        Ok(())
    }
}
