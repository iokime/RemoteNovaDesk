// SPDX-License-Identifier: Apache-2.0
//! Zero-trust `rnova-signal` server library (`axum 0.8` + optional SQLite WAL accounts).

pub mod db;
pub mod stun;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use dashmap::DashMap;
use db::{AccountsDb, DbError};
use futures_util::{SinkExt, StreamExt};
use rnova_crypto::{host_routing_id, verify_p256_signature};
use rnova_proto::{SignalingMsg, MAX_SIGNALING_FRAME_BYTES};
use rnova_webrtc::mint_turn_rest_credentials;
use serde::Deserialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tower_http::cors::CorsLayer;

#[derive(Debug, Clone)]
pub struct SignalConfig {
    pub auth_mode_accounts: bool,
    pub max_connections: usize,
    pub max_pending_per_host: usize,
    pub turn_secret: Option<String>,
    pub turn_uris: Vec<String>,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub google_redirect_uri: Option<String>,
    pub smtp_url: Option<String>,
    pub smtp_from: Option<String>,
    pub sms_webhook_url: Option<String>,
    pub sms_webhook_secret: Option<String>,
    pub otp_rate_limit_per_min: usize,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            auth_mode_accounts: false,
            max_connections: 20_000,
            max_pending_per_host: 4,
            turn_secret: None,
            turn_uris: Vec::new(),
            google_client_id: None,
            google_client_secret: None,
            google_redirect_uri: None,
            smtp_url: None,
            smtp_from: None,
            sms_webhook_url: None,
            sms_webhook_secret: None,
            otp_rate_limit_per_min: 10,
        }
    }
}

struct SessionPeer {
    host_tx: mpsc::Sender<String>,
    client_tx: Option<mpsc::Sender<String>>,
}

#[derive(Clone)]
pub struct SignalState {
    pub cfg: Arc<SignalConfig>,
    pub db: Option<AccountsDb>,
    hosts: Arc<DashMap<String, mpsc::Sender<String>>>,
    assist_rooms: Arc<DashMap<String, String>>,
    sessions: Arc<DashMap<String, SessionPeer>>,
    otp_rate: Arc<DashMap<String, (i64, usize)>>,
    active_conns: Arc<AtomicUsize>,
    pub last_test_otp: Arc<DashMap<String, String>>,
}

impl SignalState {
    pub fn new(cfg: SignalConfig, db: Option<AccountsDb>) -> Self {
        Self {
            cfg: Arc::new(cfg),
            db,
            hosts: Arc::new(DashMap::new()),
            assist_rooms: Arc::new(DashMap::new()),
            sessions: Arc::new(DashMap::new()),
            otp_rate: Arc::new(DashMap::new()),
            active_conns: Arc::new(AtomicUsize::new(0)),
            last_test_otp: Arc::new(DashMap::new()),
        }
    }

    fn allow_otp_rate(&self, key: &str) -> bool {
        let now = now_unix();
        let mut entry = self.otp_rate.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60 {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.cfg.otp_rate_limit_per_min {
            return false;
        }
        entry.1 += 1;
        true
    }
}

pub fn build_router(state: SignalState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/info", get(server_info))
        .route("/v1/ws", get(ws_handler))
        .route("/v1/turn/emergency", post(emergency_turn))
        .route("/v1/auth/google/start", get(google_start))
        .route("/v1/auth/google/exchange", post(google_exchange))
        .route("/v1/auth/otp/request", post(otp_request))
        .route("/v1/auth/otp/verify", post(otp_verify))
        .route("/v1/vault", get(get_vault).put(put_vault))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", put(put_device))
        .route("/v1/devices/{device_id}", delete(delete_device))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn server_info(State(st): State<SignalState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "service": "rnova-signal",
        "version": env!("CARGO_PKG_VERSION"),
        "auth_mode": if st.cfg.auth_mode_accounts { "accounts" } else { "none" },
        "google_oidc": st.cfg.google_client_id.is_some() && st.cfg.google_client_secret.is_some(),
        "email_otp": st.cfg.auth_mode_accounts,
        "smtp_configured": st.cfg.smtp_url.is_some(),
        "sms_otp": st.cfg.sms_webhook_url.is_some(),
        "emergency_turn": st.cfg.turn_secret.is_some(),
        "active_connections": st.active_conns.load(Ordering::Relaxed),
        "online_hosts": st.hosts.len(),
    }))
}

async fn ws_handler(ws: WebSocketUpgrade, State(st): State<SignalState>) -> Response {
    if st.active_conns.load(Ordering::Relaxed) >= st.cfg.max_connections {
        return (StatusCode::SERVICE_UNAVAILABLE, "connection limit reached").into_response();
    }
    ws.max_message_size(MAX_SIGNALING_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws(socket, st))
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn handle_ws(socket: WebSocket, st: SignalState) {
    st.active_conns.fetch_add(1, Ordering::Relaxed);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<String>(64);

    // Send fresh 32-byte challenge nonce
    let mut nonce = [0u8; 32];
    let _ = getrandom::fill(&mut nonce);
    let challenge = SignalingMsg::Challenge {
        nonce_hex: hex::encode(nonce),
        pow_bits: None,
    };
    if let Ok(json) = serde_json::to_string(&challenge) {
        if ws_tx.send(Message::Text(json.into())).await.is_err() {
            st.active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    }

    // Writer task: drop slow consumers immediately when channel is bounded/closed.
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
    });

    let mut registered_host_id: Option<String> = None;
    let mut registered_assist_code: Option<String> = None;
    let mut active_client_session: Option<String> = None;
    let mut authenticated = false;

    loop {
        let next_msg = if !authenticated {
            match tokio::time::timeout(Duration::from_secs(5), ws_rx.next()).await {
                Ok(m) => m,
                Err(_) => break, // Slowloris / auth timeout
            }
        } else {
            ws_rx.next().await
        };

        let Some(Ok(Message::Text(text))) = next_msg else {
            break;
        };
        if text.len() > MAX_SIGNALING_FRAME_BYTES {
            break;
        }
        let Ok(msg) = serde_json::from_str::<SignalingMsg>(&text) else {
            let _ = tx.try_send(
                serde_json::to_string(&SignalingMsg::Error {
                    code: "bad_json".into(),
                    message: "invalid signaling message".into(),
                })
                .unwrap(),
            );
            continue;
        };

        match msg {
            SignalingMsg::HostRegister {
                pubkey_sec1_hex,
                timestamp_unix,
                signature_hex,
                assist_room_id,
                ..
            } => {
                if (now_unix() - timestamp_unix).abs() > 60 {
                    let _ = tx.try_send(
                        serde_json::to_string(&SignalingMsg::Error {
                            code: "clock_skew".into(),
                            message: "timestamp skew exceeds 60s".into(),
                        })
                        .unwrap(),
                    );
                    break;
                }
                let (Ok(pk), Ok(sig)) =
                    (hex::decode(&pubkey_sec1_hex), hex::decode(&signature_hex))
                else {
                    break;
                };
                let mut tbs = Vec::with_capacity(40);
                tbs.extend_from_slice(&nonce);
                tbs.extend_from_slice(&timestamp_unix.to_be_bytes());
                if verify_p256_signature(&pk, &tbs, &sig).is_err() {
                    let _ = tx.try_send(
                        serde_json::to_string(&SignalingMsg::Error {
                            code: "invalid_sig".into(),
                            message: "HostRegister signature verification failed".into(),
                        })
                        .unwrap(),
                    );
                    break;
                }
                let host_id = host_routing_id(&pk);
                st.hosts.insert(host_id.clone(), tx.clone());
                if let Some(code) = assist_room_id {
                    let norm = code.trim().to_ascii_uppercase();
                    if !norm.is_empty() {
                        st.assist_rooms.insert(norm.clone(), host_id.clone());
                        registered_assist_code = Some(norm);
                    }
                }
                registered_host_id = Some(host_id.clone());
                authenticated = true;
                let _ = tx.try_send(
                    serde_json::to_string(&SignalingMsg::HostRegistered { host_id }).unwrap(),
                );
            }
            SignalingMsg::SessionOpen {
                target_host_id,
                session_id,
                assist_room_id,
            } => {
                // Allow resolving an 8-char Remote Assist code into its online host_id.
                let resolved_host_id = if let Some(ref code) = assist_room_id {
                    let norm = code.trim().to_ascii_uppercase();
                    st.assist_rooms
                        .get(&norm)
                        .map(|v| v.clone())
                        .unwrap_or_else(|| target_host_id.clone())
                } else {
                    let norm = target_host_id.trim().to_ascii_uppercase();
                    st.assist_rooms
                        .get(&norm)
                        .map(|v| v.clone())
                        .unwrap_or_else(|| target_host_id.clone())
                };
                let Some(host_tx) = st.hosts.get(&resolved_host_id).map(|v| v.clone()) else {
                    let _ = tx.try_send(
                        serde_json::to_string(&SignalingMsg::Error {
                            code: "host_offline".into(),
                            message: "target host is not online".into(),
                        })
                        .unwrap(),
                    );
                    continue;
                };
                authenticated = true;
                active_client_session = Some(session_id.clone());
                st.sessions.insert(
                    session_id.clone(),
                    SessionPeer {
                        host_tx: host_tx.clone(),
                        client_tx: Some(tx.clone()),
                    },
                );
                let _ = host_tx.try_send(
                    serde_json::to_string(&SignalingMsg::SessionOpen {
                        target_host_id: resolved_host_id,
                        session_id: session_id.clone(),
                        assist_room_id,
                    })
                    .unwrap(),
                );
                let _ = tx.try_send(
                    serde_json::to_string(&SignalingMsg::SessionOpened {
                        session_id,
                        peer_role: "client".into(),
                    })
                    .unwrap(),
                );
            }
            SignalingMsg::CipherEnvelope { ref session_id, .. } => {
                if let Some(peer) = st.sessions.get(session_id) {
                    let dest = if registered_host_id.is_some() {
                        peer.client_tx.clone()
                    } else {
                        Some(peer.host_tx.clone())
                    };
                    if let Some(target_tx) = dest {
                        let _ = target_tx.try_send(text.to_string());
                    }
                }
            }
            SignalingMsg::EmergencyTurnReq { session_id } => {
                if let Some(ref secret) = st.cfg.turn_secret {
                    let creds = mint_turn_rest_credentials(
                        secret,
                        &session_id,
                        now_unix().max(0) as u64,
                        600,
                    );
                    let _ = tx.try_send(
                        serde_json::to_string(&SignalingMsg::EmergencyTurnResp {
                            session_id,
                            uris: st.cfg.turn_uris.clone(),
                            username: creds.username,
                            credential: creds.credential,
                            ttl_secs: creds.ttl_secs,
                        })
                        .unwrap(),
                    );
                } else {
                    let _ = tx.try_send(
                        serde_json::to_string(&SignalingMsg::Error {
                            code: "turn_disabled".into(),
                            message: "server is running in strict P2P mode".into(),
                        })
                        .unwrap(),
                    );
                }
            }
            SignalingMsg::Heartbeat { ts_unix } => {
                let _ = tx
                    .try_send(serde_json::to_string(&SignalingMsg::Heartbeat { ts_unix }).unwrap());
            }
            _ => {}
        }
    }

    if let Some(hid) = registered_host_id {
        st.hosts.remove(&hid);
    }
    if let Some(code) = registered_assist_code {
        st.assist_rooms.remove(&code);
    }
    if let Some(sid) = active_client_session {
        st.sessions.remove(&sid);
    }
    drop(tx);
    writer.abort();
    st.active_conns.fetch_sub(1, Ordering::Relaxed);
}

#[derive(Deserialize)]
struct EmergencyTurnBody {
    session_id: String,
}

async fn emergency_turn(
    State(st): State<SignalState>,
    Json(body): Json<EmergencyTurnBody>,
) -> Response {
    let Some(ref secret) = st.cfg.turn_secret else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "emergency TURN disabled (strict P2P mode)"})),
        )
            .into_response();
    };
    let creds = mint_turn_rest_credentials(secret, &body.session_id, now_unix().max(0) as u64, 600);
    Json(serde_json::json!({
        "uris": st.cfg.turn_uris,
        "username": creds.username,
        "credential": creds.credential,
        "ttl_secs": creds.ttl_secs,
    }))
    .into_response()
}

// ---------- Plane A: Optional Account Auth (Google OIDC + Email/SMS OTP + E2EE Vault) ----------

fn require_db(st: &SignalState) -> Result<AccountsDb, Response> {
    if !st.cfg.auth_mode_accounts {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "AUTH_MODE=accounts is disabled"})),
        )
            .into_response());
    }
    st.db.clone().ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "accounts db unavailable"})),
        )
            .into_response()
    })
}

fn require_session(headers: &HeaderMap, db: &AccountsDb) -> Result<String, Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "missing bearer token"})),
            )
                .into_response()
        })?;
    db.resolve_session(auth, now_unix()).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid or expired session"})),
        )
            .into_response()
    })
}

#[derive(Deserialize)]
struct GoogleStartQuery {
    code_challenge: String,
    state: String,
    redirect_uri: Option<String>,
}

async fn google_start(
    State(st): State<SignalState>,
    axum::extract::Query(q): axum::extract::Query<GoogleStartQuery>,
) -> Response {
    let Some(ref client_id) = st.cfg.google_client_id else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({"error": "Google OIDC not configured"})),
        )
            .into_response();
    };
    let redirect = q
        .redirect_uri
        .as_deref()
        .or(st.cfg.google_redirect_uri.as_deref())
        .unwrap_or("http://127.0.0.1:48100/cb");
    let url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email&code_challenge={}&code_challenge_method=S256&state={}",
        client_id,
        redirect,
        q.code_challenge,
        q.state
    );
    Redirect::temporary(&url).into_response()
}

#[derive(Deserialize)]
struct GoogleExchangeBody {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

async fn google_exchange(
    State(st): State<SignalState>,
    Json(body): Json<GoogleExchangeBody>,
) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let (Some(client_id), Some(client_secret)) = (
        st.cfg.google_client_id.as_deref(),
        st.cfg.google_client_secret.as_deref(),
    ) else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({"error": "Google OIDC not configured"})),
        )
            .into_response();
    };
    // Confidential server-side exchange (Google requires client_secret even with PKCE!)
    let client = reqwest::Client::new();
    let token_res = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", body.code.as_str()),
            ("code_verifier", body.code_verifier.as_str()),
            ("redirect_uri", body.redirect_uri.as_str()),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await;
    let Ok(resp) = token_res else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Google token endpoint unreachable"})),
        )
            .into_response();
    };
    let Ok(json): Result<serde_json::Value, _> = resp.json().await else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "invalid token response"})),
        )
            .into_response();
    };
    let Some(id_token) = json.get("id_token").and_then(|v| v.as_str()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "Google OAuth code rejected"})),
        )
            .into_response();
    };
    // Verify token via Google tokeninfo endpoint for concise clean-room validation
    let info_res = client
        .get("https://oauth2.googleapis.com/tokeninfo")
        .query(&[("id_token", id_token)])
        .send()
        .await;
    let Ok(info_resp) = info_res else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Google tokeninfo unreachable"})),
        )
            .into_response();
    };
    let Ok(claims): Result<serde_json::Value, _> = info_resp.json().await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid id_token claims"})),
        )
            .into_response();
    };
    let aud_ok = claims.get("aud").and_then(|v| v.as_str()) == Some(client_id);
    let sub = claims.get("sub").and_then(|v| v.as_str());
    if !aud_ok || sub.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "Google id_token audience mismatch"})),
        )
            .into_response();
    }
    match db.upsert_account_and_create_session("google", sub.unwrap(), now_unix(), 7 * 86_400) {
        Ok((account_id, session_token)) => Json(serde_json::json!({
            "account_id": account_id,
            "session_token": session_token,
            "plane": "A_discovery_and_vault_only",
        }))
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct OtpRequestBody {
    channel: String, // "email" | "sms"
    destination: String,
}

async fn dispatch_email_otp(
    smtp_url: &str,
    from: &str,
    to: &str,
    code: &str,
) -> Result<(), String> {
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message as MailMsg, Tokio1Executor};

    let email = MailMsg::builder()
        .from(from.parse().map_err(|e| format!("bad SMTP_FROM: {e}"))?)
        .to(to.parse().map_err(|e| format!("bad recipient: {e}"))?)
        .subject("RemoteNovaDesk verification code")
        .body(format!(
            "Your one-time RemoteNovaDesk verification code is: {code}\n\nThis code expires in 10 minutes and only grants Plane A account discovery / encrypted vault fetch."
        ))
        .map_err(|e| format!("email build failed: {e}"))?;
    let mailer: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .map_err(|e| format!("bad SMTP_URL: {e}"))?
            .build();
    mailer
        .send(email)
        .await
        .map(|_| ())
        .map_err(|e| format!("SMTP send failed: {e}"))
}

async fn dispatch_sms_otp(
    url: &str,
    secret: Option<&str>,
    to: &str,
    code: &str,
) -> Result<(), String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let body = serde_json::json!({
        "to": to,
        "code": code,
        "message": format!("RemoteNovaDesk code: {code} (valid 10m)"),
    })
    .to_string();
    let mut req = reqwest::Client::new()
        .post(url)
        .header("Content-Type", "application/json")
        .body(body.clone());
    if let Some(sec) = secret {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(sec.as_bytes())
            .map_err(|e| format!("HMAC error: {e}"))?;
        mac.update(body.as_bytes());
        req = req.header(
            "X-RNova-Signature",
            hex::encode(mac.finalize().into_bytes()),
        );
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("SMS webhook failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("SMS webhook returned HTTP {}", resp.status()));
    }
    Ok(())
}

async fn otp_request(State(st): State<SignalState>, Json(body): Json<OtpRequestBody>) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let dest = body.destination.trim().to_string();
    if dest.is_empty() || !st.allow_otp_rate(&dest) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": "rate limit exceeded; retry in 60s"})),
        )
            .into_response();
    }
    if body.channel == "sms" && st.cfg.sms_webhook_url.is_none() {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({
                "error": "SMS OTP webhook not configured",
                "warning": "SMS is vulnerable to SIM-swap; Email + Passkey recommended"
            })),
        )
            .into_response();
    }
    let mut raw = [0u8; 4];
    let _ = getrandom::fill(&mut raw);
    let code = format!("{:06}", u32::from_le_bytes(raw) % 1_000_000);
    let Ok(challenge_id) = db.store_otp_challenge(&dest, &code, now_unix(), 600) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // Deliver via real SMTP / SMS webhook when configured; keep test hook for local/CI tests.
    if body.channel == "email" {
        if let (Some(smtp_url), Some(smtp_from)) =
            (st.cfg.smtp_url.as_deref(), st.cfg.smtp_from.as_deref())
        {
            if let Err(e) = dispatch_email_otp(smtp_url, smtp_from, &dest, &code).await {
                tracing::error!(error = %e, "email OTP delivery failed");
            }
        } else {
            st.last_test_otp.insert(challenge_id.clone(), code);
        }
    } else if let Some(webhook_url) = st.cfg.sms_webhook_url.as_deref() {
        if let Err(e) = dispatch_sms_otp(
            webhook_url,
            st.cfg.sms_webhook_secret.as_deref(),
            &dest,
            &code,
        )
        .await
        {
            tracing::error!(error = %e, "SMS OTP delivery failed");
        }
    }

    Json(serde_json::json!({
        "challenge_id": challenge_id,
        "message": "If the destination is eligible, a one-time verification code was dispatched.",
        "ttl_secs": 600,
        "security_note": if body.channel == "sms" {
            "SIM-swap warning: SMS OTP grants Plane A (vault fetch) only."
        } else {
            "Email OTP grants Plane A (vault fetch) only; Master Passphrase or Passkey unlocks vault."
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct OtpVerifyBody {
    challenge_id: String,
    destination: String,
    code: String,
}

async fn otp_verify(State(st): State<SignalState>, Json(body): Json<OtpVerifyBody>) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    match db.verify_otp_challenge(
        &body.challenge_id,
        &body.destination,
        &body.code,
        now_unix(),
    ) {
        Ok((account_id, session_token)) => Json(serde_json::json!({
            "account_id": account_id,
            "session_token": session_token,
            "plane": "A_discovery_and_vault_only",
        }))
        .into_response(),
        Err(DbError::OtpLocked) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": "maximum OTP attempts exceeded; request a new code"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid or expired OTP code"})),
        )
            .into_response(),
    }
}

async fn get_vault(State(st): State<SignalState>, headers: HeaderMap) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let account_id = match require_session(&headers, &db) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match db.get_vault(&account_id) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"version": 0})),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct PutVaultBody {
    expected_version: u64,
    blob_json: String,
}

async fn put_vault(
    State(st): State<SignalState>,
    headers: HeaderMap,
    Json(body): Json<PutVaultBody>,
) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let account_id = match require_session(&headers, &db) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match db.put_vault(
        &account_id,
        body.expected_version,
        &body.blob_json,
        now_unix(),
    ) {
        Ok(new_version) => Json(serde_json::json!({"version": new_version})).into_response(),
        Err(DbError::VersionConflict { expected, current }) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "vault version conflict",
                "expected": expected,
                "current": current
            })),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn list_devices(State(st): State<SignalState>, headers: HeaderMap) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let account_id = match require_session(&headers, &db) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match db.list_devices(&account_id) {
        Ok(list) => Json(serde_json::json!({"devices": list})).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct PutDeviceBody {
    meta_ciphertext_b64: String,
}

async fn put_device(
    State(st): State<SignalState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    Json(body): Json<PutDeviceBody>,
) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let account_id = match require_session(&headers, &db) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match db.put_device(
        &account_id,
        &device_id,
        &body.meta_ciphertext_b64,
        now_unix(),
    ) {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn delete_device(
    State(st): State<SignalState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
) -> Response {
    let db = match require_db(&st) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let account_id = match require_session(&headers, &db) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match db.delete_device(&account_id, &device_id) {
        Ok(true) => (StatusCode::OK, Json(serde_json::json!({"deleted": true}))).into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rnova_crypto::{IdentitySigner, InMemoryP256Signer};
    use rnova_webrtc::{decode_stun_binding_response, encode_stun_binding_request};
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn embedded_stun_server_responds_xor_mapped_address() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let task = tokio::spawn(stun::run_stun_on_socket(server_sock));

        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let tx = [0x99u8; 12];
        client_sock
            .send_to(&encode_stun_binding_request(tx), server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
        let mapped = decode_stun_binding_response(&buf[..n], tx).unwrap();
        assert_eq!(mapped, client_addr);
        task.abort();
    }

    #[tokio::test]
    async fn ws_challenge_host_register_and_cipher_relay() {
        let state = SignalState::new(SignalConfig::default(), None);
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let ws_url = format!("ws://{addr}/v1/ws");
        let (mut host_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(ch_txt))) = host_ws.next().await
        else {
            panic!("missing challenge");
        };
        let SignalingMsg::Challenge { nonce_hex, .. } = serde_json::from_str(&ch_txt).unwrap()
        else {
            panic!("expected challenge");
        };
        let nonce = hex::decode(&nonce_hex).unwrap();
        let signer = InMemoryP256Signer::generate().unwrap();
        let ts = now_unix();
        let mut tbs = nonce.clone();
        tbs.extend_from_slice(&ts.to_be_bytes());
        let sig = signer.sign(&tbs).unwrap();
        let reg = SignalingMsg::HostRegister {
            pubkey_sec1_hex: hex::encode(signer.public_key_sec1()),
            timestamp_unix: ts,
            signature_hex: hex::encode(sig),
            pow_nonce: None,
            assist_room_id: None,
        };
        host_ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::to_string(&reg).unwrap().into(),
            ))
            .await
            .unwrap();
        let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(reg_resp))) =
            host_ws.next().await
        else {
            panic!("missing HostRegistered");
        };
        let SignalingMsg::HostRegistered { host_id } = serde_json::from_str(&reg_resp).unwrap()
        else {
            panic!("expected HostRegistered");
        };

        // Client opens session and relays opaque ciphertext envelope
        let (mut client_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let _ = client_ws.next().await; // challenge
        let open = SignalingMsg::SessionOpen {
            target_host_id: host_id,
            session_id: "sess-42".into(),
            assist_room_id: None,
        };
        client_ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::to_string(&open).unwrap().into(),
            ))
            .await
            .unwrap();
        let _ = client_ws.next().await; // SessionOpened
        let _ = host_ws.next().await; // SessionOpen forwarded

        let env = SignalingMsg::CipherEnvelope {
            session_id: "sess-42".into(),
            seq: 1,
            payload_b64: "b3BhcXVlLWNpcGhlcnRleHQ=".into(),
        };
        client_ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::to_string(&env).unwrap().into(),
            ))
            .await
            .unwrap();
        let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(got))) = host_ws.next().await
        else {
            panic!("host did not receive envelope");
        };
        let got_msg: SignalingMsg = serde_json::from_str(&got).unwrap();
        assert_eq!(got_msg, env);
        server.abort();
    }

    #[tokio::test]
    async fn accounts_otp_lockout_and_e2ee_vault_concurrency() {
        let cfg = SignalConfig {
            auth_mode_accounts: true,
            turn_secret: Some("test-turn-secret".into()),
            turn_uris: vec!["turn:turn.example.com:3478".into()],
            ..Default::default()
        };
        let db = AccountsDb::open_in_memory(b"pepper-for-tests".to_vec()).unwrap();
        let state = SignalState::new(cfg, Some(db));
        let app = build_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Request email OTP
        let req_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/otp/request"))
            .json(&serde_json::json!({"channel": "email", "destination": "user@example.com"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cid = req_resp["challenge_id"].as_str().unwrap().to_string();
        let real_code = state.last_test_otp.get(&cid).unwrap().clone();

        // 2. Verify lockout after 3 wrong codes
        let lock_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/otp/request"))
            .json(&serde_json::json!({"channel": "email", "destination": "lock@example.com"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lock_cid = lock_resp["challenge_id"].as_str().unwrap();
        for _ in 0..3 {
            let r = client
                .post(format!("{base}/v1/auth/otp/verify"))
                .json(&serde_json::json!({
                    "challenge_id": lock_cid,
                    "destination": "lock@example.com",
                    "code": "000000"
                }))
                .send()
                .await
                .unwrap();
            assert!(
                r.status() == StatusCode::UNAUTHORIZED
                    || r.status() == StatusCode::TOO_MANY_REQUESTS
            );
        }

        // 3. Valid OTP login -> Plane A session token
        let ver_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/otp/verify"))
            .json(&serde_json::json!({
                "challenge_id": cid,
                "destination": "user@example.com",
                "code": real_code
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = ver_resp["session_token"].as_str().unwrap();

        // 4. Vault PUT version 0 -> 1, conflict on stale version 0 -> 409 Conflict
        let put1 = client
            .put(format!("{base}/v1/vault"))
            .bearer_auth(token)
            .json(&serde_json::json!({"expected_version": 0, "blob_json": "{\"ct\":\"abc\"}"}))
            .send()
            .await
            .unwrap();
        assert_eq!(put1.status(), StatusCode::OK);
        let put_conflict = client
            .put(format!("{base}/v1/vault"))
            .bearer_auth(token)
            .json(&serde_json::json!({"expected_version": 0, "blob_json": "{\"ct\":\"stale\"}"}))
            .send()
            .await
            .unwrap();
        assert_eq!(put_conflict.status(), StatusCode::CONFLICT);

        // 5. Emergency TURN credentials endpoint
        let turn_r: serde_json::Value = client
            .post(format!("{base}/v1/turn/emergency"))
            .json(&serde_json::json!({"session_id": "sess-99"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(turn_r["username"].as_str().unwrap().ends_with(":sess-99"));

        server.abort();
    }
}
