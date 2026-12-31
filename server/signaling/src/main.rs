// SPDX-License-Identifier: Apache-2.0
//! `rnova-signal` binary entrypoint — lightweight €4/mo VPS signaling + STUN server.

use rnova_signal::db::AccountsDb;
use rnova_signal::{build_router, stun, SignalConfig, SignalState};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rnova_signal=info".into()),
        )
        .init();

    let bind_http: SocketAddr = std::env::var("BIND_HTTP")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()?;
    let bind_stun_v4: SocketAddr = std::env::var("BIND_STUN_V4")
        .unwrap_or_else(|_| "0.0.0.0:3478".into())
        .parse()?;
    let auth_mode_accounts = std::env::var("AUTH_MODE")
        .map(|v| v.eq_ignore_ascii_case("accounts"))
        .unwrap_or(false);
    let max_connections = std::env::var("MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let turn_secret = std::env::var("TURN_SECRET").ok().filter(|s| !s.is_empty());
    let turn_uris = std::env::var("TURN_URIS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let db = if auth_mode_accounts {
        let db_path = resolve_database_path();
        let pepper = std::env::var("OTP_HMAC_PEPPER")
            .unwrap_or_else(|_| {
                tracing::warn!("OTP_HMAC_PEPPER not set; generating ephemeral random pepper");
                let mut b = [0u8; 32];
                let _ = getrandom::fill(&mut b);
                hex::encode(b)
            })
            .into_bytes();
        Some(AccountsDb::open(&PathBuf::from(db_path), pepper)?)
    } else {
        None
    };

    let cfg = SignalConfig {
        auth_mode_accounts,
        max_connections,
        max_pending_per_host: 4,
        turn_secret,
        turn_uris,
        google_client_id: std::env::var("GOOGLE_CLIENT_ID")
            .ok()
            .filter(|s| !s.is_empty()),
        google_client_secret: std::env::var("GOOGLE_CLIENT_SECRET")
            .ok()
            .filter(|s| !s.is_empty()),
        google_redirect_uri: std::env::var("GOOGLE_REDIRECT_URI")
            .ok()
            .filter(|s| !s.is_empty()),
        smtp_url: std::env::var("SMTP_URL").ok().filter(|s| !s.is_empty()),
        smtp_from: std::env::var("SMTP_FROM").ok().filter(|s| !s.is_empty()),
        sms_webhook_url: std::env::var("SMS_WEBHOOK_URL")
            .ok()
            .filter(|s| !s.is_empty()),
        sms_webhook_secret: std::env::var("SMS_WEBHOOK_SECRET")
            .ok()
            .filter(|s| !s.is_empty()),
        otp_rate_limit_per_min: std::env::var("OTP_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10),
    };

    // Spawn embedded RFC 8489 STUN responder
    tokio::spawn(async move {
        if let Err(e) = stun::run_stun_server(bind_stun_v4).await {
            tracing::error!(error = %e, "embedded STUN server exited");
        }
    });

    if let Ok(v6_str) = std::env::var("BIND_STUN_V6") {
        if let Ok(v6_addr) = v6_str.parse::<SocketAddr>() {
            tokio::spawn(async move {
                let _ = stun::run_stun_server(v6_addr).await;
            });
        }
    }

    let state = SignalState::new(cfg, db);
    let app = build_router(state);
    let listener = TcpListener::bind(bind_http).await?;
    tracing::info!(%bind_http, auth_mode_accounts, "rnova-signal ready");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Resolve SQLite database path from either `DATABASE_PATH` or `DATABASE_URL`
/// (accepting `sqlite:///data/rnova.db?mode=rwc` from `server/deploy/docker-compose.yml`).
fn resolve_database_path() -> String {
    if let Ok(path) = std::env::var("DATABASE_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(url) = std::env::var("DATABASE_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            let without_scheme = trimmed
                .strip_prefix("sqlite://")
                .or_else(|| trimmed.strip_prefix("sqlite:"))
                .unwrap_or(trimmed);
            let without_query = without_scheme.split('?').next().unwrap_or(without_scheme);
            if !without_query.is_empty() {
                return without_query.to_string();
            }
        }
    }
    "/data/rnova.db".into()
}
