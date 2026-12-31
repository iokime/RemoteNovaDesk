// SPDX-License-Identifier: Apache-2.0
//! Embedded lightweight async RFC 5389/8489 UDP STUN server.
//! Drops non-Binding and >256-byte packets to prevent amplification/reflection abuse.

use dashmap::DashMap;
use rnova_webrtc::{decode_stun_binding_request, encode_stun_binding_response};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;

/// Spawn an embedded STUN Binding responder on `bind_addr`.
pub async fn run_stun_server(bind_addr: SocketAddr) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    tracing::info!(%bind_addr, "embedded RFC 8489 STUN server listening");
    run_stun_on_socket(sock).await
}

pub async fn run_stun_on_socket(sock: UdpSocket) -> std::io::Result<()> {
    let limiter: Arc<DashMap<IpAddr, (u32, Instant)>> = Arc::new(DashMap::new());
    let mut buf = [0u8; 512];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
        // Strict per-IP rate limit (~20 req/sec)
        let now = Instant::now();
        let allowed = {
            let mut entry = limiter.entry(src.ip()).or_insert((0, now));
            if now.duration_since(entry.1).as_secs() >= 1 {
                *entry = (1, now);
                true
            } else if entry.0 < 20 {
                entry.0 += 1;
                true
            } else {
                false
            }
        };
        if !allowed {
            continue;
        }
        if let Some(tx_id) = decode_stun_binding_request(&buf[..n]) {
            let resp = encode_stun_binding_response(tx_id, src);
            let _ = sock.send_to(&resp, src).await;
        }
    }
}
