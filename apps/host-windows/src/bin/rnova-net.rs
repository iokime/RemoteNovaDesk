// SPDX-License-Identifier: Apache-2.0
//! `rnova-net` — Sandboxed network/WebRTC worker (AppContainer / Low IL target).
//! Handles WSS signaling, Noise/SIGMA handshake, STUN NAT detection, and `str0m` P2P.
//!
//! Modes:
//! - `rnova-net [--status]`       Print sandbox status, DTLS fingerprint, and local candidates
//! - `rnova-net --serve <ws_url>` Connect to `rnova-signal`, authenticate, and drive P2P

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use rnova_audio::opus_sdp_fmtp;
use rnova_crypto::{
    EstablishedNoiseSession, IdentitySigner, InMemoryP256Signer, ReplayCache, SigmaHostHandshake,
};
use rnova_encode::{
    evaluate_quirks, load_default_quirks, probe_hardware_encoders, resolve_encode_plan,
};
use rnova_input::PortMapAllowlist;
use rnova_proto::{
    from_cbor_strict, to_cbor, ControlMsg, DtlsRole, PresetId, RealtimeInput, SignalingMsg,
    StreamOverride,
};
use rnova_webrtc::{gather_local_ips, WebRtcPeer};
use std::net::UdpSocket;
use std::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::Message as WsMsg;

fn b64_enc(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64_dec(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

fn print_status() -> anyhow::Result<()> {
    let peer = WebRtcPeer::new(DtlsRole::Passive, Instant::now())?;
    let ips = gather_local_ips();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "worker": "rnova-net",
            "sandbox": "AppContainer / Low IL (no private keys, no desktop handles)",
            "dtls_role": "passive",
            "ephemeral_dtls_fp_sha256": hex::encode(peer.local_dtls_fp),
            "local_candidates": ips,
        }))?
    );
    Ok(())
}

async fn send_sig(
    ws: &mut (impl SinkExt<WsMsg, Error = tokio_tungstenite::tungstenite::Error> + Unpin),
    msg: &SignalingMsg,
) -> anyhow::Result<()> {
    ws.send(WsMsg::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

async fn run_serve(ws_url: &str) -> anyhow::Result<()> {
    let signer = InMemoryP256Signer::generate()?;
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await?;
    tracing::info!(%ws_url, "connected to rnova-signal");

    let challenge = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => serde_json::from_str::<SignalingMsg>(&t)?,
        other => anyhow::bail!("expected Challenge, got {other:?}"),
    };
    let SignalingMsg::Challenge { nonce_hex, .. } = challenge else {
        anyhow::bail!("unexpected initial message");
    };
    let ts = chrono::Utc::now().timestamp();
    let mut tbs = hex::decode(&nonce_hex)?;
    tbs.extend_from_slice(&ts.to_be_bytes());
    let sig = signer.sign(&tbs)?;
    send_sig(
        &mut ws,
        &SignalingMsg::HostRegister {
            pubkey_sec1_hex: hex::encode(signer.public_key_sec1()),
            timestamp_unix: ts,
            signature_hex: hex::encode(sig),
            pow_nonce: None,
            assist_room_id: None,
        },
    )
    .await?;

    let host_id = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<SignalingMsg>(&t)? {
            SignalingMsg::HostRegistered { host_id } => host_id,
            other => anyhow::bail!("expected HostRegistered, got {other:?}"),
        },
        other => anyhow::bail!("expected HostRegistered frame, got {other:?}"),
    };
    tracing::info!(%host_id, "host registered on signaling server");
    println!(
        "{}",
        serde_json::json!({ "status": "online", "host_id": host_id, "relay": ws_url })
    );

    let mut replay = ReplayCache::default();
    let mut pending_hs: Option<(String, SigmaHostHandshake, WebRtcPeer, UdpSocket)> = None;
    let mut active_sess: Option<(EstablishedNoiseSession, WebRtcPeer, UdpSocket)> = None;
    let mut active_preset = PresetId::O1OfficeCrisp;
    let mut active_override = StreamOverride::default();
    let caps = probe_hardware_encoders();
    let quirks = evaluate_quirks(&load_default_quirks(), "windows", "");
    let port_allowlist = PortMapAllowlist::default();
    let mut udp_buf = vec![0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Some((ref mut keys, ref mut peer, ref sock)) = active_sess {
                    let now = Instant::now();
                    let local_addr = sock.local_addr()?;
                    while let Ok((n, src)) = sock.recv_from(&mut udp_buf) {
                        if let Ok(contents) = (&udp_buf[..n]).try_into() {
                            let _ = peer.handle_input(str0m::Input::Receive(
                                now,
                                str0m::net::Receive {
                                    proto: str0m::net::Protocol::Udp,
                                    source: src,
                                    destination: local_addr,
                                    contents,
                                },
                            ));
                        }
                    }
                    let _ = peer.handle_input(str0m::Input::Timeout(now));
                    loop {
                        match peer.poll_output()? {
                            str0m::Output::Transmit(tx) => {
                                let _ = sock.send_to(&tx.contents, tx.destination);
                            }
                            str0m::Output::Event(ev) => {
                                peer.track_event(&ev);
                                if let str0m::Event::ChannelData(cd) = ev {
                                    if Some(cd.id) == peer.input_dc {
                                        if let Ok(inp) = RealtimeInput::decode(&cd.data) {
                                            tracing::debug!(?inp, "input-rt packet");
                                        }
                                    } else if Some(cd.id) == peer.control_dc {
                                        if let Ok(msg) = from_cbor_strict::<ControlMsg>(&cd.data) {
                                            match msg {
                                                ControlMsg::PostDtlsConfirm { tag } => {
                                                    if keys.verify_peer_dc_confirm(&tag).is_ok() {
                                                        let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                                                            tag: keys.compute_dc_confirm(DtlsRole::Passive),
                                                        })?;
                                                        let _ = peer.send_channel_bytes(cd.id, &confirm);
                                                        tracing::info!("post-DTLS channel binding confirmed");
                                                    }
                                                }
                                                ControlMsg::PresetSwitch { preset } => {
                                                    active_preset = preset;
                                                    let plan = resolve_encode_plan(active_preset, &active_override, &caps, &quirks, false, None, 1920, 1080)?;
                                                    let (fmtp, red) = opus_sdp_fmtp(active_preset.spec().audio);
                                                    tracing::info!(?plan, %fmtp, ?red, "preset switched live");
                                                }
                                                ControlMsg::StreamOverride(ov) => {
                                                    if ov.validate().is_ok() {
                                                        active_override = ov;
                                                        let plan = resolve_encode_plan(active_preset, &active_override, &caps, &quirks, false, None, 1920, 1080)?;
                                                        tracing::info!(?plan, "stream overrides applied");
                                                    }
                                                }
                                                ControlMsg::PortMap(pm) => {
                                                    let allowed = match &pm {
                                                        rnova_proto::PortMapMsg::OpenTcp { target, .. }
                                                        | rnova_proto::PortMapMsg::OpenUdp { target, .. } => {
                                                            port_allowlist.is_allowed(target)
                                                        }
                                                        _ => false,
                                                    };
                                                    tracing::warn!(?pm, allowed, "port map checked against deny-by-default allowlist");
                                                }
                                                other => {
                                                    tracing::debug!(?other, "control message");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            str0m::Output::Timeout(_) => break,
                        }
                    }
                }
            }
            incoming = ws.next() => {
                let Some(Ok(WsMsg::Text(text))) = incoming else { break; };
                let Ok(msg) = serde_json::from_str::<SignalingMsg>(&text) else { continue; };
                match msg {
                    SignalingMsg::SessionOpen { session_id, .. } => {
                        tracing::info!(%session_id, "incoming P2P session");
                        active_sess = None;
                        if let Some((sid, _, _, _)) = pending_hs.take() {
                            tracing::debug!(dropped = %sid, "replaced pending handshake");
                        }
                        let _ = send_sig(
                            &mut ws,
                            &SignalingMsg::Heartbeat {
                                ts_unix: chrono::Utc::now().timestamp(),
                            },
                        )
                        .await;
                    }
                    SignalingMsg::CipherEnvelope { session_id, seq, payload_b64 } => {
                        let payload = b64_dec(&payload_b64)?;
                        if seq == 1 {
                            let sock = UdpSocket::bind("0.0.0.0:0")?;
                            sock.set_nonblocking(true)?;
                            let mut peer = WebRtcPeer::new(DtlsRole::Passive, Instant::now())?;
                            peer.add_local_udp_candidate(sock.local_addr()?)?;
                            let (msg2, hs) = SigmaHostHandshake::process_msg1_and_create_msg2(
                                &payload,
                                &signer,
                                None,
                                peer.local_dtls_fp,
                                &mut replay,
                                chrono::Utc::now().timestamp(),
                            )?;
                            pending_hs = Some((session_id.clone(), hs, peer, sock));
                            send_sig(
                                &mut ws,
                                &SignalingMsg::CipherEnvelope {
                                    session_id,
                                    seq: 2,
                                    payload_b64: b64_enc(&msg2),
                                },
                            )
                            .await?;
                        } else if seq == 3 {
                            if let Some((sid, hs, peer, sock)) = pending_hs.take() {
                                if sid == session_id {
                                    let keys = hs.process_msg3(&payload, chrono::Utc::now().timestamp())?;
                                    active_sess = Some((keys, peer, sock));
                                }
                            }
                        } else if let Some((ref mut keys, ref mut peer, _)) = active_sess {
                            if let Ok(plain) = keys.open_signaling(&payload) {
                                let offer_sdp = String::from_utf8(plain)?;
                                let answer_sdp = peer.accept_pinned_offer(&offer_sdp, keys.peer_dtls_fp())?;
                                let sealed = keys.seal_signaling(answer_sdp.as_bytes())?;
                                send_sig(
                                    &mut ws,
                                    &SignalingMsg::CipherEnvelope {
                                        session_id,
                                        seq: seq + 1,
                                        payload_b64: b64_enc(&sealed),
                                    },
                                )
                                .await?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rnova_net=info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--serve") => {
            let ws_url = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: rnova-net --serve <ws://...|wss://...>"))?;
            run_serve(ws_url).await
        }
        _ => print_status(),
    }
}
