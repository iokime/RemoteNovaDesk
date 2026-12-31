// SPDX-License-Identifier: Apache-2.0
//! Full-stack end-to-end integration test over real localhost TCP/UDP sockets:
//! 1. Plane A (`AUTH_MODE=accounts` SQLite WAL): Email OTP -> `Argon2id` + `AES-256-GCM` E2EE Vault
//!    PUT/GET + 409 optimistic concurrency conflict + opaque encrypted device metadata.
//! 2. Embedded RFC 8489 async UDP STUN responder probed with `rnova_webrtc::stun_probe`.
//! 3. Plane B + P2P WebRTC: Host `Challenge`/`HostRegister` + Client `SessionOpen` over WS,
//!    3-message Noise+SIGMA `CipherEnvelope` relay, pinned SDP Offer/Answer exchange, live direct
//!    UDP `str0m` session with mutual `PostDtlsConfirm` HMAC, `PresetSwitch`, `StreamOverride`,
//!    binary `"input-rt"` `MouseMoveRel`, and BLAKE3 hash-chained `AuditLog` verification.

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use rnova_crypto::vault::{EncryptedVault, KdfParams};
use rnova_crypto::{
    AuditLog, IdentitySigner, InMemoryP256Signer, ReplayCache, SigmaClientHandshake,
    SigmaHostHandshake,
};
use rnova_proto::{
    from_cbor_strict, to_cbor, ControlMsg, DtlsRole, PresetId, RealtimeInput, SignalingMsg,
    StreamOverride,
};
use rnova_signal::db::AccountsDb;
use rnova_signal::{build_router, stun, SignalConfig, SignalState};
use rnova_webrtc::{stun_probe, WebRtcPeer};
use std::net::UdpSocket;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};
use tokio_tungstenite::tungstenite::Message as WsMsg;

fn b64_enc(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64_dec(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

async fn send_sig(
    ws: &mut (impl SinkExt<WsMsg, Error = tokio_tungstenite::tungstenite::Error> + Unpin),
    msg: &SignalingMsg,
) {
    ws.send(WsMsg::Text(serde_json::to_string(msg).unwrap().into()))
        .await
        .unwrap();
}

async fn recv_sig(
    ws: &mut (impl StreamExt<Item = Result<WsMsg, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> SignalingMsg {
    loop {
        match ws.next().await.expect("ws stream ended").unwrap() {
            WsMsg::Text(txt) => return serde_json::from_str(&txt).unwrap(),
            WsMsg::Ping(_) | WsMsg::Pong(_) => continue,
            other => panic!("unexpected ws frame: {other:?}"),
        }
    }
}

#[tokio::test]
async fn full_stack_accounts_stun_ws_noise_webrtc_and_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("rnova-e2e.db");
    let audit_path = tmp.path().join("audit.jsonl");

    // Boot embedded STUN server
    let stun_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun_sock.local_addr().unwrap();
    let stun_task = tokio::spawn(stun::run_stun_on_socket(stun_sock));

    // Boot signaling HTTP/WS server with SQLite WAL accounts enabled
    let db = AccountsDb::open(&db_path, b"e2e-pepper-secret".to_vec()).unwrap();
    let state = SignalState::new(
        SignalConfig {
            auth_mode_accounts: true,
            ..Default::default()
        },
        Some(db),
    );
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Plane A: OTP auth -> E2EE Vault (Argon2id + AES-256-GCM) -> device metadata
    let http = reqwest::Client::new();
    let base = format!("http://{http_addr}");

    let otp_req: serde_json::Value = http
        .post(format!("{base}/v1/auth/otp/request"))
        .json(&serde_json::json!({ "channel": "email", "destination": "alice@example.com" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge_id = otp_req["challenge_id"].as_str().unwrap().to_string();
    let otp_code = state.last_test_otp.get(&challenge_id).unwrap().clone();

    let otp_ver: serde_json::Value = http
        .post(format!("{base}/v1/auth/otp/verify"))
        .json(&serde_json::json!({
            "challenge_id": challenge_id,
            "destination": "alice@example.com",
            "code": otp_code
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let account_id = otp_ver["account_id"].as_str().unwrap();
    let token = otp_ver["session_token"].as_str().unwrap();

    let secret_payload = b"owner-root-key-material-never-plaintext-on-vps";
    let vault = EncryptedVault::seal(
        account_id,
        1,
        "correct horse battery staple",
        KdfParams::for_tests(),
        secret_payload,
    )
    .unwrap();
    let vault_json = serde_json::to_string(&vault).unwrap();

    let put_ok = http
        .put(format!("{base}/v1/vault"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "expected_version": 0, "blob_json": vault_json }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_ok.status(), reqwest::StatusCode::OK);

    let fetched: serde_json::Value = http
        .get(format!("{base}/v1/vault"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched["version"].as_u64(), Some(1));
    let fetched_vault: EncryptedVault =
        serde_json::from_str(fetched["blob_json"].as_str().unwrap()).unwrap();
    let opened = fetched_vault.open("correct horse battery staple").unwrap();
    assert_eq!(&*opened, secret_payload);

    // Stale expected_version must conflict (409)
    let conflict = http
        .put(format!("{base}/v1/vault"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "expected_version": 0, "blob_json": "{}" }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), reqwest::StatusCode::CONFLICT);

    // Encrypted device metadata round-trip
    let dev_ct = b64_enc(b"opaque-device-meta");
    assert_eq!(
        http.put(format!("{base}/v1/devices/dev-win-1"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "meta_ciphertext_b64": dev_ct }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let devices: serde_json::Value = http
        .get(format!("{base}/v1/devices"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devices["devices"].as_array().unwrap().len(), 1);

    // 2. STUN probe against embedded UDP STUN server (offloaded off async worker thread)
    let stun_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let expected_stun_local = stun_client.local_addr().unwrap();
    let mapped = tokio::task::spawn_blocking(move || {
        stun_probe(&stun_client, stun_addr, Duration::from_secs(2)).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(mapped, expected_stun_local);

    // 3. Plane B: WS Signaling + Noise+SIGMA + pinned SDP + direct UDP str0m P2P
    let ws_url = format!("ws://{http_addr}/v1/ws");
    let now_unix = chrono::Utc::now().timestamp();
    let t0 = Instant::now();

    let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_sock.set_nonblocking(true).unwrap();
    client_sock.set_nonblocking(true).unwrap();
    let host_udp = host_sock.local_addr().unwrap();
    let client_udp = client_sock.local_addr().unwrap();

    let mut host_peer = WebRtcPeer::new(DtlsRole::Passive, t0).unwrap();
    let mut client_peer = WebRtcPeer::new(DtlsRole::Active, t0).unwrap();
    host_peer.add_local_udp_candidate(host_udp).unwrap();
    client_peer.add_local_udp_candidate(client_udp).unwrap();

    let host_id_signer = InMemoryP256Signer::generate().unwrap();
    let client_id_signer = InMemoryP256Signer::generate().unwrap();

    let (mut host_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let SignalingMsg::Challenge { nonce_hex, .. } = recv_sig(&mut host_ws).await else {
        panic!("host expected Challenge");
    };
    let mut tbs = hex::decode(&nonce_hex).unwrap();
    tbs.extend_from_slice(&now_unix.to_be_bytes());
    let reg_sig = host_id_signer.sign(&tbs).unwrap();
    send_sig(
        &mut host_ws,
        &SignalingMsg::HostRegister {
            pubkey_sec1_hex: hex::encode(host_id_signer.public_key_sec1()),
            timestamp_unix: now_unix,
            signature_hex: hex::encode(reg_sig),
            pow_nonce: None,
            assist_room_id: None,
        },
    )
    .await;
    let SignalingMsg::HostRegistered { host_id } = recv_sig(&mut host_ws).await else {
        panic!("host expected HostRegistered");
    };

    let (mut client_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let SignalingMsg::Challenge { .. } = recv_sig(&mut client_ws).await else {
        panic!("client expected Challenge");
    };
    let session_id = "sess-e2e-full".to_string();
    send_sig(
        &mut client_ws,
        &SignalingMsg::SessionOpen {
            target_host_id: host_id,
            session_id: session_id.clone(),
            assist_room_id: None,
        },
    )
    .await;
    let SignalingMsg::SessionOpened { .. } = recv_sig(&mut client_ws).await else {
        panic!("client expected SessionOpened");
    };
    let SignalingMsg::SessionOpen { .. } = recv_sig(&mut host_ws).await else {
        panic!("host expected SessionOpen");
    };

    // Relay Noise+SIGMA Msg1 -> Msg2 -> Msg3 strictly inside CipherEnvelope
    let mut c_hs = SigmaClientHandshake::new(client_peer.local_dtls_fp).unwrap();
    let msg1 = c_hs.create_msg1(now_unix).unwrap();
    send_sig(
        &mut client_ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 1,
            payload_b64: b64_enc(&msg1),
        },
    )
    .await;
    let SignalingMsg::CipherEnvelope {
        payload_b64: h_m1, ..
    } = recv_sig(&mut host_ws).await
    else {
        panic!("host expected msg1 envelope");
    };
    let mut replay = ReplayCache::default();
    let (msg2, h_hs) = SigmaHostHandshake::process_msg1_and_create_msg2(
        &b64_dec(&h_m1),
        &host_id_signer,
        None,
        host_peer.local_dtls_fp,
        &mut replay,
        now_unix,
    )
    .unwrap();
    send_sig(
        &mut host_ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 2,
            payload_b64: b64_enc(&msg2),
        },
    )
    .await;
    let SignalingMsg::CipherEnvelope {
        payload_b64: c_m2, ..
    } = recv_sig(&mut client_ws).await
    else {
        panic!("client expected msg2 envelope");
    };
    let (msg3, mut c_sess) = c_hs
        .process_msg2_and_create_msg3(
            &b64_dec(&c_m2),
            &client_id_signer,
            None,
            None,
            None,
            now_unix,
        )
        .unwrap();
    send_sig(
        &mut client_ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 3,
            payload_b64: b64_enc(&msg3),
        },
    )
    .await;
    let SignalingMsg::CipherEnvelope {
        payload_b64: h_m3, ..
    } = recv_sig(&mut host_ws).await
    else {
        panic!("host expected msg3 envelope");
    };
    let mut h_sess = h_hs.process_msg3(&b64_dec(&h_m3), now_unix).unwrap();

    // Relay Noise-sealed SDP Offer & Answer through signaling VPS
    let offer_sdp = client_peer.create_client_offer().unwrap();
    send_sig(
        &mut client_ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 4,
            payload_b64: b64_enc(&c_sess.seal_signaling(offer_sdp.as_bytes()).unwrap()),
        },
    )
    .await;
    let SignalingMsg::CipherEnvelope {
        payload_b64: h_offer_b64,
        ..
    } = recv_sig(&mut host_ws).await
    else {
        panic!("host expected offer envelope");
    };
    let opened_offer =
        String::from_utf8(h_sess.open_signaling(&b64_dec(&h_offer_b64)).unwrap()).unwrap();
    let answer_sdp = host_peer
        .accept_pinned_offer(&opened_offer, h_sess.peer_dtls_fp())
        .unwrap();
    send_sig(
        &mut host_ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 5,
            payload_b64: b64_enc(&h_sess.seal_signaling(answer_sdp.as_bytes()).unwrap()),
        },
    )
    .await;
    let SignalingMsg::CipherEnvelope {
        payload_b64: c_answer_b64,
        ..
    } = recv_sig(&mut client_ws).await
    else {
        panic!("client expected answer envelope");
    };
    let opened_answer =
        String::from_utf8(c_sess.open_signaling(&b64_dec(&c_answer_b64)).unwrap()).unwrap();
    client_peer
        .accept_pinned_answer(&opened_answer, c_sess.peer_dtls_fp())
        .unwrap();

    // Drive direct UDP str0m P2P session
    let mut host_confirmed = false;
    let mut client_confirmed = false;
    let mut host_got_preset = false;
    let mut host_got_override = false;
    let mut host_got_mouse_rel = false;
    let mut host_sent_confirm = false;
    let mut client_sent_all = false;
    let mut buf = vec![0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(10);

    while Instant::now() < deadline {
        let now = Instant::now();
        loop {
            match host_peer.poll_output().unwrap() {
                str0m::Output::Transmit(tx) => {
                    let _ = host_sock.send_to(&tx.contents, tx.destination);
                }
                str0m::Output::Event(ev) => {
                    host_peer.track_event(&ev);
                    if let str0m::Event::ChannelData(cd) = ev {
                        if Some(cd.id) == host_peer.input_dc {
                            assert_eq!(
                                RealtimeInput::decode(&cd.data).unwrap(),
                                RealtimeInput::MouseMoveRel { dx: 12, dy: -7 }
                            );
                            host_got_mouse_rel = true;
                        } else if Some(cd.id) == host_peer.control_dc {
                            let msg: ControlMsg = from_cbor_strict(&cd.data).unwrap();
                            match msg {
                                ControlMsg::PostDtlsConfirm { tag } => {
                                    h_sess.verify_peer_dc_confirm(&tag).unwrap();
                                    host_confirmed = true;
                                }
                                ControlMsg::PresetSwitch {
                                    preset: PresetId::G1Competitive,
                                } => host_got_preset = true,
                                ControlMsg::StreamOverride(ov) => {
                                    assert_eq!(ov.max_bitrate_kbps, Some(35_000));
                                    assert_eq!(ov.max_fps, Some(120));
                                    host_got_override = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                str0m::Output::Timeout(_) => break,
            }
        }
        if !host_sent_confirm && host_peer.control_dc.is_some() {
            let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                tag: h_sess.compute_dc_confirm(DtlsRole::Passive),
            })
            .unwrap();
            if host_peer
                .send_channel_bytes(host_peer.control_dc.unwrap(), &confirm)
                .is_ok()
            {
                host_sent_confirm = true;
            }
        }

        loop {
            match client_peer.poll_output().unwrap() {
                str0m::Output::Transmit(tx) => {
                    let _ = client_sock.send_to(&tx.contents, tx.destination);
                }
                str0m::Output::Event(ev) => {
                    client_peer.track_event(&ev);
                    if let str0m::Event::ChannelData(cd) = ev {
                        if Some(cd.id) == client_peer.control_dc {
                            if let ControlMsg::PostDtlsConfirm { tag } =
                                from_cbor_strict(&cd.data).unwrap()
                            {
                                c_sess.verify_peer_dc_confirm(&tag).unwrap();
                                client_confirmed = true;
                            }
                        }
                    }
                }
                str0m::Output::Timeout(_) => break,
            }
        }
        if !client_sent_all && client_peer.control_dc.is_some() && client_peer.input_dc.is_some() {
            let cid = client_peer.control_dc.unwrap();
            let iid = client_peer.input_dc.unwrap();
            let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                tag: c_sess.compute_dc_confirm(DtlsRole::Active),
            })
            .unwrap();
            if client_peer.send_channel_bytes(cid, &confirm).is_ok() {
                let preset = to_cbor(&ControlMsg::PresetSwitch {
                    preset: PresetId::G1Competitive,
                })
                .unwrap();
                let ov = to_cbor(&ControlMsg::StreamOverride(StreamOverride {
                    max_bitrate_kbps: Some(35_000),
                    max_fps: Some(120),
                    ..Default::default()
                }))
                .unwrap();
                let mouse = RealtimeInput::MouseMoveRel { dx: 12, dy: -7 }.to_bytes();
                let _ = client_peer.send_channel_bytes(cid, &preset);
                let _ = client_peer.send_channel_bytes(cid, &ov);
                let _ = client_peer.send_channel_bytes(iid, &mouse);
                client_sent_all = true;
            }
        }

        if host_confirmed
            && client_confirmed
            && host_got_preset
            && host_got_override
            && host_got_mouse_rel
        {
            break;
        }

        while let Ok((n, src)) = host_sock.recv_from(&mut buf) {
            if let Ok(contents) = (&buf[..n]).try_into() {
                let _ = host_peer.handle_input(str0m::Input::Receive(
                    now,
                    str0m::net::Receive {
                        proto: str0m::net::Protocol::Udp,
                        source: src,
                        destination: host_udp,
                        contents,
                    },
                ));
            }
        }
        while let Ok((n, src)) = client_sock.recv_from(&mut buf) {
            if let Ok(contents) = (&buf[..n]).try_into() {
                let _ = client_peer.handle_input(str0m::Input::Receive(
                    now,
                    str0m::net::Receive {
                        proto: str0m::net::Protocol::Udp,
                        source: src,
                        destination: client_udp,
                        contents,
                    },
                ));
            }
        }
        let _ = host_peer.handle_input(str0m::Input::Timeout(now));
        let _ = client_peer.handle_input(str0m::Input::Timeout(now));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert!(host_confirmed && client_confirmed, "DTLS confirm failed");
    assert!(host_got_preset, "PresetSwitch not delivered");
    assert!(host_got_override, "StreamOverride not delivered");
    assert!(host_got_mouse_rel, "MouseMoveRel not delivered");

    // 4. BLAKE3 hash-chained audit log signed with host identity
    let mut audit = AuditLog::open(&audit_path).unwrap();
    audit
        .append(
            now_unix,
            "session_confirmed",
            serde_json::json!({ "session_id": session_id, "preset": "G1Competitive" }),
            Some(&host_id_signer),
        )
        .unwrap();
    let verified =
        AuditLog::verify_chain(&audit_path, Some(host_id_signer.public_key_sec1())).unwrap();
    assert_eq!(verified, 1);

    stun_task.abort();
    server_task.abort();
}
