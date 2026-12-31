// SPDX-License-Identifier: Apache-2.0
//! Full end-to-end async P2P session engines (`HostSessionEngine` & `ClientSessionEngine`):
//! - Supports BOTH untrusted VPS signaling (`ws://`/`wss://.../v1/ws`) AND Direct LAN mode
//! - 3-message Noise+SIGMA P-256 handshake + strict SDP pinning + `PostDtlsConfirm` HMAC
//! - Live desktop capture (`DXGI`/`GDI`/synthetic) -> VFR pacer -> H.264 encode (w/ Split-Chroma 4:4:4)
//!   -> `str0m` SRTP video -> H.264 decode -> shared RGBA frame buffer
//! - Live WASAPI loopback -> pure-Rust Opus encode -> `str0m` SRTP audio -> Opus decode -> WASAPI player
//! - Live mid-session preset switch (`G1`-`G3`, `O1`-`O2`) & bitrate/FPS/resolution sliders
//! - Live input (`SendInput` + Polish `AltGr` + `PressedKeyTracker` stuck-key release)
//! - Privacy Curtain (`WDA_EXCLUDEFROMCAPTURE`), Clipboard Sync, chunked BLAKE3 File Transfer,
//!   deny-by-default TCP Port Mapping tunnel, Wake-on-LAN (`UDP:9`), Power Actions, QoS stats,
//!   and BLAKE3 hash-chained `AuditLog`!

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use rnova_audio::{LiveOpusDecoder, LiveOpusEncoder};
use rnova_capture::{DesktopCapturer, VfrAction, VfrPacer};
use rnova_crypto::{
    host_routing_id, AuditLog, EstablishedNoiseSession, IdentitySigner, InMemoryP256Signer,
    ReplayCache, SigmaClientHandshake, SigmaHostHandshake,
};
use rnova_encode::{
    evaluate_quirks, load_default_quirks, probe_hardware_encoders, resolve_encode_plan,
};
#[cfg(feature = "software-codec")]
use rnova_encode::{DecodedRgbaFrame, LiveVideoDecoder, LiveVideoEncoder};
use rnova_input::{
    execute_power_action, send_wol_magic_packet, ClipboardBridge, PortMapAllowlist,
    PressedKeyTracker, PrivacyCurtain,
};
use rnova_proto::{
    from_cbor_strict, sanitize_relative_path, to_cbor, ChromaMode, ClipboardPayload, ControlMsg,
    DtlsRole, FileTransferMsg, KeyEvent, PortMapMsg, PowerAction, PresetId, RealtimeInput,
    RemoteAssistConsentMode, SignalingMsg, StreamOverride,
};
use rnova_webrtc::{stun_probe, TurnAllocation, TurnConfig, WebRtcPeer};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMsg;

fn b64_enc(data: &[u8]) -> String {
    B64.encode(data)
}

fn b64_dec(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(B64.decode(s)?)
}

async fn send_sig(
    ws: &mut (impl SinkExt<WsMsg, Error = tokio_tungstenite::tungstenite::Error> + Unpin),
    msg: &SignalingMsg,
) -> anyhow::Result<()> {
    ws.send(WsMsg::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

fn parse_relay_stun_addr(ws_url: &str) -> Option<String> {
    let without_scheme = ws_url
        .strip_prefix("wss://")
        .or_else(|| ws_url.strip_prefix("ws://"))?;
    let host_port = without_scheme.split('/').next()?;
    if host_port.is_empty() {
        return None;
    }
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[..=end]
    } else {
        host_port.split(':').next()?
    };
    if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]" {
        return None;
    }
    Some(format!("{host}:3478"))
}

fn gather_nat_candidates(
    sock: &UdpSocket,
    peer: &mut WebRtcPeer,
    ws_url: &str,
    stun_servers: &[String],
    turn_cfg: Option<&TurnConfig>,
) -> Option<TurnAllocation> {
    let base_addr = sock.local_addr().ok()?;
    let mut probed = false;
    let mut candidates = Vec::new();
    if let Some(s) = parse_relay_stun_addr(ws_url) {
        candidates.push(s);
    }
    for s in stun_servers {
        let t = s.trim();
        if !t.is_empty() && !candidates.iter().any(|c| c == t) {
            candidates.push(t.to_string());
        }
    }
    for srv in candidates {
        if let Ok(mut addrs) = srv.to_socket_addrs() {
            if let Some(stun_addr) = addrs.find(|a| a.is_ipv4() == base_addr.is_ipv4()) {
                if let Ok(mapped) = stun_probe(sock, stun_addr, Duration::from_millis(650)) {
                    let _ = peer.add_srflx_candidate(mapped, base_addr);
                    probed = true;
                    break;
                }
            }
        }
    }
    let _ = probed;

    if let Some(cfg) = turn_cfg {
        if !cfg.server.trim().is_empty() {
            if let Ok(alloc) = TurnAllocation::allocate(sock, cfg, Duration::from_millis(1200)) {
                let _ = peer.add_relayed_candidate(alloc.relayed_addr, base_addr);
                return Some(alloc);
            }
        }
    }
    None
}

fn register_turn_permissions_from_sdp(
    turn: &mut Option<TurnAllocation>,
    sock: &UdpSocket,
    sdp: &str,
) {
    let Some(alloc) = turn.as_mut() else {
        return;
    };
    for line in sdp.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("a=candidate:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 5 {
                if let Ok(ip) = parts[4].parse::<IpAddr>() {
                    let _ = alloc.create_permission(sock, ip);
                }
            }
        }
    }
}

fn send_udp_or_turn(
    sock: &UdpSocket,
    turn: &Option<TurnAllocation>,
    dest: SocketAddr,
    data: &[u8],
) {
    if let Some(alloc) = turn.as_ref() {
        let is_private_lan = match dest.ip() {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if !is_private_lan {
            let _ = TurnAllocation::send_indication(sock, alloc.server, dest, data);
        }
    }
    let _ = sock.send_to(data, dest);
}

/// Live QoS telemetry snapshot (displayed in both Host and Client HUDs).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct LiveQosSnapshot {
    pub connected: bool,
    pub peer_confirmed: bool,
    pub status: String,
    pub host_id: String,
    pub codec: String,
    pub chroma: String,
    pub width: u32,
    pub height: u32,
    pub fps: f32,
    pub bitrate_kbps: u32,
    pub rtt_ms: u32,
    pub capture_backend: String,
    pub privacy_screen: bool,
    pub secure_desktop_active: bool,
    pub relayed: bool,
    pub monitors: Vec<String>,
    pub active_monitor: u32,
    pub frames_sent_or_recv: u64,
    pub audio_packets: u64,
    pub last_file_received: Option<String>,
}

/// Commands pushed from UI (Desktop / Web / Android) into a running `ClientSessionEngine`.
#[derive(Debug, Clone)]
pub enum ClientCommand {
    Realtime(RealtimeInput),
    Key(KeyEvent),
    SetPreset(PresetId),
    SetOverride(StreamOverride),
    SelectMonitor(u32),
    RequestKeyframe,
    SetPrivacyScreen(bool),
    SendClipboard(String),
    SendFile {
        path: PathBuf,
    },
    StartLocalPortForward {
        local_port: u16,
        remote_target: String,
    },
    WakeLan {
        mac: [u8; 6],
        broadcast: Option<String>,
    },
    Power(PowerAction),
    Disconnect,
}

/// Bounded queue of raw Annex-B H.264 frames for hardware decoders (Android `MediaCodec`).
#[derive(Clone, Default)]
pub struct SharedNalQueue {
    inner: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

impl SharedNalQueue {
    pub fn push(&self, nalus: Vec<u8>) {
        if let Ok(mut g) = self.inner.lock() {
            if g.len() >= 60 {
                g.pop_front();
            }
            g.push_back(nalus);
        }
    }

    pub fn pop(&self) -> Option<Vec<u8>> {
        self.inner.lock().ok()?.pop_front()
    }
}

type VideoFrameEntry = (u64, u32, u32, Vec<u8>);

/// Shared RGBA frame buffer read by the Desktop UI renderer (`egui::TextureHandle`).
#[derive(Clone, Default)]
pub struct SharedVideoFrame {
    inner: Arc<Mutex<Option<VideoFrameEntry>>>,
}

impl SharedVideoFrame {
    pub fn store(&self, seq: u64, width: u32, height: u32, rgba: Vec<u8>) {
        if let Ok(mut g) = self.inner.lock() {
            *g = Some((seq, width, height, rgba));
        }
    }

    pub fn load_if_newer(&self, last_seq: u64) -> Option<(u64, u32, u32, Vec<u8>)> {
        let g = self.inner.lock().ok()?;
        let (seq, w, h, ref data) = *g.as_ref()?;
        if seq > last_seq {
            Some((seq, w, h, data.clone()))
        } else {
            None
        }
    }
}

/// Runtime options for `HostSessionEngine`.
#[derive(Clone)]
pub struct HostEngineConfig {
    pub relay_ws_url: Option<String>,
    pub direct_lan_port: Option<u16>,
    pub assist_room_id: Option<String>,
    pub consent_mode: RemoteAssistConsentMode,
    pub allow_input: bool,
    pub allow_file_transfer: bool,
    pub download_dir: PathBuf,
    pub port_allowlist: Vec<String>,
    pub audit_log_path: Option<PathBuf>,
    pub use_synthetic_capture: bool,
    pub enable_audio: bool,
    pub stun_servers: Vec<String>,
    pub turn: Option<TurnConfig>,
    pub monitor_index: usize,
}

impl Default for HostEngineConfig {
    fn default() -> Self {
        let dl = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).join("Downloads").join("RemoteNovaDesk"))
            .unwrap_or_else(|| PathBuf::from("RemoteNovaDesk-Downloads"));
        Self {
            relay_ws_url: None,
            direct_lan_port: Some(48_200),
            assist_room_id: None,
            consent_mode: RemoteAssistConsentMode::FullControl,
            allow_input: true,
            allow_file_transfer: true,
            download_dir: dl,
            port_allowlist: Vec::new(),
            audit_log_path: None,
            use_synthetic_capture: false,
            enable_audio: true,
            stun_servers: vec!["stun.cloudflare.com:3478".into()],
            turn: None,
            monitor_index: 0,
        }
    }
}

/// Runtime options for `ClientSessionEngine`.
#[derive(Debug, Clone)]
pub struct ClientEngineConfig {
    pub relay_ws_url: String,
    pub target_host_or_code: String,
    pub enable_audio_playback: bool,
    pub split_chroma_444: bool,
    pub stun_servers: Vec<String>,
    pub turn: Option<TurnConfig>,
}

impl Default for ClientEngineConfig {
    fn default() -> Self {
        Self {
            relay_ws_url: "ws://127.0.0.1:48200/v1/ws".into(),
            target_host_or_code: String::new(),
            enable_audio_playback: true,
            split_chroma_444: false,
            stun_servers: vec!["stun.cloudflare.com:3478".into()],
            turn: None,
        }
    }
}

/// Handle returned by starting a `HostSessionEngine` on a background Tokio runtime.
pub struct RunningHostHandle {
    pub host_id: String,
    pub qos: Arc<Mutex<LiveQosSnapshot>>,
    pub stop: Arc<AtomicBool>,
    pub allow_input: Arc<AtomicBool>,
    pub allowlist: Arc<Mutex<PortMapAllowlist>>,
    pub privacy_enabled: Arc<AtomicBool>,
}

impl RunningHostHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn qos_snapshot(&self) -> LiveQosSnapshot {
        self.qos.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

/// Start a real hosting session connected to either a `rnova-signal` VPS (`relay_ws_url`)
/// or an embedded Direct LAN WebSocket signaling endpoint (`direct_lan_port`).
pub fn spawn_host_engine(
    cfg: HostEngineConfig,
    signer: Arc<dyn IdentitySigner>,
) -> RunningHostHandle {
    let host_id = host_routing_id(signer.public_key_sec1());
    let mut al = PortMapAllowlist::default();
    for entry in &cfg.port_allowlist {
        al.allow(entry);
    }
    let qos = Arc::new(Mutex::new(LiveQosSnapshot {
        host_id: host_id.clone(),
        status: "Starting host engine…".into(),
        ..Default::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let allow_input = Arc::new(AtomicBool::new(
        cfg.allow_input && cfg.consent_mode == RemoteAssistConsentMode::FullControl,
    ));
    let allowlist = Arc::new(Mutex::new(al));
    let privacy_enabled = Arc::new(AtomicBool::new(false));

    let handle = RunningHostHandle {
        host_id: host_id.clone(),
        qos: qos.clone(),
        stop: stop.clone(),
        allow_input: allow_input.clone(),
        allowlist: allowlist.clone(),
        privacy_enabled: privacy_enabled.clone(),
    };

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("host tokio runtime");
        rt.block_on(async move {
            let mut local_sig_task = None;
            let ws_url = if let Some(ref url) = cfg.relay_ws_url {
                url.clone()
            } else {
                let port = cfg.direct_lan_port.unwrap_or(48_200);
                match start_embedded_direct_signal(port).await {
                    Ok((bound_port, task)) => {
                        local_sig_task = Some(task);
                        format!("ws://127.0.0.1:{bound_port}/v1/ws")
                    }
                    Err(e) => {
                        if let Ok(mut g) = qos.lock() {
                            g.status = format!("Direct LAN bind failed: {e}");
                        }
                        return;
                    }
                }
            };

            if let Err(e) = run_host_loop(
                &ws_url,
                cfg,
                signer,
                qos.clone(),
                stop,
                allow_input,
                allowlist,
                privacy_enabled,
            )
            .await
            {
                if let Ok(mut g) = qos.lock() {
                    g.connected = false;
                    g.status = format!("Host stopped: {e}");
                }
            }
            if let Some(t) = local_sig_task {
                t.abort();
            }
        });
    });

    handle
}

/// Lightweight embedded WebSocket signaling broker for Direct LAN mode (zero external VPS!).
async fn start_embedded_direct_signal(
    port: u16,
) -> anyhow::Result<(u16, tokio::task::JoinHandle<()>)> {
    use axum::extract::ws::{Message as AxWsMsg, WebSocket, WebSocketUpgrade};
    use axum::extract::State;
    use axum::routing::get;
    use axum::Router;
    use dashmap::DashMap;

    type SessionPair = (mpsc::Sender<String>, Option<mpsc::Sender<String>>);

    #[derive(Clone, Default)]
    struct DirectState {
        hosts: Arc<DashMap<String, mpsc::Sender<String>>>,
        sessions: Arc<DashMap<String, SessionPair>>,
    }

    async fn ws_direct(
        ws: WebSocketUpgrade,
        State(st): State<DirectState>,
    ) -> axum::response::Response {
        ws.on_upgrade(move |socket| async move {
            handle_direct_ws(socket, st).await;
        })
    }

    async fn handle_direct_ws(socket: WebSocket, st: DirectState) {
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (tx, mut rx) = mpsc::channel::<String>(64);
        let mut nonce = [0u8; 32];
        let _ = getrandom::fill(&mut nonce);
        let challenge = SignalingMsg::Challenge {
            nonce_hex: hex::encode(nonce),
            pow_bits: None,
        };
        if ws_tx
            .send(AxWsMsg::Text(
                serde_json::to_string(&challenge).unwrap().into(),
            ))
            .await
            .is_err()
        {
            return;
        }
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if ws_tx.send(AxWsMsg::Text(m.into())).await.is_err() {
                    break;
                }
            }
        });
        let mut is_host = false;
        let mut host_id = None;
        let mut sess_id = None;
        while let Some(Ok(AxWsMsg::Text(txt))) = ws_rx.next().await {
            let Ok(msg) = serde_json::from_str::<SignalingMsg>(&txt) else {
                continue;
            };
            match msg {
                SignalingMsg::HostRegister {
                    pubkey_sec1_hex, ..
                } => {
                    if let Ok(pk) = hex::decode(&pubkey_sec1_hex) {
                        let hid = host_routing_id(&pk);
                        st.hosts.insert(hid.clone(), tx.clone());
                        host_id = Some(hid.clone());
                        is_host = true;
                        let _ = tx.try_send(
                            serde_json::to_string(&SignalingMsg::HostRegistered { host_id: hid })
                                .unwrap(),
                        );
                    }
                }
                SignalingMsg::SessionOpen {
                    target_host_id,
                    session_id,
                    assist_room_id,
                } => {
                    let htx = st
                        .hosts
                        .get(&target_host_id)
                        .map(|v| v.clone())
                        .or_else(|| st.hosts.iter().next().map(|e| e.value().clone()));
                    if let Some(host_tx) = htx {
                        st.sessions
                            .insert(session_id.clone(), (host_tx.clone(), Some(tx.clone())));
                        sess_id = Some(session_id.clone());
                        let _ = host_tx.try_send(
                            serde_json::to_string(&SignalingMsg::SessionOpen {
                                target_host_id,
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
                }
                SignalingMsg::CipherEnvelope { ref session_id, .. } => {
                    if let Some(pair) = st.sessions.get(session_id) {
                        let dest = if is_host {
                            pair.1.clone()
                        } else {
                            Some(pair.0.clone())
                        };
                        if let Some(t) = dest {
                            let _ = t.try_send(txt.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(h) = host_id {
            st.hosts.remove(&h);
        }
        if let Some(s) = sess_id {
            st.sessions.remove(&s);
        }
        writer.abort();
    }

    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let bound_port = listener.local_addr()?.port();
    let app = Router::new()
        .route("/v1/ws", get(ws_direct))
        .with_state(DirectState::default());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((bound_port, task))
}

#[allow(clippy::too_many_arguments)]
async fn run_host_loop(
    ws_url: &str,
    cfg: HostEngineConfig,
    signer: Arc<dyn IdentitySigner>,
    qos: Arc<Mutex<LiveQosSnapshot>>,
    stop: Arc<AtomicBool>,
    allow_input: Arc<AtomicBool>,
    allowlist: Arc<Mutex<PortMapAllowlist>>,
    privacy_enabled: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await?;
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
            assist_room_id: cfg.assist_room_id.clone(),
        },
    )
    .await?;
    let host_id = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<SignalingMsg>(&t)? {
            SignalingMsg::HostRegistered { host_id } => host_id,
            other => anyhow::bail!("expected HostRegistered, got {other:?}"),
        },
        other => anyhow::bail!("expected HostRegistered, got {other:?}"),
    };

    let mut capturer = if cfg.use_synthetic_capture {
        None
    } else {
        Some(DesktopCapturer::new_for_monitor(cfg.monitor_index))
    };
    let cap_backend = capturer
        .as_ref()
        .map(|c| c.backend_name())
        .unwrap_or("synthetic");
    let monitors = capturer
        .as_ref()
        .map(|c| c.list_monitors())
        .unwrap_or_else(|| vec!["0: Synthetic".into()]);

    if let Ok(mut g) = qos.lock() {
        g.host_id = host_id.clone();
        g.capture_backend = cap_backend.into();
        g.monitors = monitors.clone();
        g.active_monitor = cfg.monitor_index as u32;
        g.status = format!("Online — awaiting client ({cap_backend})");
    }

    let mut replay = ReplayCache::default();
    let mut audit = cfg
        .audit_log_path
        .as_ref()
        .and_then(|p| AuditLog::open(p).ok());
    let mut curtain = PrivacyCurtain::default();
    let mut clipboard = ClipboardBridge::default();
    let mut pressed_keys = PressedKeyTracker::default();
    let mut synth = rnova_capture::SyntheticCapture::new(640, 360);
    let caps = probe_hardware_encoders();
    let quirks = evaluate_quirks(&load_default_quirks(), "windows", "");

    let mut pending_hs: Option<(String, SigmaHostHandshake, WebRtcPeer, UdpSocket)> = None;
    let mut active: Option<(EstablishedNoiseSession, WebRtcPeer, UdpSocket, bool)> = None;
    let mut turn_alloc: Option<TurnAllocation> = None;
    let mut active_preset = PresetId::O1OfficeCrisp;
    let mut active_override = StreamOverride::default();
    let mut pacer = VfrPacer::new(true, 60, Instant::now());
    let mut last_secure_desktop = false;
    let mut active_monitor = cfg.monitor_index as u32;
    #[allow(unused_mut, unused_variables)]
    let mut split_chroma = false;
    #[allow(unused_mut, unused_variables)]
    let mut playout_delay_ms = 30u16;

    #[cfg(feature = "software-codec")]
    let mut video_enc = LiveVideoEncoder::new(1280, 720, 60, 12_000)
        .or_else(|_| LiveVideoEncoder::new(640, 360, 30, 3_000))
        .ok();
    #[cfg(feature = "software-codec")]
    if let Some(ref enc) = video_enc {
        if let Ok(mut g) = qos.lock() {
            g.codec = enc.backend_name();
        }
    }
    #[allow(unused_mut)]
    let mut opus_enc = LiveOpusEncoder::new(active_preset.spec().audio).ok();
    #[cfg(windows)]
    let mut wasapi_cap = if cfg.enable_audio && !cfg.use_synthetic_capture {
        rnova_audio::wasapi::WasapiLoopbackCapture::start().ok()
    } else {
        None
    };
    #[allow(unused_mut)]
    let mut pcm_accum: Vec<i16> = Vec::new();

    let mut file_sinks: HashMap<u64, (PathBuf, std::fs::File, String)> = HashMap::new();
    let (pm_tx, mut pm_rx) = mpsc::channel::<ControlMsg>(64);
    let mut pm_streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();

    let mut udp_buf = vec![0u8; 65_536];
    #[allow(unused_mut)]
    let mut frames_sent = 0u64;
    #[allow(unused_mut)]
    let mut audio_sent = 0u64;
    let mut last_fps_tick = Instant::now();
    #[allow(unused_mut)]
    let mut frames_in_window = 0u64;
    let mut last_clip_poll = Instant::now();
    #[allow(unused_mut, unused_variables)]
    let mut rtp_v_ts = 0u64;
    #[allow(unused_mut)]
    let mut rtp_a_ts = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(16));

    while !stop.load(Ordering::Relaxed) {
        tokio::select! {
            _ = tick.tick() => {
                // Keep privacy curtain synchronized with UI flag
                let want_priv = privacy_enabled.load(Ordering::Relaxed);
                if curtain.is_enabled() != want_priv {
                    curtain.set_enabled(want_priv);
                }

                // Forward any incoming TCP PortMap bytes back to client
                while let Ok(pm_ctrl) = pm_rx.try_recv() {
                    if let Some((_, ref mut peer, _, true)) = active {
                        if let Some(cid) = peer.control_dc {
                            if let Ok(bytes) = to_cbor(&pm_ctrl) {
                                let _ = peer.send_channel_bytes(cid, &bytes);
                            }
                        }
                    }
                }

                if let Some((ref mut keys, ref mut peer, ref sock, ref mut confirmed)) = active {
                    let now = Instant::now();
                    let local_addr = sock.local_addr()?;
                    while let Ok((n, src)) = sock.recv_from(&mut udp_buf) {
                        let (eff_src, payload) =
                            if turn_alloc.as_ref().is_some_and(|a| src == a.server) {
                                if let Some((peer_addr, inner)) =
                                    TurnAllocation::unwrap_data_indication(&udp_buf[..n])
                                {
                                    (peer_addr, inner)
                                } else {
                                    continue;
                                }
                            } else {
                                (src, &udp_buf[..n])
                            };
                        if let Ok(contents) = payload.try_into() {
                            let _ = peer.handle_input(str0m::Input::Receive(
                                now,
                                str0m::net::Receive {
                                    proto: str0m::net::Protocol::Udp,
                                    source: eff_src,
                                    destination: local_addr,
                                    contents,
                                },
                            ));
                        }
                    }
                    if let Some(ref mut ta) = turn_alloc {
                        ta.refresh_if_needed(sock);
                    }
                    let _ = peer.handle_input(str0m::Input::Timeout(now));

                    loop {
                        match peer.poll_output()? {
                            str0m::Output::Transmit(tx) => {
                                send_udp_or_turn(sock, &turn_alloc, tx.destination, &tx.contents);
                            }
                            str0m::Output::Event(ev) => {
                                peer.track_event(&ev);
                                match ev {
                                    str0m::Event::KeyframeRequest(_) => {
                                        #[cfg(feature = "software-codec")]
                                        if let Some(ref mut enc) = video_enc {
                                            enc.force_keyframe();
                                        }
                                    }
                                    str0m::Event::ChannelData(cd) if Some(cd.id) == peer.input_dc => {
                                        if *confirmed && allow_input.load(Ordering::Relaxed) {
                                            if let Ok(inp) = RealtimeInput::decode(&cd.data) {
                                                #[cfg(windows)]
                                                rnova_input::windows_input::inject_realtime(inp);
                                                #[cfg(not(windows))]
                                                let _ = inp;
                                            }
                                        }
                                    }
                                    str0m::Event::ChannelData(cd) if Some(cd.id) == peer.control_dc => {
                                        if let Ok(msg) = from_cbor_strict::<ControlMsg>(&cd.data) {
                                            match msg {
                                                ControlMsg::PostDtlsConfirm { tag } => {
                                                    if keys.verify_peer_dc_confirm(&tag).is_ok() {
                                                        *confirmed = true;
                                                        let reply = to_cbor(&ControlMsg::PostDtlsConfirm {
                                                            tag: keys.compute_dc_confirm(DtlsRole::Passive),
                                                        })?;
                                                        let _ = peer.send_channel_bytes(cd.id, &reply);
                                                        if let Ok(ml_bytes) = to_cbor(&ControlMsg::MonitorList {
                                                            monitors: monitors.clone(),
                                                            active_index: active_monitor,
                                                        }) {
                                                            let _ = peer.send_channel_bytes(cd.id, &ml_bytes);
                                                        }
                                                        if let Some(ref mut a) = audit {
                                                            let _ = a.append(
                                                                chrono::Utc::now().timestamp(),
                                                                "session_confirmed",
                                                                serde_json::json!({ "preset": format!("{active_preset:?}") }),
                                                                Some(signer.as_ref()),
                                                            );
                                                        }
                                                        if let Ok(mut g) = qos.lock() {
                                                            g.connected = true;
                                                            g.peer_confirmed = true;
                                                            g.relayed = turn_alloc.is_some();
                                                            g.status = "Connected (E2EE P2P streaming)".into();
                                                        }
                                                    }
                                                }
                                                ControlMsg::SelectMonitor { index } if *confirmed => {
                                                    active_monitor = index;
                                                    if let Some(ref mut c) = capturer {
                                                        c.set_monitor(index as usize);
                                                    }
                                                    if let Ok(mut g) = qos.lock() {
                                                        g.active_monitor = index;
                                                    }
                                                }
                                                ControlMsg::PresetSwitch { preset } if *confirmed => {
                                                    active_preset = preset;
                                                    if let Ok(plan) = resolve_encode_plan(active_preset, &active_override, &caps, &quirks, false, None, 1920, 1080) {
                                                        pacer.set_mode(plan.vfr, plan.fps);
                                                        split_chroma = plan.chroma == ChromaMode::SplitChroma420 && cfg.use_synthetic_capture;
                                                        playout_delay_ms = preset.spec().playout_delay_ms;
                                                        #[cfg(feature = "software-codec")]
                                                        if let Some(ref mut enc) = video_enc {
                                                            let (max_w, max_h) = if enc.is_hardware() { (3840, 2160) } else { (1280, 720) };
                                                            let _ = enc.reconfigure(plan.width.min(max_w), plan.height.min(max_h), plan.fps.min(if enc.is_hardware() { 144 } else { 60 }), plan.target_bitrate_kbps);
                                                            enc.force_keyframe();
                                                            if let Ok(mut g) = qos.lock() {
                                                                g.codec = enc.backend_name();
                                                            }
                                                        }
                                                        if let Some(ref mut oe) = opus_enc {
                                                            let _ = oe.reconfigure(preset.spec().audio);
                                                        }
                                                        if let Ok(mut g) = qos.lock() {
                                                            g.chroma = format!("{:?}", plan.chroma);
                                                            g.bitrate_kbps = plan.target_bitrate_kbps;
                                                        }
                                                    }
                                                }
                                                ControlMsg::StreamOverride(ov) if *confirmed => {
                                                    if ov.validate().is_ok() {
                                                        active_override = ov;
                                                        if let Ok(plan) = resolve_encode_plan(active_preset, &active_override, &caps, &quirks, false, None, 1920, 1080) {
                                                            pacer.set_mode(plan.vfr, plan.fps);
                                                            #[cfg(feature = "software-codec")]
                                                            if let Some(ref mut enc) = video_enc {
                                                                let (max_w, max_h) = if enc.is_hardware() { (3840, 2160) } else { (1280, 720) };
                                                                let _ = enc.reconfigure(plan.width.min(max_w), plan.height.min(max_h), plan.fps.min(if enc.is_hardware() { 144 } else { 60 }), plan.target_bitrate_kbps);
                                                                enc.force_keyframe();
                                                            }
                                                        }
                                                    }
                                                }
                                                ControlMsg::RequestKeyframe if *confirmed => {
                                                    #[cfg(feature = "software-codec")]
                                                    if let Some(ref mut enc) = video_enc {
                                                        enc.force_keyframe();
                                                    }
                                                }
                                                ControlMsg::Key(ev) if *confirmed && allow_input.load(Ordering::Relaxed) => {
                                                    pressed_keys.record(&ev);
                                                    #[cfg(windows)]
                                                    rnova_input::windows_input::inject_key(&ev);
                                                    #[cfg(not(windows))]
                                                    let _ = ev;
                                                }
                                                ControlMsg::PrivacyScreen { enabled } if *confirmed => {
                                                    privacy_enabled.store(enabled, Ordering::SeqCst);
                                                    curtain.set_enabled(enabled);
                                                    if let Ok(mut g) = qos.lock() {
                                                        g.privacy_screen = enabled;
                                                    }
                                                }
                                                ControlMsg::Clipboard(ClipboardPayload::Text { text }) if *confirmed => {
                                                    clipboard.set_text(&text);
                                                }
                                                ControlMsg::WakeLan { mac, broadcast_hint, .. } if *confirmed => {
                                                    let bcast = broadcast_hint.and_then(|s| s.parse().ok());
                                                    let _ = send_wol_magic_packet(mac, bcast);
                                                }
                                                ControlMsg::Power(action) if *confirmed => {
                                                    let _ = execute_power_action(action);
                                                }
                                                ControlMsg::FileTransfer(ft) if *confirmed && cfg.allow_file_transfer => {
                                                    handle_host_file_transfer(ft, &cfg.download_dir, &mut file_sinks, &qos);
                                                }
                                                ControlMsg::PortMap(pm) if *confirmed => {
                                                    handle_host_port_map(pm, &allowlist, &mut pm_streams, pm_tx.clone());
                                                }
                                                ControlMsg::Ping { nonce } => {
                                                    let pong = to_cbor(&ControlMsg::Pong { nonce })?;
                                                    let _ = peer.send_channel_bytes(cd.id, &pong);
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            str0m::Output::Timeout(_) => break,
                        }
                    }

                    // Send live desktop video frames once DTLS channel-binding is confirmed
                    if *confirmed && peer.video_mid.is_some() {
                        #[allow(unused_variables)]
                        let (frame, dirty) = match capturer.as_mut() {
                            Some(c) => match c.capture_next(5) {
                                Ok(pair) => pair,
                                Err(_) => (synth.next_frame(), true),
                            },
                            None => (synth.next_frame(), true),
                        };
                        // Notify client when DXGI reports Secure Desktop / UAC / Lock transition
                        let sd_now = capturer
                            .as_ref()
                            .is_some_and(|c| c.is_secure_desktop_active());
                        if sd_now != last_secure_desktop {
                            last_secure_desktop = sd_now;
                            if let Ok(mut g) = qos.lock() {
                                g.secure_desktop_active = sd_now;
                            }
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::SecureDesktopNotice { active: sd_now }) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }

                        let action = pacer.tick(dirty || frames_sent == 0, now);
                        if action != VfrAction::Skip {
                            #[cfg(feature = "software-codec")]
                            if let (Some(bgra), Some(ref mut enc)) = (frame.bgra_cpu.as_ref(), video_enc.as_mut()) {
                                if let Ok(pkt) = enc.encode_bgra(bgra, frame.width, frame.height, split_chroma) {
                                    rtp_v_ts = rtp_v_ts.wrapping_add(3000);
                                    if peer.send_video_nalus(&pkt.nalus, now, rtp_v_ts, playout_delay_ms).is_ok() {
                                        frames_sent += 1;
                                        frames_in_window += 1;
                                        if let Ok(mut g) = qos.lock() {
                                            g.width = pkt.width;
                                            g.height = pkt.height;
                                            g.frames_sent_or_recv = frames_sent;
                                        }
                                    }
                                }
                            }
                            let _ = &split_chroma;
                            let _ = &playout_delay_ms;
                        }

                        // Live WASAPI audio capture -> Opus encode -> SRTP
                        #[cfg(windows)]
                        if let (Some(ref mut wc), Some(ref mut oe)) = (wasapi_cap.as_mut(), opus_enc.as_mut()) {
                            let chunk = wc.drain_stereo_s16();
                            if !chunk.is_empty() {
                                pcm_accum.extend_from_slice(&chunk);
                            }
                            let need = oe.frame_samples_per_channel() * 2;
                            while pcm_accum.len() >= need {
                                let frame_pcm: Vec<i16> = pcm_accum.drain(..need).collect();
                                if let Ok(opus_pkt) = oe.encode_s16(&frame_pcm) {
                                    rtp_a_ts = rtp_a_ts.wrapping_add(oe.frame_samples_per_channel() as u64);
                                    if peer.send_audio_opus(&opus_pkt, now, rtp_a_ts).is_ok() {
                                        audio_sent += 1;
                                    }
                                }
                            }
                        }
                        let _ = (&mut pcm_accum, &mut opus_enc, &mut rtp_a_ts);

                        // Periodic clipboard push
                        if last_clip_poll.elapsed() >= Duration::from_secs(2) {
                            last_clip_poll = Instant::now();
                            if let Some(text) = clipboard.poll_text_change() {
                                if let Some(cid) = peer.control_dc {
                                    if let Ok(b) = to_cbor(&ControlMsg::Clipboard(ClipboardPayload::Text { text })) {
                                        let _ = peer.send_channel_bytes(cid, &b);
                                    }
                                }
                            }
                        }

                        // Periodic QoS update
                        if last_fps_tick.elapsed() >= Duration::from_secs(1) {
                            let fps = frames_in_window as f32 / last_fps_tick.elapsed().as_secs_f32();
                            frames_in_window = 0;
                            last_fps_tick = Instant::now();
                            if let Ok(mut g) = qos.lock() {
                                g.fps = fps;
                                g.audio_packets = audio_sent;
                            }
                        }
                    }
                }
            }
            incoming = ws.next() => {
                let Some(Ok(WsMsg::Text(text))) = incoming else { break; };
                let Ok(msg) = serde_json::from_str::<SignalingMsg>(&text) else { continue; };
                match msg {
                    SignalingMsg::SessionOpen { session_id, .. } => {
                        for rel in pressed_keys.drain_release_events() {
                            #[cfg(windows)]
                            rnova_input::windows_input::inject_key(&rel);
                            #[cfg(not(windows))]
                            let _ = rel;
                        }
                        active = None;
                        pending_hs = None;
                        if let Ok(mut g) = qos.lock() {
                            g.connected = false;
                            g.peer_confirmed = false;
                            g.status = format!("Negotiating Noise+SIGMA ({session_id})…");
                        }
                    }
                    SignalingMsg::CipherEnvelope { session_id, seq, payload_b64 } => {
                        let Ok(payload) = b64_dec(&payload_b64) else { continue; };
                        if seq == 1 {
                            let is_loopback = ws_url.contains("127.0.0.1") || ws_url.contains("localhost");
                            let bind_ip = if is_loopback { "127.0.0.1:0" } else { "0.0.0.0:0" };
                            let sock = UdpSocket::bind(bind_ip)?;
                            sock.set_nonblocking(true)?;
                            let mut peer = WebRtcPeer::new(DtlsRole::Passive, Instant::now())?;
                            let local_port = sock.local_addr()?.port();
                            if is_loopback {
                                peer.add_local_udp_candidate(sock.local_addr()?)?;
                                turn_alloc = None;
                            } else {
                                for ip in rnova_webrtc::gather_local_ips() {
                                    let _ = peer.add_local_udp_candidate(std::net::SocketAddr::new(ip, local_port));
                                }
                                turn_alloc = gather_nat_candidates(
                                    &sock,
                                    &mut peer,
                                    ws_url,
                                    &cfg.stun_servers,
                                    cfg.turn.as_ref(),
                                );
                            }
                            let (msg2, hs) = SigmaHostHandshake::process_msg1_and_create_msg2(
                                &payload,
                                signer.as_ref(),
                                None,
                                peer.local_dtls_fp,
                                &mut replay,
                                chrono::Utc::now().timestamp(),
                            )?;
                            pending_hs = Some((session_id.clone(), hs, peer, sock));
                            send_sig(&mut ws, &SignalingMsg::CipherEnvelope {
                                session_id,
                                seq: 2,
                                payload_b64: b64_enc(&msg2),
                            }).await?;
                        } else if seq == 3 {
                            if let Some((sid, hs, peer, sock)) = pending_hs.take() {
                                if sid == session_id {
                                    let keys = hs.process_msg3(&payload, chrono::Utc::now().timestamp())?;
                                    active = Some((keys, peer, sock, false));
                                }
                            }
                        } else if let Some((ref mut keys, ref mut peer, ref sock_ref, _)) = active {
                            if let Ok(plain) = keys.open_signaling(&payload) {
                                if let Ok(sdp) = String::from_utf8(plain) {
                                    if sdp.starts_with("candidate:") {
                                        register_turn_permissions_from_sdp(&mut turn_alloc, sock_ref, &format!("a={sdp}"));
                                        let _ = peer.add_remote_ice_candidate(&sdp);
                                    } else {
                                        register_turn_permissions_from_sdp(&mut turn_alloc, sock_ref, &sdp);
                                        if let Ok(answer_sdp) = peer.accept_pinned_offer(&sdp, keys.peer_dtls_fp()) {
                                            let sealed = keys.seal_signaling(answer_sdp.as_bytes())?;
                                            send_sig(&mut ws, &SignalingMsg::CipherEnvelope {
                                                session_id,
                                                seq: seq + 1,
                                                payload_b64: b64_enc(&sealed),
                                            }).await?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    for rel in pressed_keys.drain_release_events() {
        #[cfg(windows)]
        rnova_input::windows_input::inject_key(&rel);
        #[cfg(not(windows))]
        let _ = rel;
    }
    curtain.set_enabled(false);
    Ok(())
}

fn handle_host_file_transfer(
    ft: FileTransferMsg,
    download_dir: &std::path::Path,
    sinks: &mut HashMap<u64, (PathBuf, std::fs::File, String)>,
    qos: &Arc<Mutex<LiveQosSnapshot>>,
) {
    use std::io::Write;
    match ft {
        FileTransferMsg::Offer {
            transfer_id,
            relative_path,
            blake3_hex,
            ..
        } => {
            if let Ok(safe_rel) = sanitize_relative_path(&relative_path) {
                let target = download_dir.join(safe_rel);
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(f) = std::fs::File::create(&target) {
                    sinks.insert(transfer_id, (target, f, blake3_hex));
                }
            }
        }
        FileTransferMsg::Chunk {
            transfer_id, data, ..
        } => {
            if let Some((_, ref mut f, _)) = sinks.get_mut(&transfer_id) {
                let _ = f.write_all(&data);
            }
        }
        FileTransferMsg::Complete {
            transfer_id,
            blake3_hex,
        } => {
            if let Some((path, f, expected)) = sinks.remove(&transfer_id) {
                drop(f);
                if let Ok(bytes) = std::fs::read(&path) {
                    let actual = blake3::hash(&bytes).to_hex().to_string();
                    if actual == expected && actual == blake3_hex {
                        if let Ok(mut g) = qos.lock() {
                            g.last_file_received = Some(path.display().to_string());
                        }
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
        FileTransferMsg::Cancel { transfer_id } => {
            if let Some((path, f, _)) = sinks.remove(&transfer_id) {
                drop(f);
                let _ = std::fs::remove_file(&path);
            }
        }
        _ => {}
    }
}

fn handle_host_port_map(
    pm: PortMapMsg,
    allowlist: &Arc<Mutex<PortMapAllowlist>>,
    streams: &mut HashMap<u32, mpsc::Sender<Vec<u8>>>,
    reply_tx: mpsc::Sender<ControlMsg>,
) {
    match pm {
        PortMapMsg::OpenTcp { stream_id, target } => {
            let allowed = allowlist
                .lock()
                .map(|al| al.is_allowed(&target))
                .unwrap_or(false);
            if !allowed {
                let _ = reply_tx.try_send(ControlMsg::PortMap(PortMapMsg::OpenFailed {
                    stream_id,
                    reason: format!("target '{target}' denied by host allowlist"),
                }));
                return;
            }
            let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
            streams.insert(stream_id, in_tx);
            tokio::spawn(async move {
                match TcpStream::connect(&target).await {
                    Ok(stream) => {
                        let _ = reply_tx
                            .send(ControlMsg::PortMap(PortMapMsg::Opened { stream_id }))
                            .await;
                        let (mut r, mut w) = stream.into_split();
                        let writer = tokio::spawn(async move {
                            while let Some(chunk) = in_rx.recv().await {
                                if w.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let _ = reply_tx
                                        .send(ControlMsg::PortMap(PortMapMsg::Data {
                                            stream_id,
                                            bytes: buf[..n].to_vec(),
                                        }))
                                        .await;
                                }
                            }
                        }
                        writer.abort();
                        let _ = reply_tx
                            .send(ControlMsg::PortMap(PortMapMsg::Close { stream_id }))
                            .await;
                    }
                    Err(e) => {
                        let _ = reply_tx
                            .send(ControlMsg::PortMap(PortMapMsg::OpenFailed {
                                stream_id,
                                reason: e.to_string(),
                            }))
                            .await;
                    }
                }
            });
        }
        PortMapMsg::Data { stream_id, bytes } => {
            if let Some(tx) = streams.get(&stream_id) {
                let _ = tx.try_send(bytes);
            }
        }
        PortMapMsg::Close { stream_id } => {
            streams.remove(&stream_id);
        }
        _ => {}
    }
}

/// Handle returned by starting a `ClientSessionEngine` on a background Tokio runtime.
pub struct RunningClientHandle {
    pub cmd_tx: mpsc::UnboundedSender<ClientCommand>,
    pub frame: SharedVideoFrame,
    pub nal_queue: SharedNalQueue,
    pub qos: Arc<Mutex<LiveQosSnapshot>>,
    pub stop: Arc<AtomicBool>,
}

impl RunningClientHandle {
    pub fn send(&self, cmd: ClientCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn disconnect(&self) {
        let _ = self.cmd_tx.send(ClientCommand::Disconnect);
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn qos_snapshot(&self) -> LiveQosSnapshot {
        self.qos.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

/// Start a real P2P client session connecting via `relay_ws_url` to `target_host_or_assist_code`.
pub fn spawn_client_engine(
    relay_ws_url: String,
    target_host_or_code: String,
    enable_audio_playback: bool,
    split_chroma_444: bool,
) -> RunningClientHandle {
    spawn_client_engine_with_config(ClientEngineConfig {
        relay_ws_url,
        target_host_or_code,
        enable_audio_playback,
        split_chroma_444,
        ..Default::default()
    })
}

/// Start a real P2P client session with explicit STUN/TURN configuration.
pub fn spawn_client_engine_with_config(cfg: ClientEngineConfig) -> RunningClientHandle {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let frame = SharedVideoFrame::default();
    let nal_queue = SharedNalQueue::default();
    let qos = Arc::new(Mutex::new(LiveQosSnapshot {
        host_id: cfg.target_host_or_code.clone(),
        status: "Connecting…".into(),
        ..Default::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = RunningClientHandle {
        cmd_tx,
        frame: frame.clone(),
        nal_queue: nal_queue.clone(),
        qos: qos.clone(),
        stop: stop.clone(),
    };

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("client tokio runtime");
        rt.block_on(async move {
            if let Err(e) = run_client_loop(cfg, cmd_rx, frame, nal_queue, qos.clone(), stop).await
            {
                if let Ok(mut g) = qos.lock() {
                    g.connected = false;
                    g.status = format!("Disconnected: {e}");
                }
            }
        });
    });
    handle
}

#[allow(clippy::too_many_arguments, unused_variables, unused_assignments)]
async fn run_client_loop(
    cfg: ClientEngineConfig,
    mut cmd_rx: mpsc::UnboundedReceiver<ClientCommand>,
    shared_frame: SharedVideoFrame,
    shared_nal_queue: SharedNalQueue,
    qos: Arc<Mutex<LiveQosSnapshot>>,
    stop: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let relay_ws_url = cfg.relay_ws_url.as_str();
    let target_host_or_code = cfg.target_host_or_code.as_str();
    let enable_audio_playback = cfg.enable_audio_playback;
    #[allow(unused_mut)]
    let mut split_chroma = cfg.split_chroma_444;
    let client_signer = InMemoryP256Signer::generate()?;
    let (mut ws, _) = tokio_tungstenite::connect_async(relay_ws_url).await?;
    let _challenge = ws.next().await;

    let session_id = uuid::Uuid::new_v4().to_string();
    let is_assist = target_host_or_code.contains('-');
    send_sig(
        &mut ws,
        &SignalingMsg::SessionOpen {
            target_host_id: target_host_or_code.trim().to_string(),
            session_id: session_id.clone(),
            assist_room_id: is_assist.then(|| target_host_or_code.trim().to_uppercase()),
        },
    )
    .await?;

    let opened = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => serde_json::from_str::<SignalingMsg>(&t)?,
        other => anyhow::bail!("expected SessionOpened, got {other:?}"),
    };
    if let SignalingMsg::Error { message, .. } = opened {
        anyhow::bail!("{message}");
    }

    let is_loopback = relay_ws_url.contains("127.0.0.1") || relay_ws_url.contains("localhost");
    let bind_ip = if is_loopback {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_ip)?;
    sock.set_nonblocking(true)?;
    let mut peer = WebRtcPeer::new(DtlsRole::Active, Instant::now())?;
    let local_port = sock.local_addr()?.port();
    let mut turn_alloc: Option<TurnAllocation> = None;
    if is_loopback {
        peer.add_local_udp_candidate(sock.local_addr()?)?;
    } else {
        for ip in rnova_webrtc::gather_local_ips() {
            let _ = peer.add_local_udp_candidate(std::net::SocketAddr::new(ip, local_port));
        }
        turn_alloc = gather_nat_candidates(
            &sock,
            &mut peer,
            relay_ws_url,
            &cfg.stun_servers,
            cfg.turn.as_ref(),
        );
    }

    // 3-message Noise + SIGMA handshake pinning DTLS fingerprint
    let now_unix = chrono::Utc::now().timestamp();
    let mut c_hs = SigmaClientHandshake::new(peer.local_dtls_fp)?;
    let msg1 = c_hs.create_msg1(now_unix)?;
    send_sig(
        &mut ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 1,
            payload_b64: b64_enc(&msg1),
        },
    )
    .await?;

    let msg2 = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<SignalingMsg>(&t)? {
            SignalingMsg::CipherEnvelope { payload_b64, .. } => b64_dec(&payload_b64)?,
            SignalingMsg::Error { message, .. } => anyhow::bail!("{message}"),
            other => anyhow::bail!("expected msg2 envelope, got {other:?}"),
        },
        other => anyhow::bail!("ws closed awaiting msg2: {other:?}"),
    };
    let (msg3, mut keys) =
        c_hs.process_msg2_and_create_msg3(&msg2, &client_signer, None, None, None, now_unix)?;
    send_sig(
        &mut ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 3,
            payload_b64: b64_enc(&msg3),
        },
    )
    .await?;

    // Send Noise-sealed SDP offer and await pinned answer
    let offer_sdp = peer.create_client_offer()?;
    send_sig(
        &mut ws,
        &SignalingMsg::CipherEnvelope {
            session_id: session_id.clone(),
            seq: 4,
            payload_b64: b64_enc(&keys.seal_signaling(offer_sdp.as_bytes())?),
        },
    )
    .await?;

    let sealed_answer = match ws.next().await {
        Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<SignalingMsg>(&t)? {
            SignalingMsg::CipherEnvelope { payload_b64, .. } => b64_dec(&payload_b64)?,
            other => anyhow::bail!("expected answer envelope, got {other:?}"),
        },
        other => anyhow::bail!("ws closed awaiting answer: {other:?}"),
    };
    let answer_sdp = String::from_utf8(keys.open_signaling(&sealed_answer)?)?;
    register_turn_permissions_from_sdp(&mut turn_alloc, &sock, &answer_sdp);
    peer.accept_pinned_answer(&answer_sdp, keys.peer_dtls_fp())?;

    if let Ok(mut g) = qos.lock() {
        g.relayed = turn_alloc.is_some();
        g.status = "DTLS handshake…".into();
    }

    #[cfg(feature = "software-codec")]
    let mut video_dec = LiveVideoDecoder::new().ok();
    let mut opus_dec = LiveOpusDecoder::new().ok();
    #[cfg(windows)]
    let mut audio_out = if enable_audio_playback {
        rnova_audio::wasapi::WasapiAudioPlayer::start().ok()
    } else {
        None
    };
    let _ = enable_audio_playback;

    let mut confirmed = false;
    let mut sent_confirm = false;
    #[allow(unused_mut)]
    let mut frame_seq = 0u64;
    let mut audio_pkts = 0u64;
    #[allow(unused_mut)]
    let mut fps_frames = 0u64;
    let mut last_fps = Instant::now();
    let mut last_ping = Instant::now();
    let mut last_ping_sent: HashMap<u64, Instant> = HashMap::new();
    let mut next_ping = 1u64;
    let mut udp_buf = vec![0u8; 65_536];
    let mut tick = tokio::time::interval(Duration::from_millis(8));
    let local_addr = sock.local_addr()?;

    while !stop.load(Ordering::Relaxed) {
        tokio::select! {
            _ = tick.tick() => {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        ClientCommand::Disconnect => {
                            stop.store(true, Ordering::SeqCst);
                            break;
                        }
                        ClientCommand::Realtime(inp) => {
                            if confirmed {
                                if let Some(iid) = peer.input_dc {
                                    let _ = peer.send_channel_bytes(iid, &inp.to_bytes());
                                }
                            }
                        }
                        ClientCommand::Key(ev) => {
                            if confirmed {
                                if let Some(cid) = peer.control_dc {
                                    if let Ok(b) = to_cbor(&ControlMsg::Key(ev)) {
                                        let _ = peer.send_channel_bytes(cid, &b);
                                    }
                                }
                            }
                        }
                        ClientCommand::SetPreset(preset) => {
                            split_chroma = preset == PresetId::O1OfficeCrisp;
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::PresetSwitch { preset }) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::SetOverride(ov) => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::StreamOverride(ov)) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::SelectMonitor(index) => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::SelectMonitor { index }) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::RequestKeyframe => {
                            let _ = peer.request_keyframe();
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::RequestKeyframe) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::SetPrivacyScreen(enabled) => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::PrivacyScreen { enabled }) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::SendClipboard(text) => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::Clipboard(ClipboardPayload::Text { text })) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::WakeLan { mac, broadcast } => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::WakeLan {
                                    target_device_id: [0u8; 16],
                                    mac,
                                    broadcast_hint: broadcast,
                                }) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::Power(action) => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::Power(action)) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                        ClientCommand::SendFile { path } => {
                            if confirmed {
                                if let (Some(cid), Ok(bytes)) = (peer.control_dc, std::fs::read(&path)) {
                                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file.bin").to_string();
                                    let hash = blake3::hash(&bytes).to_hex().to_string();
                                    let tid = next_ping;
                                    next_ping += 1;
                                    let offer = to_cbor(&ControlMsg::FileTransfer(FileTransferMsg::Offer {
                                        transfer_id: tid,
                                        relative_path: name,
                                        size_bytes: bytes.len() as u64,
                                        blake3_hex: hash.clone(),
                                    }))?;
                                    let _ = peer.send_channel_bytes(cid, &offer);
                                    for (i, chunk) in bytes.chunks(16 * 1024).enumerate() {
                                        let c = to_cbor(&ControlMsg::FileTransfer(FileTransferMsg::Chunk {
                                            transfer_id: tid,
                                            offset: (i * 16 * 1024) as u64,
                                            data: chunk.to_vec(),
                                        }))?;
                                        let _ = peer.send_channel_bytes(cid, &c);
                                    }
                                    let done = to_cbor(&ControlMsg::FileTransfer(FileTransferMsg::Complete {
                                        transfer_id: tid,
                                        blake3_hex: hash,
                                    }))?;
                                    let _ = peer.send_channel_bytes(cid, &done);
                                }
                            }
                        }
                        ClientCommand::StartLocalPortForward { local_port, remote_target } => {
                            if let Some(cid) = peer.control_dc {
                                if let Ok(b) = to_cbor(&ControlMsg::PortMap(PortMapMsg::OpenTcp {
                                    stream_id: local_port as u32,
                                    target: remote_target,
                                })) {
                                    let _ = peer.send_channel_bytes(cid, &b);
                                }
                            }
                        }
                    }
                }

                let now = Instant::now();
                while let Ok((n, src)) = sock.recv_from(&mut udp_buf) {
                    let (eff_src, payload) =
                        if turn_alloc.as_ref().is_some_and(|a| src == a.server) {
                            if let Some((peer_addr, inner)) =
                                TurnAllocation::unwrap_data_indication(&udp_buf[..n])
                            {
                                (peer_addr, inner)
                            } else {
                                continue;
                            }
                        } else {
                            (src, &udp_buf[..n])
                        };
                    if let Ok(contents) = payload.try_into() {
                        let _ = peer.handle_input(str0m::Input::Receive(
                            now,
                            str0m::net::Receive {
                                proto: str0m::net::Protocol::Udp,
                                source: eff_src,
                                destination: local_addr,
                                contents,
                            },
                        ));
                    }
                }
                if let Some(ref mut ta) = turn_alloc {
                    ta.refresh_if_needed(&sock);
                }
                let _ = peer.handle_input(str0m::Input::Timeout(now));

                loop {
                    match peer.poll_output()? {
                        str0m::Output::Transmit(tx) => {
                            send_udp_or_turn(&sock, &turn_alloc, tx.destination, &tx.contents);
                        }
                        str0m::Output::Event(ev) => {
                            peer.track_event(&ev);
                            match ev {
                                str0m::Event::ChannelData(cd) if Some(cd.id) == peer.control_dc => {
                                    if let Ok(msg) = from_cbor_strict::<ControlMsg>(&cd.data) {
                                        match msg {
                                            ControlMsg::PostDtlsConfirm { tag } => {
                                                if keys.verify_peer_dc_confirm(&tag).is_ok() {
                                                    confirmed = true;
                                                    if let Ok(mut g) = qos.lock() {
                                                        g.connected = true;
                                                        g.peer_confirmed = true;
                                                        g.status = "Connected (E2EE P2P)".into();
                                                    }
                                                }
                                            }
                                            ControlMsg::Pong { nonce } => {
                                                if let Some(sent_at) = last_ping_sent.remove(&nonce) {
                                                    if let Ok(mut g) = qos.lock() {
                                                        g.rtt_ms = sent_at.elapsed().as_millis() as u32;
                                                    }
                                                }
                                            }
                                            ControlMsg::MonitorList { monitors, active_index } => {
                                                if let Ok(mut g) = qos.lock() {
                                                    g.monitors = monitors;
                                                    g.active_monitor = active_index;
                                                }
                                            }
                                            ControlMsg::SecureDesktopNotice { active } => {
                                                if let Ok(mut g) = qos.lock() {
                                                    g.secure_desktop_active = active;
                                                }
                                            }
                                            ControlMsg::Clipboard(ClipboardPayload::Text { text }) => {
                                                let mut cb = ClipboardBridge::default();
                                                cb.set_text(&text);
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                str0m::Event::MediaData(md) => {
                                    if Some(md.mid) == peer.video_mid {
                                        shared_nal_queue.push(md.data.to_vec());
                                        #[cfg(feature = "software-codec")]
                                        if let Some(ref mut dec) = video_dec {
                                            if let Ok(Some(DecodedRgbaFrame { width, height, rgba })) =
                                                dec.decode_annex_b(&md.data, split_chroma)
                                            {
                                                frame_seq += 1;
                                                fps_frames += 1;
                                                shared_frame.store(frame_seq, width, height, rgba);
                                                if let Ok(mut g) = qos.lock() {
                                                    g.width = width;
                                                    g.height = height;
                                                    g.frames_sent_or_recv = frame_seq;
                                                }
                                            }
                                        }
                                    } else if Some(md.mid) == peer.audio_mid {
                                        audio_pkts += 1;
                                        if let Some(ref mut dec) = opus_dec {
                                            if let Ok(pcm) = dec.decode_s16(&md.data) {
                                                #[cfg(windows)]
                                                if let Some(ref mut out) = audio_out {
                                                    out.play_stereo_s16(&pcm);
                                                }
                                                #[cfg(not(windows))]
                                                let _ = pcm;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        str0m::Output::Timeout(_) => break,
                    }
                }

                if !sent_confirm && peer.control_dc.is_some() {
                    let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                        tag: keys.compute_dc_confirm(DtlsRole::Active),
                    })?;
                    if peer.send_channel_bytes(peer.control_dc.unwrap(), &confirm).is_ok() {
                        sent_confirm = true;
                    }
                }

                if confirmed && last_ping.elapsed() >= Duration::from_secs(2) {
                    last_ping = Instant::now();
                    if let Some(cid) = peer.control_dc {
                        let n = next_ping;
                        next_ping += 1;
                        last_ping_sent.insert(n, Instant::now());
                        if let Ok(b) = to_cbor(&ControlMsg::Ping { nonce: n }) {
                            let _ = peer.send_channel_bytes(cid, &b);
                        }
                    }
                }

                if last_fps.elapsed() >= Duration::from_secs(1) {
                    let fps = fps_frames as f32 / last_fps.elapsed().as_secs_f32();
                    fps_frames = 0;
                    last_fps = Instant::now();
                    if let Ok(mut g) = qos.lock() {
                        g.fps = fps;
                        g.audio_packets = audio_pkts;
                    }
                }
            }
        }
    }
    Ok(())
}
