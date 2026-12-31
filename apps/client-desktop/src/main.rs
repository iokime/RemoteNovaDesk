// SPDX-License-Identifier: Apache-2.0
//! Unified RemoteNovaDesk desktop application (`eframe` / `wgpu` / `egui` — MIT OR Apache-2.0).
//!
//! Ships Client, Host, and Client+Host modes inside **one single executable** (`RemoteNovaDesk`).
//! Users choose **Client**, **Host**, or **Client + Host** right inside the app (or via
//! `--mode client|host|both` / `--host-headless [--relay <ws_url>] [--direct-port <port>]`).

use eframe::egui;
use rnova_capture::enumerate_dxgi_adapters;
use rnova_core::{
    spawn_client_engine, spawn_host_engine, AccountClient, AuthSession, ClientCommand,
    ClientSessionController, FleetDeviceEntry, HostEngineConfig, RunningClientHandle,
    RunningHostHandle, SessionConfig,
};
use rnova_crypto::{generate_assist_code, host_routing_id, IdentitySigner, InMemoryP256Signer};
use rnova_encode::{evaluate_quirks, load_default_quirks, probe_hardware_encoders};
use rnova_proto::{
    KeyEvent, MouseButtonId, PowerAction, PresetId, RealtimeInput, RemoteAssistConsentMode,
    StreamOverride,
};
use rnova_webrtc::gather_local_ips;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Client,
    Host,
    Both,
}

#[derive(PartialEq, Eq)]
enum AuthTab {
    AccountlessQr,
    GoogleOidc,
    EmailOtp,
    SmsOtp,
}

fn load_signer() -> Arc<dyn IdentitySigner> {
    #[cfg(windows)]
    {
        if let Ok(cng) = rnova_crypto::identity::windows_cng::WindowsCngSigner::open_or_create(
            rnova_crypto::identity::windows_cng::default_host_key_name(),
            false,
        ) {
            return Arc::new(cng);
        }
    }
    Arc::new(InMemoryP256Signer::generate().expect("ephemeral signer"))
}

struct RemoteNovaDeskApp {
    mode: AppMode,

    // Client state
    controller: ClientSessionController,
    relay_url: String,
    host_or_assist_code: String,
    auth_tab: AuthTab,
    otp_dest: String,
    otp_challenge_id: String,
    otp_code: String,
    master_passphrase: String,
    auth_session: Option<AuthSession>,
    fleet_devices: Vec<FleetDeviceEntry>,
    vault_version: u64,
    bitrate_cap_mbps: f32,
    fps_cap: f32,
    status_line: String,
    privacy_screen: bool,
    relative_mouse_mode: bool,
    audio_enabled: bool,
    port_map_target: String,
    clipboard_draft: String,
    wol_mac_draft: String,
    active_session: Option<RunningClientHandle>,
    video_texture: Option<egui::TextureHandle>,
    last_frame_seq: u64,
    pending_msg: Arc<Mutex<Option<String>>>,

    // Host state
    signer: Arc<dyn IdentitySigner>,
    host_id: String,
    protection_label: String,
    local_lan_ips: Vec<String>,
    gpu_summary: String,
    encoder_summary: String,
    host_use_direct_lan: bool,
    host_direct_port_str: String,
    host_relay_ws_url: String,
    host_assist_code: String,
    host_consent_full_control: bool,
    host_allow_file_transfer: bool,
    host_allowlist_input: String,
    host_allowlist_entries: Vec<String>,
    host_running: Option<RunningHostHandle>,
    host_status_note: String,
}

impl RemoteNovaDeskApp {
    fn new(initial_mode: AppMode) -> Self {
        let cfg = SessionConfig::default();
        let spec = cfg.preset.spec();

        let signer = load_signer();
        let host_id = host_routing_id(signer.public_key_sec1());
        let protection_label = format!("{:?}", signer.protection_level());
        let local_lan_ips = gather_local_ips()
            .into_iter()
            .map(|ip| match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            })
            .collect();

        let adapters = enumerate_dxgi_adapters().unwrap_or_default();
        let enc = probe_hardware_encoders();
        let quirks_file = load_default_quirks();
        let gpu_summary = if adapters.is_empty() {
            "No DXGI adapters (synthetic fallback)".into()
        } else {
            adapters
                .iter()
                .filter(|a| !a.description.contains("Basic Render"))
                .map(|a| {
                    let q = evaluate_quirks(&quirks_file, "windows", &a.description);
                    if q.force_split_chroma_444 {
                        format!("{} (Split-Chroma 4:4:4)", a.description)
                    } else {
                        a.description.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" · ")
        };
        let encoder_summary = format!(
            "NVENC: {} | AMF: {} | oneVPL: {} | SW H.264: OpenH264 (BSD-2-Clause)",
            enc.nvenc_max_api_version.as_deref().unwrap_or("no"),
            enc.amf_runtime_version.as_deref().unwrap_or("no"),
            if enc.onevpl_available { "yes" } else { "no" }
        );

        Self {
            mode: initial_mode,
            controller: ClientSessionController::new(cfg, "Unknown GPU"),
            relay_url: "ws://127.0.0.1:48200/v1/ws".into(),
            host_or_assist_code: String::new(),
            auth_tab: AuthTab::AccountlessQr,
            otp_dest: String::new(),
            otp_challenge_id: String::new(),
            otp_code: String::new(),
            master_passphrase: String::new(),
            auth_session: None,
            fleet_devices: Vec::new(),
            vault_version: 0,
            bitrate_cap_mbps: (spec.max_bitrate_kbps / 1000) as f32,
            fps_cap: spec.fps as f32,
            status_line: "Ready — choose Client, Host, or Client + Host".into(),
            privacy_screen: false,
            relative_mouse_mode: false,
            audio_enabled: true,
            port_map_target: "127.0.0.1:22".into(),
            clipboard_draft: String::new(),
            wol_mac_draft: "AA:BB:CC:DD:EE:FF".into(),
            active_session: None,
            video_texture: None,
            last_frame_seq: 0,
            pending_msg: Arc::new(Mutex::new(None)),

            signer,
            host_id,
            protection_label,
            local_lan_ips,
            gpu_summary,
            encoder_summary,
            host_use_direct_lan: true,
            host_direct_port_str: "48200".into(),
            host_relay_ws_url: "wss://signal.example.com/v1/ws".into(),
            host_assist_code: String::new(),
            host_consent_full_control: true,
            host_allow_file_transfer: true,
            host_allowlist_input: "127.0.0.1:3240".into(),
            host_allowlist_entries: Vec::new(),
            host_running: None,
            host_status_note: "Idle — click Start Hosting to accept zero-trust P2P sessions".into(),
        }
    }

    fn connect(&mut self) {
        self.disconnect();
        let relay = self.relay_url.trim().to_string();
        let target = self.host_or_assist_code.trim().to_string();
        let split_chroma = self.controller.config.preset == PresetId::O1OfficeCrisp;
        self.active_session = Some(spawn_client_engine(
            relay.clone(),
            target.clone(),
            self.audio_enabled,
            split_chroma,
        ));
        self.last_frame_seq = 0;
        self.status_line = format!("Connecting Noise+SIGMA P2P to {target} via {relay}");
    }

    fn disconnect(&mut self) {
        if let Some(h) = self.active_session.take() {
            h.disconnect();
        }
        self.video_texture = None;
        self.last_frame_seq = 0;
        self.status_line = "Client disconnected".into();
    }

    fn start_hosting(&mut self) {
        if self.host_running.is_some() {
            return;
        }
        let port = self
            .host_direct_port_str
            .trim()
            .parse::<u16>()
            .unwrap_or(48_200);
        let cfg = HostEngineConfig {
            relay_ws_url: (!self.host_use_direct_lan)
                .then(|| self.host_relay_ws_url.trim().to_string()),
            direct_lan_port: self.host_use_direct_lan.then_some(port),
            assist_room_id: (!self.host_assist_code.is_empty())
                .then(|| self.host_assist_code.clone()),
            consent_mode: if self.host_consent_full_control {
                RemoteAssistConsentMode::FullControl
            } else {
                RemoteAssistConsentMode::ViewOnly
            },
            allow_input: self.host_consent_full_control,
            allow_file_transfer: self.host_allow_file_transfer,
            port_allowlist: self.host_allowlist_entries.clone(),
            audit_log_path: Some(std::env::temp_dir().join("remotenovadesk-audit.jsonl")),
            ..Default::default()
        };
        self.host_running = Some(spawn_host_engine(cfg, self.signer.clone()));
        self.host_status_note = if self.host_use_direct_lan {
            format!("Hosting directly on LAN/IPv6 port {port} (zero VPS required)")
        } else {
            format!("Hosting via {}", self.host_relay_ws_url)
        };
        self.status_line = self.host_status_note.clone();
    }

    fn stop_hosting(&mut self) {
        if let Some(h) = self.host_running.take() {
            h.stop();
        }
        self.host_status_note = "Stopped — all sessions closed, held keys released".into();
        self.status_line = "Host stopped".into();
    }

    fn send_cmd(&self, cmd: ClientCommand) {
        if let Some(ref h) = self.active_session {
            h.send(cmd);
        }
    }

    fn trigger_otp_request(&mut self, channel: &'static str) {
        let relay = self.relay_url.clone();
        let dest = self.otp_dest.trim().to_string();
        let msg_slot = self.pending_msg.clone();
        self.status_line = format!("Requesting {channel} OTP…");
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let res = rt.block_on(AccountClient::new(&relay).request_otp(channel, &dest));
            if let Ok(mut g) = msg_slot.lock() {
                *g = Some(match res {
                    Ok(c) => format!("CID:{}|{}", c.challenge_id, c.security_note),
                    Err(e) => format!("ERR:{e}"),
                });
            }
        });
    }

    fn parse_mac(s: &str) -> Option<[u8; 6]> {
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            mac[i] = u8::from_str_radix(p, 16).ok()?;
        }
        Some(mac)
    }

    fn render_client_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Connect / Account");
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.auth_tab, AuthTab::AccountlessQr, "Direct/Code");
                ui.selectable_value(&mut self.auth_tab, AuthTab::GoogleOidc, "Google");
                ui.selectable_value(&mut self.auth_tab, AuthTab::EmailOtp, "Email OTP");
                ui.selectable_value(&mut self.auth_tab, AuthTab::SmsOtp, "SMS OTP");
            });
            ui.separator();

            ui.label("Relay / Direct Host WS URL:");
            ui.text_edit_singleline(&mut self.relay_url);

            match self.auth_tab {
                AuthTab::AccountlessQr => {
                    ui.label("Host ID / Assist Code (blank OK for Direct LAN):");
                    ui.text_edit_singleline(&mut self.host_or_assist_code);
                    ui.checkbox(&mut self.audio_enabled, "Enable Opus Audio Playback");
                    ui.horizontal(|ui| {
                        if self.active_session.is_none() {
                            if ui.button("▶ Connect P2P").clicked() {
                                self.connect();
                            }
                        } else if ui.button("■ Disconnect").clicked() {
                            self.disconnect();
                        }
                    });
                }
                AuthTab::GoogleOidc => {
                    ui.label("Plane A: Google OIDC + PKCE (backend exchange).");
                    ui.label("Vault Passphrase (Argon2id):");
                    ui.add(egui::TextEdit::singleline(&mut self.master_passphrase).password(true));
                    if ui.button("Open Google Sign-In").clicked() {
                        let url = AccountClient::new(&self.relay_url).google_start_url(
                            "pkce-challenge",
                            "rnd-state",
                            "http://127.0.0.1:48100/cb",
                        );
                        self.status_line = format!("OIDC start URL ready: {url}");
                    }
                }
                AuthTab::EmailOtp => {
                    ui.label("Email:");
                    ui.text_edit_singleline(&mut self.otp_dest);
                    if ui.button("Send Email OTP").clicked() {
                        self.trigger_otp_request("email");
                    }
                    if !self.otp_challenge_id.is_empty() {
                        ui.label("6-digit Code:");
                        ui.text_edit_singleline(&mut self.otp_code);
                        if ui.button("Verify OTP & Fetch Vault").clicked() {
                            let ac = AccountClient::new(&self.relay_url);
                            let rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .unwrap();
                            match rt.block_on(ac.verify_otp(
                                &self.otp_challenge_id,
                                self.otp_dest.trim(),
                                self.otp_code.trim(),
                            )) {
                                Ok(sess) => {
                                    if !self.master_passphrase.is_empty() {
                                        if let Ok((ver, devs)) =
                                            rt.block_on(ac.fetch_and_unlock_vault(
                                                &sess,
                                                &self.master_passphrase,
                                            ))
                                        {
                                            self.vault_version = ver;
                                            self.fleet_devices = devs;
                                        }
                                    }
                                    self.auth_session = Some(sess);
                                    self.status_line = format!(
                                        "Signed in (Plane A) · {} fleet device(s)",
                                        self.fleet_devices.len()
                                    );
                                }
                                Err(e) => self.status_line = format!("OTP failed: {e}"),
                            }
                        }
                    }
                    ui.label("Vault Passphrase (Argon2id):");
                    ui.add(egui::TextEdit::singleline(&mut self.master_passphrase).password(true));
                }
                AuthTab::SmsOtp => {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 175, 60),
                        "⚠ SIM-swap warning: SMS grants Plane A only.",
                    );
                    ui.label("Phone number:");
                    ui.text_edit_singleline(&mut self.otp_dest);
                    if ui.button("Send SMS OTP").clicked() {
                        self.trigger_otp_request("sms");
                    }
                }
            }

            if !self.fleet_devices.is_empty() {
                ui.separator();
                ui.heading(format!("Fleet (v{})", self.vault_version));
                let devs = self.fleet_devices.clone();
                for dev in devs {
                    if ui.button(format!("Connect → {}", dev.label)).clicked() {
                        self.host_or_assist_code = dev.host_id;
                        if let Some(r) = dev.relay_url {
                            self.relay_url = r;
                        }
                        self.connect();
                    }
                }
            }

            ui.separator();
            ui.heading("Quality Presets (Live)");
            for preset in PresetId::ALL {
                let selected = self.controller.config.preset == preset;
                if ui
                    .selectable_label(selected, preset.display_name())
                    .clicked()
                {
                    self.controller.set_preset(preset);
                    let spec = preset.spec();
                    self.bitrate_cap_mbps = (spec.max_bitrate_kbps / 1000) as f32;
                    self.fps_cap = spec.fps as f32;
                    self.send_cmd(ClientCommand::SetPreset(preset));
                    self.status_line = format!("Preset → {}", preset.display_name());
                }
            }

            ui.separator();
            ui.heading("Live Sliders");
            let mut changed = false;
            changed |= ui
                .add(egui::Slider::new(&mut self.bitrate_cap_mbps, 1.0..=150.0).text("Max Mbps"))
                .changed();
            changed |= ui
                .add(egui::Slider::new(&mut self.fps_cap, 10.0..=240.0).text("Max FPS"))
                .changed();
            if changed {
                let ov = StreamOverride {
                    max_bitrate_kbps: Some((self.bitrate_cap_mbps * 1000.0) as u32),
                    max_fps: Some(self.fps_cap as u32),
                    ..Default::default()
                };
                if self.controller.set_overrides(ov.clone()).is_ok() {
                    self.send_cmd(ClientCommand::SetOverride(ov));
                }
            }

            ui.separator();
            ui.heading("Session Tools");
            ui.checkbox(&mut self.relative_mouse_mode, "Gaming Relative Mouse");
            if ui
                .checkbox(&mut self.privacy_screen, "Privacy Screen (Curtain)")
                .changed()
            {
                self.send_cmd(ClientCommand::SetPrivacyScreen(self.privacy_screen));
            }
            ui.horizontal(|ui| {
                if ui.button("Keyframe").clicked() {
                    self.send_cmd(ClientCommand::RequestKeyframe);
                }
                if ui.button("Lock PC").clicked() {
                    self.send_cmd(ClientCommand::Power(PowerAction::Lock));
                }
                if ui.button("Task Mgr").clicked() {
                    self.send_cmd(ClientCommand::Power(PowerAction::OpenTaskManager));
                }
            });
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.clipboard_draft);
                if ui.button("Send Clip").clicked() && !self.clipboard_draft.is_empty() {
                    self.send_cmd(ClientCommand::SendClipboard(self.clipboard_draft.clone()));
                }
            });
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.wol_mac_draft);
                if ui.button("WOL").clicked() {
                    if let Some(mac) = Self::parse_mac(&self.wol_mac_draft) {
                        self.send_cmd(ClientCommand::WakeLan {
                            mac,
                            broadcast: None,
                        });
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.port_map_target);
                if ui.button("Open Tunnel").clicked() {
                    self.send_cmd(ClientCommand::StartLocalPortForward {
                        local_port: 13_240,
                        remote_target: self.port_map_target.clone(),
                    });
                }
            });
        });
    }

    fn render_client_viewport(&mut self, ui: &mut egui::Ui) {
        if let Some(ref tex) = self.video_texture {
            let avail = ui.available_size();
            let resp = ui.add(
                egui::Image::new(tex)
                    .max_size(avail)
                    .sense(egui::Sense::click_and_drag()),
            );
            let rect = resp.rect;
            if let Some(pos) = resp.hover_pos() {
                if self.relative_mouse_mode {
                    let d = ui.input(|i| i.pointer.delta());
                    if d.x != 0.0 || d.y != 0.0 {
                        self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseMoveRel {
                            dx: d.x.round() as i16,
                            dy: d.y.round() as i16,
                        }));
                    }
                } else {
                    let nx = (((pos.x - rect.left()) / rect.width().max(1.0)).clamp(0.0, 1.0)
                        * 65535.0) as u16;
                    let ny = (((pos.y - rect.top()) / rect.height().max(1.0)).clamp(0.0, 1.0)
                        * 65535.0) as u16;
                    self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseMoveAbs {
                        x: nx,
                        y: ny,
                    }));
                }
                let scroll = ui.input(|i| i.smooth_scroll_delta);
                if scroll.y != 0.0 || scroll.x != 0.0 {
                    self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseWheel {
                        delta_x: (scroll.x * 2.0) as i16,
                        delta_y: (scroll.y * 2.0) as i16,
                    }));
                }
            }
            if resp.clicked() {
                self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseButton {
                    button: MouseButtonId::Left,
                    down: true,
                }));
                self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseButton {
                    button: MouseButtonId::Left,
                    down: false,
                }));
            }
            if resp.secondary_clicked() {
                self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseButton {
                    button: MouseButtonId::Right,
                    down: true,
                }));
                self.send_cmd(ClientCommand::Realtime(RealtimeInput::MouseButton {
                    button: MouseButtonId::Right,
                    down: false,
                }));
            }
            for ev in ui.input(|i| i.events.clone()) {
                if let egui::Event::Text(text) = ev {
                    self.send_cmd(ClientCommand::Key(KeyEvent::UnicodeText { text }));
                }
            }
        } else {
            let plan = self.controller.current_video_plan(None, 2560, 1440).ok();
            let (audio_fmtp, audio_red) = self.controller.current_audio_sdp();
            ui.heading("Remote Viewport");
            ui.label("One single executable — switch freely between Client, Host, or Client + Host in the top bar. Drop any file onto this window during a session to upload securely with BLAKE3 verification.");
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.label("Choose Mode:");
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(self.mode == AppMode::Client, "🖥 Client (View Remote PC)")
                        .clicked()
                    {
                        self.mode = AppMode::Client;
                    }
                    if ui
                        .selectable_label(self.mode == AppMode::Host, "📡 Host (Share This PC)")
                        .clicked()
                    {
                        self.mode = AppMode::Host;
                    }
                    if ui
                        .selectable_label(self.mode == AppMode::Both, "⇄ Client + Host (Both)")
                        .clicked()
                    {
                        self.mode = AppMode::Both;
                    }
                });
            });
            ui.add_space(8.0);
            if let Some(p) = plan {
                ui.group(|ui| {
                    ui.label(format!("Active Codec: {:?}", p.codec));
                    ui.label(format!("Chroma Mode:  {:?}", p.chroma));
                    ui.label(format!(
                        "Resolution:   {}×{} @ {} FPS ({})",
                        p.width,
                        p.height,
                        p.fps,
                        if p.vfr { "VFR" } else { "CFR" }
                    ));
                    ui.label(format!(
                        "Bitrate Cap:  {} Mbps (target {} Mbps)",
                        p.max_bitrate_kbps / 1000,
                        p.target_bitrate_kbps / 1000
                    ));
                    ui.label(format!("HDR10 BT.2020: {}", p.hdr10));
                    ui.label(format!("Opus SDP:     {}", audio_fmtp));
                    ui.label(format!(
                        "Audio RED:    {}",
                        if audio_red.is_some() {
                            "enabled (RFC 2198)"
                        } else {
                            "disabled (LBRR+DTX)"
                        }
                    ));
                });
            }
        }
    }

    fn render_host_panel(&mut self, ui: &mut egui::Ui, compact_both: bool) {
        let port_num = self
            .host_direct_port_str
            .trim()
            .parse::<u16>()
            .unwrap_or(48_200);

        ui.heading("Host (Share This PC)");
        ui.separator();

        ui.group(|ui| {
            ui.label("Host Routing ID (share with trusted device):");
            ui.horizontal_wrapped(|ui| {
                ui.monospace(&self.host_id);
                if ui.button("Copy ID").clicked() {
                    ui.ctx().copy_text(self.host_id.clone());
                    self.host_status_note = "Copied Host ID to clipboard".into();
                }
            });

            if !self.local_lan_ips.is_empty() {
                ui.label("Detected Direct LAN WS URLs:");
                for ip in self.local_lan_ips.clone() {
                    let lan_url = format!("ws://{ip}:{port_num}/v1/ws");
                    ui.horizontal(|ui| {
                        ui.monospace(&lan_url);
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(lan_url);
                            self.host_status_note = "Copied Direct LAN WS URL".into();
                        }
                    });
                }
            }

            ui.label(format!("Key Protection: {}", self.protection_label));
            ui.label(format!("GPU: {}", self.gpu_summary));
            ui.label(format!("Encoders: {}", self.encoder_summary));
        });

        ui.add_space(6.0);
        ui.group(|ui| {
            ui.heading("Connection Mode");
            ui.radio_value(
                &mut self.host_use_direct_lan,
                true,
                "Direct LAN / Tailscale / IPv6 (zero VPS required)",
            );
            if self.host_use_direct_lan {
                ui.horizontal(|ui| {
                    ui.label("Local WS Port:");
                    ui.text_edit_singleline(&mut self.host_direct_port_str);
                });
            }
            ui.radio_value(
                &mut self.host_use_direct_lan,
                false,
                "Untrusted Signaling VPS (wss://.../v1/ws)",
            );
            if !self.host_use_direct_lan {
                ui.text_edit_singleline(&mut self.host_relay_ws_url);
            }

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("Generate Remote Assist Code").clicked() {
                    if let Ok(code) = generate_assist_code() {
                        self.host_assist_code = code;
                        self.host_status_note =
                            "Generated one-time Assist Code (restart hosting to register on relay)"
                                .into();
                    }
                }
                if !self.host_assist_code.is_empty() {
                    ui.monospace(&self.host_assist_code);
                    if ui.button("Copy Code").clicked() {
                        ui.ctx().copy_text(self.host_assist_code.clone());
                    }
                }
            });
            ui.checkbox(
                &mut self.host_consent_full_control,
                "Allow Remote Control (uncheck for View Only)",
            );
            ui.checkbox(
                &mut self.host_allow_file_transfer,
                "Allow BLAKE3-verified File Transfers",
            );

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if self.host_running.is_none() {
                    if ui.button("▶ Start Hosting").clicked() {
                        self.start_hosting();
                    }
                } else {
                    if ui.button("■ Stop / Kill Switch").clicked() {
                        self.stop_hosting();
                    }
                    if let Some(ref h) = self.host_running {
                        let mut allow = h.allow_input.load(Ordering::Relaxed);
                        if ui.checkbox(&mut allow, "Live Input Enabled").changed() {
                            h.allow_input.store(allow, Ordering::SeqCst);
                        }
                        let mut priv_on = h.privacy_enabled.load(Ordering::Relaxed);
                        if ui.checkbox(&mut priv_on, "Privacy Curtain").changed() {
                            h.privacy_enabled.store(priv_on, Ordering::SeqCst);
                        }
                    }
                }
            });

            if compact_both && self.host_running.is_some() && self.host_use_direct_lan {
                ui.add_space(4.0);
                if ui.button("Fill Client ← This Host").clicked() {
                    self.relay_url = format!("ws://127.0.0.1:{port_num}/v1/ws");
                    self.host_or_assist_code = self.host_id.clone();
                    self.status_line =
                        "Client target set to local Host (click ▶ Connect P2P)".into();
                }
            }
        });

        ui.add_space(6.0);
        ui.group(|ui| {
            ui.heading("Port Mapping Allowlist (Deny-by-Default)");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.host_allowlist_input);
                if ui.button("Allow Target").clicked() {
                    let t = self.host_allowlist_input.trim().to_string();
                    if !t.is_empty() && !self.host_allowlist_entries.contains(&t) {
                        self.host_allowlist_entries.push(t.clone());
                        if let Some(ref h) = self.host_running {
                            if let Ok(mut al) = h.allowlist.lock() {
                                al.allow(&t);
                            }
                        }
                    }
                }
            });
            for entry in &self.host_allowlist_entries {
                ui.monospace(format!("  ✓ {entry}"));
            }
        });

        ui.add_space(6.0);
        ui.group(|ui| {
            ui.heading("Live Host Status");
            ui.label(&self.host_status_note);
            if let Some(ref h) = self.host_running {
                let q = h.qos_snapshot();
                ui.label(format!("State:   {}", q.status));
                ui.label(format!("Capture: {}", q.capture_backend));
                ui.label(format!(
                    "Stream:  {}×{} @ {:.1} FPS | Frames sent: {} | Audio pkts: {}",
                    q.width, q.height, q.fps, q.frames_sent_or_recv, q.audio_packets
                ));
                if let Some(f) = q.last_file_received {
                    ui.label(format!("Last verified file received: {f}"));
                }
            }
        });
    }
}

impl Drop for RemoteNovaDeskApp {
    fn drop(&mut self) {
        self.disconnect();
        self.stop_hosting();
    }
}

impl eframe::App for RemoteNovaDeskApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Ok(mut g) = self.pending_msg.lock() {
            if let Some(msg) = g.take() {
                if let Some(rest) = msg.strip_prefix("CID:") {
                    let mut it = rest.splitn(2, '|');
                    self.otp_challenge_id = it.next().unwrap_or_default().to_string();
                    self.status_line = it.next().unwrap_or("OTP sent").to_string();
                } else {
                    self.status_line = msg;
                }
            }
        }

        if let Some(ref h) = self.active_session {
            ctx.request_repaint_after(Duration::from_millis(8));
            if let Some((seq, w, h_px, rgba)) = h.frame.load_if_newer(self.last_frame_seq) {
                self.last_frame_seq = seq;
                let img =
                    egui::ColorImage::from_rgba_unmultiplied([w as usize, h_px as usize], &rgba);
                match self.video_texture.as_mut() {
                    Some(tex) => tex.set(img, egui::TextureOptions::LINEAR),
                    None => {
                        self.video_texture = Some(ctx.load_texture(
                            "remote-viewport",
                            img,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                }
            }
            let dropped: Vec<_> = ctx.input(|i| i.raw.dropped_files.clone());
            for f in dropped {
                if let Some(path) = f.path {
                    self.send_cmd(ClientCommand::SendFile { path });
                    self.status_line = "Uploading dropped file via BLAKE3 E2EE DataChannel…".into();
                }
            }
        } else if self.host_running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("RemoteNovaDesk");
                ui.separator();
                ui.selectable_value(&mut self.mode, AppMode::Client, "Client");
                ui.selectable_value(&mut self.mode, AppMode::Host, "Host");
                ui.selectable_value(&mut self.mode, AppMode::Both, "Client + Host");
                ui.separator();

                if let Some(ref h) = self.active_session {
                    let q = h.qos_snapshot();
                    let col = if q.peer_confirmed {
                        egui::Color32::from_rgb(80, 200, 120)
                    } else {
                        egui::Color32::from_rgb(240, 185, 65)
                    };
                    ui.colored_label(
                        col,
                        format!(
                            "● Client: {} | {}×{} @ {:.0} FPS | {} ms",
                            q.status, q.width, q.height, q.fps, q.rtt_ms
                        ),
                    );
                }

                if self.host_running.is_some() {
                    ui.colored_label(egui::Color32::from_rgb(80, 200, 120), "● Host ONLINE");
                    if ui.button("■ Kill Switch").clicked() {
                        self.stop_hosting();
                    }
                } else if self.active_session.is_none() {
                    ui.colored_label(
                        egui::Color32::from_rgb(160, 170, 185),
                        "● Zero-Trust P2P (Apache-2.0)",
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(format!("Key: {}", self.protection_label));
                    ui.separator();
                    ui.label(&self.status_line);
                });
            });
        });

        match self.mode {
            AppMode::Client => {
                egui::SidePanel::left("client_sidebar")
                    .default_width(305.0)
                    .show(ctx, |ui| self.render_client_sidebar(ui));
                egui::CentralPanel::default().show(ctx, |ui| self.render_client_viewport(ui));
            }
            AppMode::Host => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| self.render_host_panel(ui, false));
                });
            }
            AppMode::Both => {
                egui::SidePanel::left("client_sidebar")
                    .default_width(295.0)
                    .show(ctx, |ui| self.render_client_sidebar(ui));
                egui::SidePanel::right("host_sidebar")
                    .default_width(340.0)
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .show(ui, |ui| self.render_host_panel(ui, true));
                    });
                egui::CentralPanel::default().show(ctx, |ui| self.render_client_viewport(ui));
            }
        }
    }
}

fn parse_mode_arg(args: &[String]) -> AppMode {
    let val = args
        .iter()
        .position(|a| a == "--mode")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.to_ascii_lowercase());
    match val.as_deref() {
        Some("host") => AppMode::Host,
        Some("both") => AppMode::Both,
        _ => AppMode::Client,
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args
        .iter()
        .any(|a| a == "--host-headless" || a == "--headless")
    {
        let signer = load_signer();
        let relay = args
            .iter()
            .position(|a| a == "--relay")
            .and_then(|i| args.get(i + 1))
            .cloned();
        let port = args
            .iter()
            .position(|a| a == "--direct-port")
            .and_then(|i| args.get(i + 1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(48_200);
        let h = spawn_host_engine(
            HostEngineConfig {
                relay_ws_url: relay,
                direct_lan_port: Some(port),
                ..Default::default()
            },
            signer,
        );
        println!(
            "RemoteNovaDesk Host running headless (host_id={}). Press Ctrl+C to stop.",
            h.host_id
        );
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let q = h.qos_snapshot();
            println!(
                "[host] {} | {}x{} @ {:.1}fps",
                q.status, q.width, q.height, q.fps
            );
        }
    }

    let initial_mode = parse_mode_arg(&args);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 780.0])
            .with_title("RemoteNovaDesk"),
        ..Default::default()
    };
    eframe::run_native(
        "RemoteNovaDesk",
        options,
        Box::new(move |_cc| Ok(Box::new(RemoteNovaDeskApp::new(initial_mode)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe failed: {e}"))
}
