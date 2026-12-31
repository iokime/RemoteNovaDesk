// SPDX-License-Identifier: Apache-2.0
//! Native desktop client UI (`eframe` / `wgpu` / `egui` — 100% MIT OR Apache-2.0).
//! Full live remote desktop viewer with GPU texture display, mouse/keyboard/drag-drop input,
//! 5 live presets + sliders, Plane-A accounts (Google OIDC / Email OTP / SMS OTP / E2EE Vault),
//! Privacy Screen, Clipboard sync, File Transfer, Port Mapping, WOL, and Power Actions.

use eframe::egui;
use rnova_core::{
    spawn_client_engine, AccountClient, AuthSession, ClientCommand, ClientSessionController,
    FleetDeviceEntry, RunningClientHandle, SessionConfig,
};
use rnova_proto::{KeyEvent, MouseButtonId, PowerAction, PresetId, RealtimeInput, StreamOverride};

struct RemoteNovaClientApp {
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
    pending_msg: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

#[derive(PartialEq, Eq)]
enum AuthTab {
    AccountlessQr,
    GoogleOidc,
    EmailOtp,
    SmsOtp,
}

impl Default for RemoteNovaClientApp {
    fn default() -> Self {
        let cfg = SessionConfig::default();
        let spec = cfg.preset.spec();
        Self {
            relay_url: "ws://127.0.0.1:48200/v1/ws".into(),
            controller: ClientSessionController::new(cfg, "Unknown GPU"),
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
            status_line: "Ready — Strict P2P (Direct LAN or Untrusted VPS)".into(),
            privacy_screen: false,
            relative_mouse_mode: false,
            audio_enabled: true,
            port_map_target: "127.0.0.1:22".into(),
            clipboard_draft: String::new(),
            wol_mac_draft: "AA:BB:CC:DD:EE:FF".into(),
            active_session: None,
            video_texture: None,
            last_frame_seq: 0,
            pending_msg: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

impl RemoteNovaClientApp {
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
        self.status_line = "Disconnected".into();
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
}

impl eframe::App for RemoteNovaClientApp {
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

        // Pull latest decoded H.264 video frame into GPU texture
        if let Some(ref h) = self.active_session {
            ctx.request_repaint_after(std::time::Duration::from_millis(8));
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
            // Handle drag-and-drop file upload
            let dropped: Vec<_> = ctx.input(|i| i.raw.dropped_files.clone());
            for f in dropped {
                if let Some(path) = f.path {
                    self.send_cmd(ClientCommand::SendFile { path });
                    self.status_line = "Uploading dropped file via BLAKE3 E2EE DataChannel…".into();
                }
            }
        }

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("RemoteNovaDesk");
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
                            "● {} | {}×{} @ {:.0} FPS | {} ms RTT",
                            q.status, q.width, q.height, q.fps, q.rtt_ms
                        ),
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(160, 170, 185),
                        "● Zero-Trust P2P (Apache-2.0)",
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(&self.status_line);
                });
            });
        });

        egui::SidePanel::left("sidebar")
            .default_width(300.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("Connect / Account");
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(
                            &mut self.auth_tab,
                            AuthTab::AccountlessQr,
                            "Direct/Code",
                        );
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
                            ui.add(
                                egui::TextEdit::singleline(&mut self.master_passphrase)
                                    .password(true),
                            );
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
                            ui.add(
                                egui::TextEdit::singleline(&mut self.master_passphrase)
                                    .password(true),
                            );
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
                        .add(
                            egui::Slider::new(&mut self.bitrate_cap_mbps, 1.0..=150.0)
                                .text("Max Mbps"),
                        )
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
                            self.send_cmd(ClientCommand::SendClipboard(
                                self.clipboard_draft.clone(),
                            ));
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
            });

        egui::CentralPanel::default().show(ctx, |ui| {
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
                // Forward typed Unicode text cleanly (supports Polish diacritics!)
                for ev in ui.input(|i| i.events.clone()) {
                    if let egui::Event::Text(text) = ev {
                        self.send_cmd(ClientCommand::Key(KeyEvent::UnicodeText { text }));
                    }
                }
            } else {
                let plan = self.controller.current_video_plan(None, 2560, 1440).ok();
                let (audio_fmtp, audio_red) = self.controller.current_audio_sdp();
                ui.heading("Remote Viewport");
                ui.label("Connect to a RemoteNovaDesk Host (Direct LAN or Signaling VPS). Drop any file onto this window during a session to upload securely with BLAKE3 verification.");
                ui.separator();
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
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 740.0])
            .with_title("RemoteNovaDesk Client"),
        ..Default::default()
    };
    eframe::run_native(
        "RemoteNovaDesk",
        options,
        Box::new(|_cc| Ok(Box::new(RemoteNovaClientApp::default()))),
    )
}
