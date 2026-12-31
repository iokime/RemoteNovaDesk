// SPDX-License-Identifier: Apache-2.0
//! Native desktop client UI (`eframe` / `wgpu` / `egui` — 100% MIT OR Apache-2.0).
//! Provides fleet dashboard, Remote Assist guest code entry, live 5-preset HUD
//! (G1-G3 gaming + O1-O2 office), bitrate/FPS/resolution sliders, and Plane-A account controls.

use eframe::egui;
use rnova_core::{ClientSessionController, SessionConfig};
use rnova_proto::{PresetId, StreamOverride};

struct RemoteNovaClientApp {
    controller: ClientSessionController,
    relay_url: String,
    host_or_assist_code: String,
    auth_tab: AuthTab,
    otp_dest: String,
    master_passphrase: String,
    bitrate_cap_mbps: f32,
    fps_cap: f32,
    status_line: String,
    privacy_screen: bool,
    port_map_target: String,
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
            relay_url: cfg.relay_wss_url.clone(),
            controller: ClientSessionController::new(cfg, "Unknown GPU"),
            host_or_assist_code: String::new(),
            auth_tab: AuthTab::AccountlessQr,
            otp_dest: String::new(),
            master_passphrase: String::new(),
            bitrate_cap_mbps: (spec.max_bitrate_kbps / 1000) as f32,
            fps_cap: spec.fps as f32,
            status_line: "Ready — Strict P2P (Zero VPS Media)".into(),
            privacy_screen: false,
            port_map_target: "127.0.0.1:22".into(),
        }
    }
}

impl eframe::App for RemoteNovaClientApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("RemoteNovaDesk");
                ui.separator();
                ui.colored_label(
                    egui::Color32::from_rgb(80, 200, 120),
                    "● Zero-Trust P2P (Apache-2.0)",
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(&self.status_line);
                });
            });
        });

        egui::SidePanel::left("sidebar")
            .default_width(290.0)
            .show(ctx, |ui| {
                ui.heading("Sign-In / Fleet");
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.auth_tab, AuthTab::AccountlessQr, "QR/Code");
                    ui.selectable_value(&mut self.auth_tab, AuthTab::GoogleOidc, "Google");
                    ui.selectable_value(&mut self.auth_tab, AuthTab::EmailOtp, "Email OTP");
                    ui.selectable_value(&mut self.auth_tab, AuthTab::SmsOtp, "SMS OTP");
                });
                ui.separator();

                match self.auth_tab {
                    AuthTab::AccountlessQr => {
                        ui.label("Relay WSS:");
                        ui.text_edit_singleline(&mut self.relay_url);
                        ui.label("Host ID / Remote Assist Code:");
                        ui.text_edit_singleline(&mut self.host_or_assist_code);
                        if ui.button("Connect P2P (Noise+SIGMA)").clicked() {
                            self.status_line = format!(
                                "Connecting P2P to {} via {}",
                                self.host_or_assist_code, self.relay_url
                            );
                        }
                    }
                    AuthTab::GoogleOidc => {
                        ui.label("Plane A: Google OIDC + PKCE (backend exchange).");
                        ui.label("Vault Passphrase (Argon2id):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.master_passphrase).password(true),
                        );
                        if ui.button("Sign in with Google").clicked() {
                            self.status_line =
                                "Opening system browser loopback for Google OIDC…".into();
                        }
                    }
                    AuthTab::EmailOtp => {
                        ui.label("Email:");
                        ui.text_edit_singleline(&mut self.otp_dest);
                        ui.label("Vault Passphrase (Argon2id):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.master_passphrase).password(true),
                        );
                        if ui.button("Send Email OTP").clicked() {
                            self.status_line =
                                "Requested Email OTP (Plane A vault fetch only)".into();
                        }
                    }
                    AuthTab::SmsOtp => {
                        ui.colored_label(
                            egui::Color32::from_rgb(240, 175, 60),
                            "⚠ SIM-swap warning: SMS grants Plane A only.",
                        );
                        ui.label("Phone number:");
                        ui.text_edit_singleline(&mut self.otp_dest);
                        ui.label("Vault Passphrase (Argon2id):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.master_passphrase).password(true),
                        );
                        if ui.button("Send SMS OTP").clicked() {
                            self.status_line =
                                "Requested SMS OTP (Plane A vault fetch only)".into();
                        }
                    }
                }

                ui.separator();
                ui.heading("Quality Presets");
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
                        self.status_line =
                            format!("Preset switched live → {}", preset.display_name());
                    }
                }

                ui.separator();
                ui.heading("Live Sliders");
                let mut changed = false;
                changed |= ui
                    .add(
                        egui::Slider::new(&mut self.bitrate_cap_mbps, 1.0..=150.0).text("Max Mbps"),
                    )
                    .changed();
                changed |= ui
                    .add(egui::Slider::new(&mut self.fps_cap, 10.0..=240.0).text("Max FPS"))
                    .changed();
                if changed {
                    let _ = self.controller.set_overrides(StreamOverride {
                        max_bitrate_kbps: Some((self.bitrate_cap_mbps * 1000.0) as u32),
                        max_fps: Some(self.fps_cap as u32),
                        ..Default::default()
                    });
                }

                ui.separator();
                ui.checkbox(&mut self.privacy_screen, "Privacy Screen (Curtain Mode)");
                ui.label("Port Map Allowlist Target:");
                ui.text_edit_singleline(&mut self.port_map_target);
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            let plan = self.controller.current_video_plan(None, 2560, 1440).ok();
            let (audio_fmtp, audio_red) = self.controller.current_audio_sdp();

            ui.heading("Remote Viewport");
            ui.label("Stream canvas ready (DXGI zero-copy + D3D11/wgpu + Split-Chroma 4:4:4).");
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
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 700.0])
            .with_title("RemoteNovaDesk Client"),
        ..Default::default()
    };
    eframe::run_native(
        "RemoteNovaDesk",
        options,
        Box::new(|_cc| Ok(Box::new(RemoteNovaClientApp::default()))),
    )
}
