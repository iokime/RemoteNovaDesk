// SPDX-License-Identifier: Apache-2.0
//! Unified `rnova-host` desktop application (GUI + `--headless` mode).
//! Houses TPM 2.0 ECDSA P-256 identity, GPU/encoder probe summary, Direct LAN or VPS
//! signaling hosting, Remote Assist one-time code + ViewOnly/FullControl consent + Kill Switch,
//! Port Mapping allowlist editor, Privacy Screen indicator, live QoS, and diagnostic export.

use eframe::egui;
use rnova_capture::enumerate_dxgi_adapters;
use rnova_core::{spawn_host_engine, HostEngineConfig, RunningHostHandle};
use rnova_crypto::{generate_assist_code, host_routing_id, IdentitySigner, InMemoryP256Signer};
use rnova_encode::{evaluate_quirks, load_default_quirks, probe_hardware_encoders};
use rnova_proto::RemoteAssistConsentMode;
use std::sync::atomic::Ordering;
use std::sync::Arc;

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

struct RemoteNovaHostApp {
    signer: Arc<dyn IdentitySigner>,
    host_id: String,
    protection_label: String,
    gpu_summary: String,
    encoder_summary: String,
    use_direct_lan: bool,
    direct_port_str: String,
    relay_ws_url: String,
    assist_code: String,
    consent_full_control: bool,
    allow_file_transfer: bool,
    allowlist_input: String,
    allowlist_entries: Vec<String>,
    running: Option<RunningHostHandle>,
    status_note: String,
}

impl RemoteNovaHostApp {
    fn new() -> Self {
        let signer = load_signer();
        let host_id = host_routing_id(signer.public_key_sec1());
        let protection_label = format!("{:?}", signer.protection_level());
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
            signer,
            host_id,
            protection_label,
            gpu_summary,
            encoder_summary,
            use_direct_lan: true,
            direct_port_str: "48200".into(),
            relay_ws_url: "wss://signal.example.com/v1/ws".into(),
            assist_code: String::new(),
            consent_full_control: true,
            allow_file_transfer: true,
            allowlist_input: "127.0.0.1:3240".into(),
            allowlist_entries: Vec::new(),
            running: None,
            status_note: "Idle — click Start Hosting to accept zero-trust P2P sessions".into(),
        }
    }

    fn start_hosting(&mut self) {
        if self.running.is_some() {
            return;
        }
        let port = self.direct_port_str.trim().parse::<u16>().unwrap_or(48_200);
        let cfg = HostEngineConfig {
            relay_ws_url: (!self.use_direct_lan).then(|| self.relay_ws_url.trim().to_string()),
            direct_lan_port: self.use_direct_lan.then_some(port),
            assist_room_id: (!self.assist_code.is_empty()).then(|| self.assist_code.clone()),
            consent_mode: if self.consent_full_control {
                RemoteAssistConsentMode::FullControl
            } else {
                RemoteAssistConsentMode::ViewOnly
            },
            allow_input: self.consent_full_control,
            allow_file_transfer: self.allow_file_transfer,
            port_allowlist: self.allowlist_entries.clone(),
            audit_log_path: Some(std::env::temp_dir().join("remotenovadesk-audit.jsonl")),
            ..Default::default()
        };
        self.running = Some(spawn_host_engine(cfg, self.signer.clone()));
        self.status_note = if self.use_direct_lan {
            format!("Hosting directly on LAN/IPv6 port {port} (zero VPS required)")
        } else {
            format!("Hosting via {}", self.relay_ws_url)
        };
    }

    fn stop_hosting(&mut self) {
        if let Some(h) = self.running.take() {
            h.stop();
        }
        self.status_note = "Stopped — all sessions closed, held keys released".into();
    }
}

impl eframe::App for RemoteNovaHostApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(std::time::Duration::from_millis(250));

        egui::TopBottomPanel::top("host_top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("RemoteNovaDesk Host");
                ui.separator();
                let color = if self.running.is_some() {
                    egui::Color32::from_rgb(80, 200, 120)
                } else {
                    egui::Color32::from_rgb(170, 175, 185)
                };
                ui.colored_label(
                    color,
                    format!(
                        "● {} · Apache-2.0",
                        if self.running.is_some() {
                            "ONLINE"
                        } else {
                            "STOPPED"
                        }
                    ),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(format!("Key: {}", self.protection_label));
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.group(|ui| {
                    ui.label("Host Routing ID (share with trusted device):");
                    ui.horizontal(|ui| {
                        ui.monospace(&self.host_id);
                        if ui.button("Copy ID").clicked() {
                            ui.ctx().copy_text(self.host_id.clone());
                            self.status_note = "Copied Host ID to clipboard".into();
                        }
                    });
                    ui.label(format!("GPU: {}", self.gpu_summary));
                    ui.label(format!("Encoders: {}", self.encoder_summary));
                });

                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.heading("Connection Mode");
                    ui.radio_value(&mut self.use_direct_lan, true, "Direct LAN / Tailscale / IPv6 (zero VPS required)");
                    if self.use_direct_lan {
                        ui.horizontal(|ui| {
                            ui.label("Local WS Port:");
                            ui.text_edit_singleline(&mut self.direct_port_str);
                        });
                    }
                    ui.radio_value(&mut self.use_direct_lan, false, "Untrusted Signaling VPS (wss://.../v1/ws)");
                    if !self.use_direct_lan {
                        ui.text_edit_singleline(&mut self.relay_ws_url);
                    }

                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Generate Remote Assist Code").clicked() {
                            if let Ok(code) = generate_assist_code() {
                                self.assist_code = code;
                                self.status_note = "Generated one-time Assist Code (restart hosting to register on relay)".into();
                            }
                        }
                        if !self.assist_code.is_empty() {
                            ui.monospace(&self.assist_code);
                            if ui.button("Copy Code").clicked() {
                                ui.ctx().copy_text(self.assist_code.clone());
                            }
                        }
                    });
                    ui.checkbox(&mut self.consent_full_control, "Allow Remote Control (uncheck for View Only)");
                    ui.checkbox(&mut self.allow_file_transfer, "Allow BLAKE3-verified File Transfers");

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if self.running.is_none() {
                            if ui.button("▶ Start Hosting").clicked() {
                                self.start_hosting();
                            }
                        } else {
                            if ui.button("■ Stop / Kill Switch").clicked() {
                                self.stop_hosting();
                            }
                            if let Some(ref h) = self.running {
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
                });

                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.heading("Port Mapping Allowlist (Deny-by-Default)");
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.allowlist_input);
                        if ui.button("Allow Target").clicked() {
                            let t = self.allowlist_input.trim().to_string();
                            if !t.is_empty() && !self.allowlist_entries.contains(&t) {
                                self.allowlist_entries.push(t.clone());
                                if let Some(ref h) = self.running {
                                    if let Ok(mut al) = h.allowlist.lock() {
                                        al.allow(&t);
                                    }
                                }
                            }
                        }
                    });
                    for entry in &self.allowlist_entries {
                        ui.monospace(format!("  ✓ {entry}"));
                    }
                });

                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.heading("Live Session Status");
                    ui.label(&self.status_note);
                    if let Some(ref h) = self.running {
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
            });
        });
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--headless") {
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
            std::thread::sleep(std::time::Duration::from_secs(5));
            let q = h.qos_snapshot();
            println!(
                "[host] {} | {}x{} @ {:.1}fps",
                q.status, q.width, q.height, q.fps
            );
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([720.0, 620.0])
            .with_title("RemoteNovaDesk Host"),
        ..Default::default()
    };
    eframe::run_native(
        "RemoteNovaDesk Host",
        options,
        Box::new(|_cc| Ok(Box::new(RemoteNovaHostApp::new()))),
    )
    .map_err(|e| anyhow::anyhow!("eframe failed: {e}"))
}
