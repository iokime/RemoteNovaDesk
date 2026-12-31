// SPDX-License-Identifier: Apache-2.0
//! `rnova-broker` — Minimal Session 0 Supervisor / Trusted Computing Base (TCB).
//!
//! Responsibilities:
//! - Holds hardware-backed TPM 2.0 ECDSA P-256 identity handle (no network sockets!)
//! - Verifies `COSE_Sign1` delegated certificates & monotonic anti-rollback CRLs
//! - Generates SPAKE2+ QR pairing & 8-char Remote Assist one-time codes
//! - Writes & verifies tamper-evident BLAKE3 hash-chained `audit.jsonl`
//! - Dispatches authorized Wake-on-LAN Magic Packets (`UDP:9`)
//! - Exports opt-in, zero-telemetry sanitized diagnostic JSON bundles

use rnova_capture::enumerate_dxgi_adapters;
use rnova_crypto::{
    generate_assist_code, generate_qr_secret, host_routing_id, AuditLog, IdentitySigner,
    InMemoryP256Signer, PairingQr,
};
use rnova_encode::{evaluate_quirks, load_default_quirks, probe_hardware_encoders};
use rnova_input::send_wol_magic_packet;
use rnova_webrtc::gather_local_ips;
use std::net::IpAddr;
use std::path::PathBuf;

fn print_usage() {
    println!(
        "RemoteNovaDesk Broker (rnova-broker v{})",
        env!("CARGO_PKG_VERSION")
    );
    println!("Usage:");
    println!(
        "  rnova-broker --status                       Show hardware security & host routing ID"
    );
    println!(
        "  rnova-broker --pair [relay_wss]             Generate one-time SPAKE2+ QR pairing URI"
    );
    println!(
        "  rnova-broker --assist [relay_wss]           Generate one-time Remote Assist guest code"
    );
    println!(
        "  rnova-broker --verify-audit <path>          Verify BLAKE3 hash-chained audit.jsonl"
    );
    println!("  rnova-broker --wol <MAC> [broadcast_ip]     Send Wake-on-LAN Magic Packet (UDP:9)");
    println!(
        "  rnova-broker --export-diag <path.json>      Export zero-telemetry diagnostic bundle"
    );
    println!(
        "  rnova-broker --install-service [opts]       Register RemoteNovaDeskHost Windows service (Admin)"
    );
    println!(
        "  rnova-broker --uninstall-service            Remove RemoteNovaDeskHost Windows service (Admin)"
    );
}

fn load_signer() -> Box<dyn IdentitySigner> {
    #[cfg(windows)]
    {
        if let Ok(cng) = rnova_crypto::identity::windows_cng::WindowsCngSigner::open_or_create(
            rnova_crypto::identity::windows_cng::default_host_key_name(),
            false,
        ) {
            return Box::new(cng);
        }
    }
    Box::new(InMemoryP256Signer::generate().expect("ephemeral signer"))
}

fn parse_mac(s: &str) -> anyhow::Result<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        anyhow::bail!("invalid MAC address '{s}', expected AA:BB:CC:DD:EE:FF");
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex byte '{p}' in MAC address"))?;
    }
    Ok(mac)
}

fn main() -> anyhow::Result<()> {
    if std::env::var_os("RNOVA_LOG").is_some() || std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
    }

    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("--status");

    match cmd {
        "--status" => {
            let signer = load_signer();
            let host_id = host_routing_id(signer.public_key_sec1());
            let local_ips = gather_local_ips();
            let status = serde_json::json!({
                "service": "rnova-broker",
                "version": env!("CARGO_PKG_VERSION"),
                "host_id": host_id,
                "key_protection": signer.protection_level(),
                "pubkey_sec1_hex": hex::encode(signer.public_key_sec1()),
                "local_ips": local_ips,
                "privilege_model": "3-process (rnova-net AppContainer / rnova-broker SYSTEM TCB / rnova-desktop uiAccess)",
                "zero_telemetry": true,
            });
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        "--pair" | "--assist" => {
            let relay = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "wss://signal.example.com/v1/ws".into());
            let signer = load_signer();
            let host_id = host_routing_id(signer.public_key_sec1());
            let fp_prefix = hex::encode(&signer.public_key_sec1()[..4]).to_ascii_uppercase();
            let is_assist = cmd == "--assist";
            let secret = if is_assist {
                generate_assist_code()?
            } else {
                generate_qr_secret()?
            };
            let qr = PairingQr {
                host_id: host_id.clone(),
                relay_wss: relay,
                secret_b64: secret.clone(),
                host_fp_prefix: fp_prefix,
                is_assist,
            };
            println!(
                "Mode:      {}",
                if is_assist {
                    "Remote Assist (Guest, 10m TTL, max 3 attempts)"
                } else {
                    "Device Pairing (10m TTL, max 3 attempts)"
                }
            );
            println!("Host ID:   {host_id}");
            println!("One-time:  {secret}");
            println!("QR URI:    {}", qr.to_uri());
        }
        "--verify-audit" => {
            let path = args
                .get(2)
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("missing audit log path"))?;
            let count = AuditLog::verify_chain(&path, None)?;
            println!("Audit log OK: {count} hash-chained entries verified.");
        }
        "--wol" => {
            let mac_str = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: rnova-broker --wol <MAC> [broadcast_ip]"))?;
            let mac = parse_mac(mac_str)?;
            let bcast: Option<IpAddr> = args.get(3).map(|s| s.parse()).transpose()?;
            send_wol_magic_packet(mac, bcast)?;
            tracing::info!(%mac_str, ?bcast, "sent WOL magic packet");
            println!("WOL magic packet sent to {mac_str} (UDP:9).");
        }
        "--export-diag" => {
            let out_path = args
                .get(2)
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("usage: rnova-broker --export-diag <path.json>"))?;
            let signer = load_signer();
            let adapters = enumerate_dxgi_adapters().unwrap_or_default();
            let encoders = probe_hardware_encoders();
            let quirks_file = load_default_quirks();
            let platform = if cfg!(windows) { "windows" } else { "linux" };
            let matched_quirks: Vec<serde_json::Value> = adapters
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "gpu": a.description,
                        "effective": evaluate_quirks(&quirks_file, platform, &a.description),
                    })
                })
                .collect();
            let bundle = serde_json::json!({
                "generated_at_utc": chrono::Utc::now().to_rfc3339(),
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "host_id": host_routing_id(signer.public_key_sec1()),
                "key_protection": signer.protection_level(),
                "adapters": adapters,
                "encoders": encoders,
                "quirks": matched_quirks,
                "local_ips": gather_local_ips(),
                "zero_telemetry": true,
            });
            std::fs::write(&out_path, serde_json::to_string_pretty(&bundle)?)?;
            println!(
                "Exported sanitized diagnostic bundle to {}",
                out_path.display()
            );
        }
        "--install-service" => {
            #[cfg(windows)]
            {
                let exe_dir = std::env::current_exe()?
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."));
                let bin_path = exe_dir.join("RemoteNovaDesk.exe");
                let port = args
                    .iter()
                    .position(|a| a == "--direct-port")
                    .and_then(|i| args.get(i + 1))
                    .map(|s| s.as_str())
                    .unwrap_or("48200");
                let relay_arg = args
                    .iter()
                    .position(|a| a == "--relay")
                    .and_then(|i| args.get(i + 1))
                    .map(|r| format!(" --relay \"{r}\""))
                    .unwrap_or_default();
                let svc_cmd = format!(
                    "\"{}\" --host-headless --direct-port {port}{relay_arg}",
                    bin_path.display()
                );
                let status = std::process::Command::new("sc.exe")
                    .args([
                        "create",
                        "RemoteNovaDeskHost",
                        "binPath=",
                        &svc_cmd,
                        "start=",
                        "auto",
                        "DisplayName=",
                        "RemoteNovaDesk Host Service",
                    ])
                    .status()?;
                if !status.success() {
                    anyhow::bail!("sc.exe create failed (run from elevated Administrator prompt)");
                }
                let _ = std::process::Command::new("sc.exe")
                    .args([
                        "failure",
                        "RemoteNovaDeskHost",
                        "reset=",
                        "60",
                        "actions=",
                        "restart/5000/restart/15000/restart/30000",
                    ])
                    .status();
                println!(
                    "Registered Windows service 'RemoteNovaDeskHost' (auto-start + recovery)."
                );
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("--install-service is only supported on Windows");
            }
        }
        "--uninstall-service" => {
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("sc.exe")
                    .args(["stop", "RemoteNovaDeskHost"])
                    .status();
                let status = std::process::Command::new("sc.exe")
                    .args(["delete", "RemoteNovaDeskHost"])
                    .status()?;
                if !status.success() {
                    anyhow::bail!("sc.exe delete failed (run from elevated Administrator prompt)");
                }
                println!("Removed Windows service 'RemoteNovaDeskHost'.");
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("--uninstall-service is only supported on Windows");
            }
        }
        _ => print_usage(),
    }
    Ok(())
}
