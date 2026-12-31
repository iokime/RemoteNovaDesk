RemoteNovaDesk v1.0.0 — Quickstart (Apache-2.0, Clean-Room)
===========================================================

1. Direct LAN / Tailscale / IPv6 Mode (Zero VPS required!)
   - On the Host PC: launch `rnova-host.exe` -> click "Start Hosting".
   - Copy the Host Routing ID (and note the local IP from `rnova-broker --status`).
   - On the Client PC: launch `rnova-client.exe` -> enter `ws://<HOST_IP>:48200/v1/ws`
     and paste the Host ID -> click "Connect P2P".

2. Self-Hosted Untrusted VPS Mode (~EUR 4/month, 1 vCPU / 1 GB RAM)
   - Run `rnova-signal` on Linux (`RemoteNovaDesk-signal-linux-x86_64.tar.gz`) or
     via Docker Compose (`server/deploy/docker-compose.yml`).
   - Optional Account/Vault mode: set `AUTH_MODE=accounts`, `DATABASE_PATH`,
     `SMTP_URL`, `SMTP_FROM`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`.
   - Select "Untrusted Signaling VPS" in `rnova-host.exe` and enter your `wss://` URL.

3. Live Features
   - 5 Presets: G1 (1080p@144), G2 (1440p@120), G3 (4K HDR), O1 (4:4:4 VFR), O2 (<=6 Mbps).
   - Live Sliders: max bitrate cap (1-150 Mbps) & max FPS (10-240).
   - Privacy Curtain (WDA_EXCLUDEFROMCAPTURE), Clipboard Sync, Drag-and-Drop BLAKE3
     File Transfer, Port Mapping Allowlist, Wake-on-LAN (UDP:9), Remote Lock/TaskMgr.

4. Security & Diagnostics
   - Run `rnova-probe.exe` to inspect GPU encoders, quirks.toml rules, and TPM 2.0.
   - Run `rnova-broker.exe --status` to inspect your TPM-protected ECDSA P-256 identity.
   - Run `rnova-broker.exe --export-diag diag.json` to export a zero-telemetry report.

Source, docs & releases: https://github.com/iokime/RemoteNovaDesk
