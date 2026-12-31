RemoteNovaDesk v1.0.0 — Quickstart (Apache-2.0, Clean-Room)
===========================================================

Single-File Unified App (`RemoteNovaDesk.exe`):
- Double-click `RemoteNovaDesk.exe` — inside the top bar choose:
  - `Client`        (connect to a remote PC)
  - `Host`          (share this PC)
  - `Client + Host` (run both simultaneously; includes "Fill Client <- This Host")
- Optional CLI flags:
  - `RemoteNovaDesk.exe --mode client | host | both`
  - `RemoteNovaDesk.exe --host-headless [--direct-port 48200] [--relay wss://.../v1/ws]`

1. Direct LAN / Tailscale / IPv6 Mode (Zero VPS required!)
   - On the Host PC: launch `RemoteNovaDesk.exe` -> select `Host` -> click "Start Hosting".
   - Copy the Host Routing ID and the detected `ws://<HOST_IP>:48200/v1/ws` URL.
   - On the Client PC: launch `RemoteNovaDesk.exe` -> select `Client` -> enter
     `ws://<HOST_IP>:48200/v1/ws` and paste the Host ID -> click "Connect P2P".

2. Self-Hosted Untrusted VPS Mode (~EUR 4/month, 1 vCPU / 1 GB RAM)
   - Run `rnova-signal` on Linux (`RemoteNovaDesk-signal-linux-x86_64.tar.gz`) or
     via Docker Compose (`server/deploy/docker-compose.yml`).
   - Optional Account/Vault mode: set `AUTH_MODE=accounts`, `DATABASE_PATH`,
     `SMTP_URL`, `SMTP_FROM`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`.
   - Select "Untrusted Signaling VPS" in `Host` mode and enter your `wss://` URL.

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
