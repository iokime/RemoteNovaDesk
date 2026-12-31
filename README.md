# RemoteNovaDesk

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/iokime/RemoteNovaDesk)](https://github.com/iokime/RemoteNovaDesk/releases/latest)
[![CI](https://github.com/iokime/RemoteNovaDesk/actions/workflows/ci.yml/badge.svg)](https://github.com/iokime/RemoteNovaDesk/actions/workflows/ci.yml)
[![Hygiene & Clean-Room](https://github.com/iokime/RemoteNovaDesk/actions/workflows/hygiene-and-clean-room.yml/badge.svg)](https://github.com/iokime/RemoteNovaDesk/actions/workflows/hygiene-and-clean-room.yml)
[![Clean-Room Policy](https://img.shields.io/badge/Engineering-Clean--Room-green.svg)](CLEAN_ROOM.md)

**RemoteNovaDesk** is an open-source, commercially permissive (**Apache-2.0**), zero-trust peer-to-peer remote desktop designed to unite **ultra-low-latency gaming (up to 1080p@144 / 4K@120 HDR)** and **razor-sharp office productivity (4:4:4 chroma + smart VFR)** across **Windows Host → Windows / Android / Web Browser** — supporting both **Direct LAN (zero VPS)** and a **tiny, untrusted €4/month VPS** that never sees decrypted media, input, or private keys.

## Downloads (`v1.1.0`)

Grab ready-to-run artifacts from **[GitHub Releases](https://github.com/iokime/RemoteNovaDesk/releases/latest)** (verified with `SHA256SUMS.txt`):

| Platform | File | Description |
| :--- | :--- | :--- |
| **Windows Standalone (All-in-One)** | `RemoteNovaDesk-windows-x86_64.exe` | Single file — launch and choose **Client**, **Host**, or **Client + Host** inside the app (also supports `--mode client\|host\|both` and `--host-headless`) |
| **Windows Installer** | `RemoteNovaDesk-setup-windows-x86_64.exe` | Inno Setup installer (`RemoteNovaDesk.exe` + CLI tools: `rnova-broker.exe`, `rnova-probe.exe`, `rnova-net.exe`, `rnova-desktop.exe`, `rnova-signal.exe`) |
| **Windows Portable** | `RemoteNovaDesk-windows-x86_64.zip` | No-install portable bundle + quickstart guide |
| **VPS Signaling (Linux)** | `RemoteNovaDesk-signal-linux-x86_64.tar.gz` | Standalone `rnova-signal` binary + Docker Compose / Caddy / coturn configs |
| **Web PWA** | `RemoteNovaDesk-web-pwa.zip` | Static Web PWA bundle (deploy on an independent static host, never on the VPS) |
| **Android APK** | `RemoteNovaDesk-android-arm64.apk` | Compose + StrongBox/TEE + `MediaCodec KEY_LOW_LATENCY=1` + JNI `rnova-core` |

### Code Signing & Verification

> Official tagged Windows releases signed through SignPath carry the notice: **Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).** See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) and [PRIVACY.md](PRIVACY.md).

Verify any downloaded release artifact against its GitHub SLSA Build Provenance attestation and `SHA256SUMS.txt`:

```bash
gh attestation verify RemoteNovaDesk-windows-x86_64.exe --repo iokime/RemoteNovaDesk
sha256sum -c SHA256SUMS.txt
```

---

## Repository Structure (`v1.1.0`)

```text
RemoteNovaDesk/
├── crates/
│   ├── rnova-proto/        # Canonical CBOR (ciborium), 5 presets, binary input-rt codec, path sanitizer
│   ├── rnova-crypto/       # ECDSA P-256 (TPM 2.0 CNG + SW), Noise+SIGMA, SDP pinning, COSE_Sign1 PKI/CRL, Vault, BLAKE3 audit
│   ├── rnova-webrtc/       # Sans-I/O str0m + dimpl (pure-Rust crypto), RFC 8489 STUN, RFC 5766 BYO-TURN client, P2P loopback
│   ├── rnova-capture/      # Windows DXGI DuplicateOutput (multi-monitor + Secure Desktop recovery) + GDI fallback, BGRA/NV12/I420/Split-Chroma 4:4:4, VFR pacer
│   ├── rnova-encode/       # Windows Media Foundation HW H.264 (NVENC/AMF/QSV) + OpenH264 fallback, DLL probes, quirks.toml
│   ├── rnova-audio/        # Live pure-Rust Opus (opus-pure BSD-3-Clause), WASAPI loopback/playback, RFC 2198 Audio RED
│   ├── rnova-input/        # Polish AltGr filter, MouseCoalescer, WOL, PortMap allowlist, Clipboard, Privacy Curtain, SendInput
│   └── rnova-core/         # Live async HostSessionEngine + ClientSessionEngine + AccountClient + full Android JNI bridge
├── server/
│   ├── signaling/          # rnova-signal (axum 0.8 + STUN + SQLite WAL + SMTP lettre Email OTP + signed SMS webhook + Assist routing)
│   └── deploy/             # €4/mo VPS Docker Compose + Caddy + optional coturn profile
├── packaging/windows/      # Inno Setup 6 installer script (RemoteNovaDesk.iss) + Quickstart
└── apps/
    ├── host-windows/       # Modular CLI/service tools: rnova-probe, rnova-broker, rnova-net, rnova-desktop
    ├── client-desktop/     # Unified RemoteNovaDesk.exe GUI + --host-headless (choose Client, Host, or Client + Host inside the app)
    ├── client-web/         # Independently hosted TypeScript Web PWA (Noise+SIGMA, CBOR, WebCrypto, WebAuthn PRF)
    └── client-android/     # Kotlin + Jetpack Compose + JNI rnova-core + StrongBox/TEE + MediaCodec SurfaceView
```

---

## Core Design Principles

- **100% Apache-2.0 Open Source** — Free to inspect, modify, self-host, and use commercially with zero AGPL/GPL copyleft lock-in (continuously audited via `cargo-deny`).
- **Zero-Trust, Untrusted VPS Signaling** — `rnova-signal` (`1 vCPU / 1 GB RAM`, ~€4/mo) only brokers ephemeral E2EE signaling envelopes and lightweight UDP STUN (with optional `AUTH_MODE=accounts` SQLite WAL for **Google OIDC + PKCE / Email OTP / opt-in SMS OTP** + opaque **Zero-Knowledge E2EE Key Vault**). **100% of video, audio, and input flows P2P.**
- **Hardware-Backed E2EE Everywhere** — Uniform **ECDSA P-256** device identities stored in **Windows TPM 2.0 (CNG)**, **Android StrongBox/TEE**, and **Web Crypto (`extractable: false`) + WebAuthn PRF**, paired with an **ephemeral X25519 Noise tunnel** (`snow 0.10.3`), strict pinned SHA-256 DTLS fingerprints, and post-DTLS DataChannel confirmation MACs.
- **Browser Origin Separation** — The Web PWA is served strictly from an independent immutable static host (e.g., GitHub Pages / Cloudflare Pages) with strict CSP + COOP/COEP (`public/_headers`), never from the untrusted signaling VPS.
- **Dual-Purpose Live Presets & Productivity Extras** — **3 Gaming presets** (G1 Competitive, G2 Balanced, G3 4K HDR10) + **2 Office presets** (O1 Crisp 4:4:4 VFR, O2 Low-BW ≤6 Mbps VFR), **Wake-on-LAN**, **Port Mapping allowlist**, **Remote Assist guest codes**, sandboxed **`rnova-probe` + `quirks.toml`**, and **BLAKE3 tamper-evident audit logging**.
- **Strict Clean-Room Discipline** — Engineered exclusively from public IETF/W3C standards, official OS/GPU vendor APIs, and audited permissively licensed libraries. See [CLEAN_ROOM.md](CLEAN_ROOM.md).

---

## Quickstart (Build & Test)

### 1. Rust Workspace (Core, Signaling, Host, Desktop Client)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Windows Host Utilities

```bash
# Probe GPU adapters, hardware encoders (NVENC/AMF/oneVPL), quirks.toml, and TPM 2.0
cargo run -p rnova-host --bin rnova-probe

# Hardware identity & host routing ID (uses Windows TPM 2.0 CNG when available)
cargo run -p rnova-host --bin rnova-broker -- --status

# Generate one-time Remote Assist guest code or device pairing QR URI
cargo run -p rnova-host --bin rnova-broker -- --assist wss://signal.example.com/v1/ws
cargo run -p rnova-host --bin rnova-broker -- --pair wss://signal.example.com/v1/ws

# Send Wake-on-LAN magic packet or export zero-telemetry diagnostic bundle
cargo run -p rnova-host --bin rnova-broker -- --wol AA:BB:CC:DD:EE:FF
cargo run -p rnova-host --bin rnova-broker -- --export-diag diag.json

# Run signaling + P2P worker against a live rnova-signal server
cargo run -p rnova-host --bin rnova-net -- --serve ws://127.0.0.1:8080/v1/ws
```

### 3. Signaling Server (`rnova-signal`)

```bash
# Zero-database mode (default)
BIND_HTTP=0.0.0.0:8080 BIND_STUN_V4=0.0.0.0:3478 cargo run -p rnova-signal

# Optional account/vault mode (SQLite WAL + Google OIDC / Email OTP / E2EE Vault)
AUTH_MODE=accounts DATABASE_URL=sqlite:///data/rnova.db?mode=rwc cargo run -p rnova-signal
```

### 4. Unified Desktop App (Client / Host / Client + Host)

```bash
cargo run -p rnova-client --bin RemoteNovaDesk
# Or start directly in a specific mode:
cargo run -p rnova-client --bin RemoteNovaDesk -- --mode host
cargo run -p rnova-client --bin RemoteNovaDesk -- --mode both
cargo run -p rnova-client --bin RemoteNovaDesk -- --host-headless --direct-port 48200
```

### 5. Web PWA (`apps/client-web`)

```bash
cd apps/client-web
npm install
npm run typecheck
npm test
npm run build
```

### 6. Android Client (`apps/client-android`)

```bash
cd apps/client-android
gradle testDebugUnitTest assembleDebug
```

---

## Key Presets (Live Mid-Session Reconfigurable)

| Preset | Resolution / FPS | Bitrate Cap | Chroma / Color | Audio (Opus) |
| :--- | :--- | :--- | :--- | :--- |
| **G1 — Competitive Gaming** | 1080p @ 120–144 FPS (CFR) | 50 Mbps | 4:2:0 8-bit | 10 ms `RESTRICTED_LOWDELAY`, 128 kbps + Audio RED |
| **G2 — Balanced Gaming** | 1440p @ 60–120 FPS (CFR) | 70 Mbps | 4:2:0 8/10-bit | 10 ms `RESTRICTED_LOWDELAY`, 160 kbps + Audio RED |
| **G3 — 4K HDR Showcase** | 2160p @ 60–120 FPS (CFR) | 80–120 Mbps | 4:2:0 10-bit BT.2020 PQ | 10 ms `RESTRICTED_LOWDELAY`, 192 kbps + Audio RED |
| **O1 — Office Crisp Text Pro** | Native @ VFR 1–60 FPS | 25 Mbps (idle <20 kbps) | **4:4:4** (3-tier ladder) | 20 ms `AUDIO`, 64 kbps, LBRR FEC + DTX |
| **O2 — Office Low-BW / Mobile** | 1080p / 75% @ VFR 1–30 FPS | 6 Mbps (idle <10 kbps) | 4:2:0 8-bit | 20 ms `AUDIO`, 32–48 kbps, LBRR FEC + DTX |

---

## Documentation Index

- **Polish Executive Summary:** [docs/PL-PODSUMOWANIE.md](docs/PL-PODSUMOWANIE.md)
- **System Architecture:** [docs/architecture/overview.md](docs/architecture/overview.md)
- **Security & Cryptography Threat Model:** [docs/security/threat-model.md](docs/security/threat-model.md)
- **Authentication (Google / Email / SMS OTP), E2EE Vault & Features:** [docs/architecture/auth-and-features.md](docs/architecture/auth-and-features.md)
- **Video, Capture, Audio & Presets:** [docs/architecture/video-audio-presets.md](docs/architecture/video-audio-presets.md)
- **P2P Networking & €4/mo VPS Blueprint:** [docs/architecture/networking-vps.md](docs/architecture/networking-vps.md)
- **Clients, Input, Virtual Drivers & Signing:** [docs/architecture/clients-input-signing.md](docs/architecture/clients-input-signing.md)
- **License Compatibility Matrix:** [docs/licensing/LICENSE_MATRIX.md](docs/licensing/LICENSE_MATRIX.md)
- **Video & Audio Codec Patent Strategy:** [docs/licensing/CODEC_PATENTS.md](docs/licensing/CODEC_PATENTS.md)
- **Roadmap:** [docs/ROADMAP.md](docs/ROADMAP.md)
- **ADRs:** [0001](docs/adr/0001-apache-2-0-and-clean-room-policy.md) · [0002](docs/adr/0002-webrtc-str0m-and-untrusted-vps-signaling.md) · [0003](docs/adr/0003-ecdsa-p256-hardware-identity-and-noise-binding.md) · [0004](docs/adr/0004-direct-hw-codecs-and-3-tier-444-strategy.md) · [0005](docs/adr/0005-shared-rust-core-and-native-client-shells.md) · [0006](docs/adr/0006-two-plane-account-auth-and-e2ee-key-vault.md)
- **Self-Host VPS Blueprint:** [server/deploy/README.md](server/deploy/README.md)

---

## Governance, Security & Contributing

- **Security Vulnerabilities:** [SECURITY.md](SECURITY.md)
- **Code Signing Policy:** [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)
- **Privacy Policy:** [PRIVACY.md](PRIVACY.md)
- **Clean-Room Rules:** [CLEAN_ROOM.md](CLEAN_ROOM.md)
- **Contributing & DCO (`git commit -s`):** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** [Apache License, Version 2.0](LICENSE) · [NOTICE](NOTICE) · [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
