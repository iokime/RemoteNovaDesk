# RemoteNovaDesk

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Status: Architecture & RFC Phase](https://img.shields.io/badge/Status-Architecture%20%26%20RFC%20Phase-orange.svg)](docs/ROADMAP.md)
[![Clean-Room Policy](https://img.shields.io/badge/Engineering-Clean--Room-green.svg)](CLEAN_ROOM.md)

**RemoteNovaDesk** is an open-source, commercially permissive (**Apache-2.0**), zero-trust peer-to-peer remote desktop designed to unite **ultra-low-latency gaming (up to 1080p@144 / 4K@120 HDR)** and **razor-sharp office productivity (4:4:4 chroma + smart VFR)** across **Windows Host → Windows / Android / Web Browser** — brokered exclusively by a **tiny, untrusted €4/month VPS** that never sees decrypted media, input, or private keys.

> **Project Phase Notice:** This repository currently holds the complete, audited **Phase 0 Architecture, Security Threat Model, Video/Audio Pipeline Spec, Networking/VPS Blueprint, ADRs, and Self-Host Templates** before Phase 1 implementation begins. No pre-built binaries or `rnova-signal` container images are published yet.

---

## Core Design Principles

- **100% Apache-2.0 Open Source** — Free to inspect, modify, self-host, and use commercially with zero AGPL/GPL copyleft lock-in.
- **Zero-Trust, Untrusted VPS Signaling** — The signaling VPS (`1 vCPU / 1 GB RAM`, ~€4/mo) only brokers ephemeral, end-to-end encrypted signaling envelopes and lightweight STUN (with optional `AUTH_MODE=accounts` SQLite WAL for **Google OIDC / Email OTP / SMS OTP** + opaque **Zero-Knowledge E2EE Key Vault**). **100% of video, audio, and input flows P2P** directly between sender and receiver.
- **Hardware-Backed E2EE Everywhere** — Uniform **ECDSA P-256** device identities stored in **Windows TPM 2.0 (CNG)**, **Android StrongBox/TEE**, and **Web Crypto (`extractable: false`) + WebAuthn PRF**, paired with an **ephemeral X25519 Noise tunnel**, pinned SHA-256 DTLS fingerprints, and post-DTLS DataChannel confirmation MACs.
- **Browser Origin Separation** — The Web PWA is served strictly from an independent immutable static host (e.g., GitHub Pages / Cloudflare Pages), never from the untrusted signaling VPS, and receives short-TTL, capability-scoped delegated certificates.
- **Dual-Purpose Live Presets & Productivity Extras** — Switch seamlessly mid-session between **3 Gaming presets** (CBR, 1-frame VBV, Intra-Refresh, HDR10) and **2 Office presets** (Smart VFR idle heartbeat, 3-tier **4:4:4 crisp text** ladder, low-bandwidth mobile mode), plus **Wake-on-LAN**, **Port Mapping over WebRTC**, **Remote Assist guest codes**, sandboxed **`rnova-probe` + `quirks.toml`**, and a **signed auto-updater**.
- **Strict Clean-Room Discipline** — Engineered exclusively from public IETF/W3C standards, official OS/GPU vendor APIs, and audited permissively licensed libraries. See [CLEAN_ROOM.md](CLEAN_ROOM.md).

---

## High-Level Architecture

```text
  [Client: Windows / Android / Web PWA]               [Host: Windows 10/11 PC]
    │  ECDSA P-256 HW Key (TPM / StrongBox /            │  3-Process Privilege Separation:
    │  WebCrypto+PRF) + Short-TTL Cert                  │  1. rnova-net     (AppContainer / Low IL)
    │                                                   │  2. rnova-broker  (Session 0 SYSTEM + TPM)
    ├──── 1. WSS TLS 1.3 (Noise E2EE Envelope) ──►      │  3. rnova-desktop (uiAccess / Winlogon shim)
    │             [Untrusted €4/mo VPS]                 │
    │             axum + embedded STUN                  │◄── 1. WSS TLS 1.3
    │             (no keys, no DB, no media)            │
    │                                                   │
    ├════════ 2. Direct P2P WebRTC (UDP / ICE) ═════════┤
    │  str0m + dimpl (DTLS 1.2/1.3) + aws-lc-rs         │
    │  Pinned SHA-256 Cert · host=passive/client=active │
    │  SRTP Video (H.264/HEVC/AV1) + Opus Audio         │
    │  PR-SCTP DataChannels: input-rt (unrel) + control │
```

*(Even if a corporate firewall or double-CGNAT forces an optional BYO-TURN / rate-limited emergency relay, DTLS-SRTP and Noise confirmation remain end-to-end encrypted — the relay cannot view video, hear audio, or inject keystrokes.)*

---

## Competitive Positioning

| Feature | RemoteNovaDesk | RustDesk | Sunshine / Apollo | Parsec | StarDesk | MeshCentral | Selkies |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **License** | **Apache-2.0** | AGPL-3.0 | GPL-3.0 | Proprietary | Proprietary | Apache-2.0 | MPL-2.0 |
| **Self-Hosted Untrusted VPS P2P** | **Yes (~€4/mo)** | `hbbs`/`hbbr` | LAN / external VPN | SaaS only | SaaS only | Central Node.js | Linux container |
| **Windows Host → Win / Android / Web** | **Yes (all 3)** | Web limited/Pro | No native Web | Yes | No native Web | Browser IT only | Linux host only |
| **120–144 FPS HDR Gaming** | **Yes** | Limited | Excellent | Excellent | Yes (PRO) | No | Partial |
| **4:4:4 Text + Smart VFR (No Paywall)** | **Yes (3-tier)** | No | External/partial | Paid Warp/Teams | PRO tier | No | No |
| **HW-Backed Zero-Trust Fleet PKI** | **Yes (P-256 + CRL)** | Basic keypair | PIN pairing | Vendor cloud | Vendor cloud | Account/2FA | Token |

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
- **Architecture Decision Records (ADRs):**
  - [ADR 0001 — Apache-2.0 Licensing & Clean-Room Policy](docs/adr/0001-apache-2-0-and-clean-room-policy.md)
  - [ADR 0002 — WebRTC `str0m` & Untrusted VPS Signaling](docs/adr/0002-webrtc-str0m-and-untrusted-vps-signaling.md)
  - [ADR 0003 — ECDSA P-256 Hardware Identity & Noise Binding](docs/adr/0003-ecdsa-p256-hardware-identity-and-noise-binding.md)
  - [ADR 0004 — Direct Hardware Codecs & 3-Tier 4:4:4 Strategy](docs/adr/0004-direct-hw-codecs-and-3-tier-444-strategy.md)
  - [ADR 0005 — Shared Rust Core & Native Client Shells](docs/adr/0005-shared-rust-core-and-native-client-shells.md)
  - [ADR 0006 — Two-Plane Account Auth & Zero-Knowledge E2EE Key Vault](docs/adr/0006-two-plane-account-auth-and-e2ee-key-vault.md)
- **RFC Process & Templates:** [docs/rfcs/README.md](docs/rfcs/README.md)
- **VPS Self-Host Deploy Blueprint:** [server/deploy/README.md](server/deploy/README.md)

---

## Governance, Security & Contributing

- **Security Vulnerabilities:** Please report privately as described in [SECURITY.md](SECURITY.md).
- **Clean-Room Rules:** Mandatory for all contributors — read [CLEAN_ROOM.md](CLEAN_ROOM.md).
- **Contributing & DCO:** Contributions require `git commit -s` (DCO 1.1) and passing `cargo-deny` / hygiene checks — see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License:** [Apache License, Version 2.0](LICENSE) · [NOTICE](NOTICE) · [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
