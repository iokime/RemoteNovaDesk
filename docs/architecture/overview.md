# RemoteNovaDesk — System Architecture Overview

> **Status:** Phase 0 (Architecture & RFC Baseline) · **License:** Apache-2.0

RemoteNovaDesk is a zero-trust, peer-to-peer remote desktop built to serve **both** ultra-low-latency gaming (up to 1080p@144 / 4K@120 HDR) and crisp office productivity (4:4:4 chroma + smart VFR) from a **Windows Host** to **Windows**, **Android**, and **Web Browser** clients — brokered solely by a tiny, untrusted €4/month VPS.

---

## 1. End-to-End Topology

```text
                        ┌─────────────────────────────────────────┐
                        │     Independent Immutable Static Host   │
                        │  (GitHub Pages / Cloudflare Pages / CDN)│
                        │   Serves Web PWA (strict CSP/COOP/COEP) │
                        └────────────────────┬────────────────────┘
                                             │ HTTPS (static assets only)
                                             ▼
┌───────────────────────────────┐    ┌───────────────────────────────┐
│  Client Device                │    │  Web Browser Client (PWA)     │
│  - Windows (winit+D3D11+egui) │    │  - WebRTC <video> / WebCodecs │
│  - Android (Kotlin+MediaCodec)│    │  - WebCrypto P-256 + WebAuthn │
│  Shared core: rnova-core      │    │    PRF + Ephemeral Kiosk Mode │
└──────────────┬────────────────┘    └──────────────┬────────────────┘
               │                                    │
               └────────── 1. WSS TLS 1.3 ──────────┤
                          (Noise + SIGMA P-256      │
                           E2EE signaling envelope) │
                                    ▼               │
                    ┌──────────────────────────┐    │
                    │  Untrusted VPS (~€4/mo)  │    │
                    │  caddy:2-alpine (TLS 1.3)│    │
                    │  rnova-signal (axum 0.8) │    │
                    │  + Embedded STUN :3478   │    │
                    │  AUTH_MODE=none (no DB)  │    │
                    │  or accounts (SQLite WAL │    │
                    │  + E2EE Vault only)      │    │
                    └───────────────┬──────────┘    │
                                    │ 1. WSS TLS 1.3│
                                    ▼               │
        ┌───────────────────────────────────────────┴──────────────────┐
        │                  Windows 10/11 Host                          │
        │  ┌────────────────────────────────────────────────────────┐  │
        │  │ 1. rnova-net.exe (AppContainer / Low IL Sandbox)       │  │
        │  │    WSS · Noise · str0m+dimpl+aws-lc-rs · ICE/STUN      │  │
        │  └──────────────────────────┬─────────────────────────────┘  │
        │                             │ Hardened Named Pipe (SDDL+PID) │
        │  ┌──────────────────────────▼─────────────────────────────┐  │
        │  │ 2. rnova-broker.exe (Session 0 SYSTEM — Minimal TCB)   │  │
        │  │    NO sockets · TPM 2.0 CNG P-256 · Cert/CRL engine    │  │
        │  │    SendSAS · Auto-lock · Display failsafe · BLAKE3 log │  │
        │  └──────────────────────────┬─────────────────────────────┘  │
        │                             │ Bounded IPC + Shared Handles   │
        │  ┌──────────────────────────▼─────────────────────────────┐  │
        │  │ 3. rnova-desktop.exe (Active Console Session 1+)       │  │
        │  │    uiAccess="true" · DXGI Dup1/WGC · HLSL D3D11        │  │
        │  │    NVENC/AMF/oneVPL · WASAPI+Opus · SendInput/AltGr    │  │
        │  │    (Isolated Winlogon shim iff CAP_SECURE_DESKTOP)     │  │
        │  └────────────────────────────────────────────────────────┘  │
        └──────────────────────────────────────────────────────────────┘
               ▲                                           ▲
               └══════════ 2. Direct P2P WebRTC ═══════════┘
                   (UDP/ICE · IPv6 · UPnP/PCP · optional TURN)
```

---

## 2. Plane Separation

| Plane | Path | Protocol | Contents | VPS Visibility |
| :--- | :--- | :--- | :--- | :--- |
| **Signaling & Auth Plane** | Client ↔ VPS ↔ Host | `WSS` TLS 1.3 + Ephemeral X25519 Noise + ECDSA P-256 SIGMA | Routing envelope, encrypted SDP, encrypted trickle ICE, stapled CRL | Sees **only** opaque routing IDs, timing, and ciphertext |
| **Media Plane** | Client ↔ Host (P2P) | WebRTC SRTP (`str0m` + `dimpl` DTLS 1.2/1.3) | Pre-encoded H.264 / HEVC / AV1 video + Opus audio | **Zero** (unless optional TURN enabled; still E2EE) |
| **Real-Time Input Plane** | Client ↔ Host (P2P) | PR-SCTP DataChannel `"input-rt"` (`ordered: false, maxRetransmits: 0`) | Mouse deltas (up to 1000 Hz coalesced), gamepad axes/buttons | **Zero** |
| **Control & State Plane** | Client ↔ Host (P2P) | PR-SCTP DataChannel `"control"` (`ordered: true`) + optional Noise-derived AEAD | Post-DTLS HMAC confirm, keyboard scancodes/UTF-16, cursor shapes, preset switches, clipboard, file transfer | **Zero** |

---

## 3. Competitive Differentiation Matrix

| Project | License | Signaling / NAT Traversal | Clients & Host | Gaming + 4:4:4 Office + Virtual Display | Key Gap vs. RemoteNovaDesk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RustDesk** | AGPL-3.0 (+ proprietary Server Pro) | Self-hosted `hbbs`/`hbbr` | Win/Mac/Linux/Android/iOS; Web limited/Pro | Office/IT focus; lacks low-latency gaming HDR & 4:4:4 pipeline | AGPL blocks permissive commercial forks; web/fleet features paywalled |
| **Sunshine** | GPL-3.0 | None built-in (LAN / VPN) | Moonlight clients (no native browser) | Great gaming/HDR; external VDD scripts | GPL-3.0; no browser client; no untrusted-VPS P2P |
| **Apollo** | GPL-3.0 | None built-in | Moonlight / Artemis (no native browser) | Great gaming + SudoVDA virtual display | GPL-3.0; no browser WebRTC; no WAN P2P signaling |
| **Parsec** | Proprietary | Central SaaS only | Win/Mac/Linux/Android/Web | Excellent 4:4:4 & gaming (**4:4:4 paywalled**) | Closed-source; mandatory vendor cloud; subscription |
| **StarDesk** | Proprietary | Central SaaS | Win/Mac/Android/iOS | Markets 4K/144/HDR (**PRO tier**) | Closed-source SaaS; no self-hosting |
| **MeshCentral** | Apache-2.0 | Self-hosted Node.js | Browser-first IT/RMM | Admin/IT only (no 120–144 FPS / 4:4:4) | Not built for high-FPS gaming or color-accurate work |
| **Selkies** | MPL-2.0 | Self-hosted WS/WebRTC | Browser (Linux/Docker host only) | Containerized GPU streaming | Not a Windows host + native Android/Win P2P desktop |
| **RemoteNovaDesk** | **Apache-2.0** | **Zero-Trust Untrusted €4 VPS** | **Win Host → Win / Android / Web** | **Unpaywalled Gaming + 3-tier 4:4:4 + VFR** | **Unique permissive zero-trust multi-purpose stack** |

---

## 4. Planned Monorepo Layout (Populated Starting Phase 1)

```text
RemoteNovaDesk/
├── .github/                  # Issue/PR templates + clean-room & CI workflows
├── docs/
│   ├── PL-PODSUMOWANIE.md    # Polish executive summary
│   ├── ROADMAP.md            # Phased delivery plan
│   ├── architecture/         # Deep technical specifications
│   ├── security/             # Threat model & cryptographic design
│   ├── licensing/            # License matrix & codec patent policy
│   ├── adr/                  # Architecture Decision Records
│   └── rfcs/                 # Design proposals (RFC lifecycle)
├── crates/                   # (Phase 1+) Rust Cargo workspace
│   ├── rnova-proto/          # Canonical CBOR wire schemas, preset & control messages
│   ├── rnova-crypto/         # Noise (snow >= 0.10.2), ECDSA P-256, COSE_Sign1, CRL, SPAKE2+
│   ├── rnova-webrtc/         # str0m + dimpl + aws-lc-rs + portmapper/STUN/mDNS
│   ├── rnova-capture/        # DXGI DuplicateOutput1 primary + WGC fallback
│   ├── rnova-encode/         # D3D11 HLSL preprocessing + NVENC/AMF/oneVPL backends
│   ├── rnova-audio/          # WASAPI Loopback + Opus + Audio RED / LBRR
│   ├── rnova-input/          # SendInput, AltGr filter, cursor sync, GamepadBackend trait
│   └── rnova-core/           # Shared client session engine (Win + Android via jni)
├── apps/                     # (Phase 1+) Platform applications
│   ├── host-windows/         # rnova-broker (watchdog), rnova-net, rnova-desktop, rnova-probe
│   ├── client-desktop/       # winit + D3D11 Flip Model + egui (or Tauri v2 dashboard)
│   ├── client-web/           # Lightweight TS PWA (WebRTC + optional WebCodecs/WebGPU)
│   └── client-android/       # Kotlin + Jetpack Compose + SurfaceView + MediaCodec
├── server/
│   ├── signaling/            # (Phase 1+) rnova-signal (axum 0.8 + embedded STUN)
│   └── deploy/               # Ready-to-inspect Docker Compose, Caddyfile, coturn example
├── drivers/                  # (Phase 3+) External installer metadata ONLY (no GPL)
├── LICENSE                   # Exact Apache License 2.0
├── NOTICE                    # Attribution notice
├── THIRD_PARTY_NOTICES.md    # Dependency attribution inventory
├── CLEAN_ROOM.md             # Clean-room IP hygiene policy
├── SECURITY.md               # Vulnerability reporting & threat guarantees
├── CONTRIBUTING.md           # DCO & PR workflow
└── deny.toml                 # cargo-deny license & advisory policy
```

---

## 5. Deep-Dive Specifications

- [Security & Cryptography Threat Model](../security/threat-model.md)
- [Authentication (Google / Email / SMS OTP), E2EE Vault & Productivity Features](auth-and-features.md)
- [Video, Capture, Audio & Presets](video-audio-presets.md)
- [P2P Networking & €4/mo VPS Blueprint](networking-vps.md)
- [Clients, Input, Virtual Drivers & Signing](clients-input-signing.md)
- [License Matrix](../licensing/LICENSE_MATRIX.md) · [Codec Patents](../licensing/CODEC_PATENTS.md)
