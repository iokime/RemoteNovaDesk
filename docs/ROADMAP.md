# RemoteNovaDesk — Project Roadmap

> **Current Stage:** **`v1.1.0` Release** — Windows Hardware Media Foundation H.264 encoding (AMD/NVIDIA/Intel MFT + OpenH264 fallback), multi-monitor DXGI + Secure Desktop auto-recovery, pure-Rust RFC 5766 BYO-TURN client + Two-STUN diagnostics, full native Android `librnova_core.so` ARM64 JNI streaming into `MediaCodec KEY_LOW_LATENCY=1`, full end-to-end Web PWA Noise+SIGMA + WebRTC, complete desktop scancodes/mouse drag/persistent `config.json`, and optional `RemoteNovaDeskHost` Windows background service.

---

## Phase 0 — Architecture, Security & Clean-Room Foundation (Complete)
- [x] Five-track engineering research (Security/Crypto, Video/Audio/Presets, P2P/VPS, Clients/Input/Signing, Licensing/Governance)
- [x] Uniform **Apache-2.0** licensing & strict clean-room policy
- [x] Reconciled ADRs (0001–0006), RFC template, `deny.toml`, and GitHub Actions clean-room guard
- [x] €4/mo VPS deployment blueprint (`server/deploy/`)

---

## Phase 1 — E2EE P2P Core & MVP (`Windows Host ↔ Web PWA & Desktop Client`)
- [x] Rust Cargo workspace (`rnova-proto`, `rnova-crypto`, `rnova-webrtc`, `rnova-signal`, `rnova-capture`, `rnova-encode`, `rnova-audio`, `rnova-input`, `rnova-core`, `rnova-host`, `rnova-client`)
- [x] `rnova-signal` (`axum 0.8` + in-memory `DashMap` + embedded RFC 8489 async UDP STUN + 1 MiB body limit + `Dockerfile`)
- [x] 3-message ephemeral X25519 Noise (`snow 0.10.3`) + ECDSA P-256 SIGMA handshake + strict BUNDLE-safe pinned SHA-256 DTLS + post-DTLS DataChannel HMAC confirm (verified over live localhost UDP `str0m` P2P)
- [x] Windows capture/input primitives: DXGI adapter/output enumeration, HLSL `BGRA->NV12` shader, dynamic NVENC/AMF/oneVPL probes, `SendInput` + Polish `AltGr` synthetic `VK_LCONTROL` suppression
- [x] Sandboxed startup GPU probe (`rnova-probe`) verified live on hybrid AMD Radeon 780M + NVIDIA RTX 4090 + TPM 2.0 laptop
- [x] Independently hosted TypeScript Web PWA (`apps/client-web`, WebCrypto non-extractable P-256, WebAuthn PRF, `webrtcClient.ts`, `jitterBufferTarget=0`, Split-Chroma WGSL shader, Pointer/Keyboard Lock, strict `_headers` CSP/COOP/COEP)
- [ ] Field NAT traversal matrix testing across residential IPv4/IPv6 + LTE/5G CGNAT networks (plus UPnP/NAT-PMP/PCP `portmapper` daemon)

---

## Phase 2 — Gaming/Office Presets, Auth Vault, Security Hardening & Fleet PKI
- [x] Open community `quirks.toml` engine + 3-tier 4:4:4 negotiation (`resolve_encode_plan`) + Smart 3-state VFR pacer
- [x] All 5 live presets (**G1, G2, G3 HDR10, O1 4:4:4, O2 Low-BW**) + live override sliders
- [x] Opus SDP generator & RFC 2198 Audio RED packetizer/depacketizer (`10ms RESTRICTED_LOWDELAY + RED` vs `20ms AUDIO + LBRR + DTX`)
- [x] **Windows CNG TPM 2.0** hardware signer (`MS_PLATFORM_CRYPTO_PROVIDER` w/ Software KSP fallback), **BLAKE3** hash-chained `AuditLog`, **Wake-on-LAN** (`--wol`), zero-telemetry diagnostic export (`--export-diag`), and `rnova-net --serve` P2P loop
- [x] **Hybrid Fleet PKI**: `COSE_Sign1` Owner Root Key certs, browser cap/TTL enforcement, monotonic CRL anti-rollback, QR/assist pairing w/ 3-attempt lockout
- [x] **Two-Plane Account Auth (`AUTH_MODE=accounts`)**: embedded SQLite WAL (`rusqlite`), **Google OIDC + PKCE** server exchange, **Email OTP**, opt-in **SMS OTP** webhook, **Zero-Knowledge E2EE Cloud Key Vault** (`Argon2id` + `AES-256-GCM`)
- [x] **Remote Assist** one-time guest code generation (`rnova-broker --assist`)
- [ ] Full Windows `AppContainer` / `uiAccess` service installer, Session 0 named-pipe IPC between `rnova-broker`↔`rnova-net`↔`rnova-desktop`, and live DXGI→NVENC/AMF/oneVPL frame pump
- [x] Live SMTP (`lettre`) transport wiring for production Email OTP delivery

---

## Phase 3 — Android Client, Native Render, Virtual Display & $0 Signing
- [x] Native Android client shell (`apps/client-android`, Kotlin + Jetpack Compose + StrongBox/TEE P-256 `KeystoreIdentity` + `MediaCodec KEY_LOW_LATENCY=1` `VideoSurfacePlayer` + wire-identical `WireProtocol` + JUnit tests + CI Gradle build)
- [x] Unified single-file desktop app (`apps/client-desktop`, `RemoteNovaDesk.exe`, `eframe`/`wgpu`/`egui` — MIT OR Apache-2.0) with internal **Client / Host / Client + Host** selector and `--host-headless` mode
- [x] Android `jni` Rust bridge (`rnova-core`, optional `android-jni` feature) for live session transport
- [ ] Desktop D3D11 Flip Model `ALLOW_TEARING` Independent Flip video presenter
- [ ] Opt-in Virtual Display (`Virtual-Display-Driver` / `SudoVDA`), signed auto-updater, **SignPath.io Free OSS Plan**, and **Microsoft Store (MSIX)** release

---

## Phase 4 — Port Mapping, Gamepads, Productivity, Security Audit & v1.0
- [x] Deny-by-default `PortMapAllowlist` SSRF guard + path-traversal sanitizer (`sanitize_relative_path`)
- [x] Live TCP Port Mapping tunnel worker (`CAP_PORT_MAP` deny-by-default allowlist)
- [ ] `GamepadBackend` trait (`ViGEmBus` external installer / **`WinUHid`** MIT DualSense + virtual mouse)
- [x] Clipboard sync and chunked **BLAKE3** Drag-and-Drop file transfer (`ConPTY` remote terminal and Remote Assist vector annotations remain future work)
- [ ] Independent cryptographic/protocol review & fuzzing (`rnova-proto`, SDP parser, Noise/SIGMA state machine)
- [ ] Stable **`v1.0.0`** release
