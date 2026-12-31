# RemoteNovaDesk — Project Roadmap

> **Current Stage:** Phase 0 Complete (Research, Threat Model, Architecture, ADRs, Licensing & Clean-Room Repo Bootstrap).

---

## Phase 0 — Architecture, Security & Clean-Room Foundation (Complete)
- [x] Five-track engineering research (Security/Crypto, Video/Audio/Presets, P2P/VPS, Clients/Input/Signing, Licensing/Governance)
- [x] Uniform **Apache-2.0** licensing & strict clean-room policy
- [x] Reconciled ADRs (0001–0005), RFC template, `deny.toml`, and GitHub Actions clean-room guard
- [x] €4/mo VPS deployment blueprint (`server/deploy/`)

---

## Phase 1 — E2EE P2P MVP (`Windows Host ↔ Web PWA & Basic Windows Client`)
- [ ] Initialize Rust Cargo workspace (`rnova-proto`, `rnova-crypto`, `rnova-webrtc`, `rnova-signal`, `rnova-capture`, `rnova-encode`, `rnova-input`)
- [ ] Implement `rnova-signal` (`axum 0.8` + in-memory `DashMap` + rate limiting + embedded RFC 8489 STUN) and publish GHCR container image
- [ ] Implement 3-message ephemeral X25519 Noise (`snow >= 0.10.2`) + ECDSA P-256 SIGMA handshake + pinned SHA-256 DTLS + post-DTLS DataChannel HMAC confirm
- [ ] Host proof-of-concept: DXGI `DuplicateOutput1` → D3D11 NV12 shader → direct NVENC (MIT `nv-codec-headers`) → `str0m` + `SendInput` (with Polish `AltGr` filter)
- [ ] Sandboxed startup GPU probe (`rnova-probe.exe`) preventing driver crashes in main host process
- [ ] Minimal independently hosted TypeScript Web PWA (`<video>` with `playout-delay=(0,0)` + `jitterBufferTarget=0`, Ephemeral Kiosk Mode, Pointer Lock, Keyboard Lock)
- [ ] Verify P2P hole-punching (IPv6 + `portmapper` UPnP/NAT-PMP/PCP + Two-STUN NAT diagnostics) across real home/mobile networks

---

## Phase 2 — Gaming 120–144 FPS / HDR, Office 4:4:4 / VFR, Auth Vault & Fleet PKI
- [ ] Add AMD AMF (MIT) and Intel oneVPL (MIT) hardware encoders + WGC fallback + open community `quirks.toml` profiles
- [ ] Implement all 5 live presets (**G1, G2, G3 HDR10, O1 4:4:4, O2 Low-BW**) + zero-teardown bitrate/FPS/resolution sliders
- [ ] Implement 3-tier 4:4:4 ladder (Native HEVC 4:4:4 → Universal Split-Chroma 4:2:0 + WebGPU/D3D11 shader → 10-bit 4:2:0) and Smart 3-state VFR pacing
- [ ] Implement WASAPI Loopback (silence-quirk fix) → Opus (`10ms RESTRICTED_LOWDELAY + Audio RED` for gaming; `20ms AUDIO + LBRR + DTX` for office)
- [ ] Complete **3-process Windows privilege separation** (`rnova-net` AppContainer / `rnova-broker` Session 0 `SYSTEM` + TPM 2.0 CNG + exponential-backoff watchdog + BLAKE3 audit log / `rnova-desktop` `uiAccess="true"` + Winlogon shim) + opt-in sanitized diagnostic `.zip` export
- [ ] Implement **Hybrid Fleet PKI**: SPAKE2+ QR enrollment + Owner Root Key `COSE_Sign1` certs + monotonic client-stapled CRLs + WebAuthn PRF browser vault
- [ ] Implement **Two-Plane Account Auth (`AUTH_MODE=accounts`)**: SQLite WAL, **Google OIDC + PKCE** backend exchange, **Email OTP** (`lettre` SMTP), opt-in **SMS OTP** webhook, and **Zero-Knowledge E2EE Cloud Key Vault** (`Argon2id` + `AES-256-GCM`)
- [ ] Implement **Remote Assist** (one-time 8-char code/QR guest access, local Host `View Only` vs `Full Control` consent + floating kill switch)
- [ ] Optional Stage-2 BYO-TURN / `coturn` emergency relay mode

---

## Phase 3 — Android Client, Virtual Display, WOL, Updater & $0 Signing
- [ ] Native Android client (`Kotlin` + Jetpack Compose + `jni` + `SurfaceView` + Async `MediaCodec` `KEY_LOW_LATENCY=1` + StrongBox/TEE P-256 + Touch-to-Mouse)
- [ ] Native Windows client polish (`winit` + D3D11 Flip Model `ALLOW_TEARING` Independent Flip + `egui` HUD / optional Tauri v2 dashboard)
- [ ] Optional Chromium Desktop WebCodecs + WebGPU low-latency mode
- [ ] Opt-in Virtual Display (`Virtual-Display-Driver` / SignPath-signed `SudoVDA` dynamic fork) + CCD Session 0 crash failsafe + **Enhanced Privacy Screen** (IME candidate popup hiding + cursor guard)
- [ ] **Wake-on-LAN (WOL)** via online LAN peer (`CAP_POWER_WAKE`, MAC stored in E2EE device metadata)
- [ ] **Signed Auto-Updater** (`stable`/`beta` channels, SHA-256 + detached project signature + Authenticode check)
- [ ] Enroll in **SignPath.io Free OSS Plan** + publish Windows Client on **Microsoft Store (MSIX)** + automated Defender false-positive submission

---

## Phase 4 — Port Mapping, Gamepads, Productivity, Security Audit & v1.0
- [ ] **Port Mapping** (TCP/UDP tunneling over WebRTC DataChannel with `CAP_PORT_MAP` + host allowlist; enables clean external `usbipd-win` TCP:3240 tunneling without bundling GPL code)
- [ ] `GamepadBackend` trait: optional Day-1 `ViGEmBus v1.22.0` external installer + primary **`WinUHid`** (MIT, UMDF 2.0 + VHF DualSense triggers/gyro + virtual mouse)
- [ ] Versioned clipboard sync (text/PNG images), Drag-and-Drop chunked **BLAKE3** file transfer (path-traversal protection), remote power actions (`Lock`/`Sleep`/`Reboot`/`Shutdown`/`Task Manager`), idle timeout
- [ ] Remote terminal (`ConPTY` + `xterm.js` `MIT`) and optional Remote Assist screen annotations (vector draw overlay)
- [ ] Independent cryptographic/protocol review & fuzzing (`rnova-proto`, SDP parser, Noise/SIGMA state machine)
- [ ] Optional fiscal host / sponsorship funding for EV cert & Microsoft HLK/WHCP driver signing (x64 + ARM64)
- [ ] Stable **`v1.0.0`** release
