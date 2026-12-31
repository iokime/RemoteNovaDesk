# Third-Party Notices

This file tracks third-party open-source components **planned or integrated** into RemoteNovaDesk. During Phase 0 (Architecture & RFC Phase), no third-party source code or binaries are vendored in this repository. As crates, packages, and optional drivers are added in Phases 1–4, this file will be updated with exact versions, copyright notices, and verbatim license texts as required.

For the full compatibility audit and exclusion list, see [docs/licensing/LICENSE_MATRIX.md](docs/licensing/LICENSE_MATRIX.md).

---

## Core Rust / Networking / Crypto (Planned)

| Component | Upstream | License | Notes |
| :--- | :--- | :--- | :--- |
| `str0m` | `algesten/str0m` | `MIT OR Apache-2.0` | Sans-I/O WebRTC core |
| `dimpl` | `algesten/dimpl` | `MIT OR Apache-2.0` | DTLS 1.2/1.3 stack |
| `aws-lc-rs` | `aws/aws-lc-rs` | `ISC AND Apache-2.0` | Cryptographic backend |
| `snow` | `mcginty/snow` | `MIT OR Apache-2.0` | Pin `>= 0.10.2` (`RUSTSEC-2026-0626`) |
| `p256`, `ecdsa`, `sha2`, `hkdf`, `argon2`, `aes-gcm`, `chacha20poly1305` | `RustCrypto` | `MIT OR Apache-2.0` | Audited RustCrypto primitives |
| `x25519-dalek`, `ed25519-dalek` | `dalek-cryptography` | `MIT OR Apache-2.0` / `BSD-3-Clause` | Ephemeral DH & optional utilities |
| `blake3` | `BLAKE3-team/BLAKE3` | `CC0-1.0 OR Apache-2.0` | Audit log hash chaining |
| `coset`, `ciborium` | `google/coset`, `enarx/ciborium` | `Apache-2.0` | Canonical CBOR / `COSE_Sign1` certs |
| `zeroize`, `subtle` | `RustCrypto`, `dalek-cryptography` | `MIT OR Apache-2.0` / `BSD-3-Clause` | Secret zeroization & constant-time compare |
| `portmapper`, `igd-next`, `crab_nat` | `n0-computer`, `dariusc93` | `MIT OR Apache-2.0` / `MIT` | UPnP / NAT-PMP / PCP host port mapping |
| `rtc-stun`, `rtc-turn`, `stun-rs` | `webrtc-rs`, `sajjkure` | `MIT OR Apache-2.0` | Modular STUN/TURN helpers |
| `if-addrs`, `mdns-sd` | OSS crates | `MIT OR Apache-2.0` | LAN interface discovery & `.local` mDNS |
| `axum`, `tokio`, `dashmap`, `tower_governor`, `mimalloc` | Tokio / OSS | `MIT` / `MIT OR Apache-2.0` | VPS signaling server |
| `openidconnect`, `oauth2`, `reqwest`, `sqlx` | OSS | `MIT OR Apache-2.0` | Optional `AUTH_MODE=accounts` (Google OIDC + SQLite WAL + webhooks) |
| `lettre` | `lettre/lettre` | `MIT` | Optional SMTP Email OTP delivery |
| `windows` / `windows-sys` | `microsoft/windows-rs` | `MIT OR Apache-2.0` | Official Windows API projections |
| `winit`, `wgpu`, `egui`, `tauri` | OSS | `MIT OR Apache-2.0` | Desktop client UI & rendering |
| `xterm.js` | `xtermjs/xterm.js` | `MIT` | Optional remote terminal frontend (`ConPTY`) |
| `jni` | `jni-rs/jni-rs` | `MIT OR Apache-2.0` | Android native bridge (preferred over MPL-2.0) |

## Video, Audio & Codec APIs (Planned — Hardware APIs + Royalty-Free Primary)

| Component | Upstream | License | Compliance Rule |
| :--- | :--- | :--- | :--- |
| `nv-codec-headers` (`ffnvcodec`) | `FFmpeg/nv-codec-headers` | `MIT` | Headers ONLY; dynamically load `nvEncodeAPI64.dll`. **NEVER** vendor proprietary NVIDIA SDK helpers. |
| AMD AMF headers | `GPUOpen-LibrariesAndSDKs/AMF` | `MIT` | Headers ONLY; dynamically load `amfrt64.dll`. Exclude optional LGPL sub-components. |
| Intel oneVPL (`libvpl`) | `intel/libvpl` | `MIT` | Permissive dispatcher loading system Intel GPU runtime. |
| `libopus` (`audiopus`) | `xiph/opus` | `BSD-3-Clause` (`ISC` bindings) | Royalty-free RFC 6716 real-time audio. |
| `speexdsp` resampler | `xiph/speexdsp` | `BSD-3-Clause` | 48 kHz audio resampling. |
| `dav1d` (optional SW fallback) | `videolan/dav1d` | `BSD-2-Clause` | Royalty-free AV1 software decode fallback. |

## Optional External Windows Drivers (Separate Installers — NOT Vendored in Core)

| Component | Upstream | License | Compliance Rule |
| :--- | :--- | :--- | :--- |
| `Virtual-Display-Driver` | `VirtualDrivers/Virtual-Display-Driver` | `MIT` + `MS-PL` | Windows IddCx UMDF 2.x; preserve MS-PL §3(D) on any MS-PL-derived source. |
| `SudoVDA` | `SudoMaker/SudoVDA` | `MIT` / `CC0` + `MS-PL` | Windows IddCx UMDF 2.x; must be properly signed (no self-signed Root CA injection). |
| `Virtual-Audio-Driver` | `VirtualDrivers/Virtual-Audio-Driver` | `MIT` + `MS-PL` | SYSVAD-based KMDF; requires Microsoft Partner Center/WHQL signing. |
| `WinUHid` | `cgutman/WinUHid` | `MIT` | UMDF 2.0 + Microsoft VHF virtual HID / DualSense. |
| `ViGEmBus v1.22.0` (archived, pre-signed) | `nefarius/ViGEmBus` | `BSD-3-Clause` | Optional Day-1 external installer; observe Clause 3 non-endorsement. |

## Web, Android & Infrastructure (Planned)

| Component | Upstream | License | Notes |
| :--- | :--- | :--- | :--- |
| `@noble/curves`, `@noble/ciphers`, `@noble/hashes` | `paulmillr` | `MIT` | Cure53-audited JS ephemeral crypto |
| `AndroidKeyStore`, Jetpack Compose, `androidx.biometric` | Google / AOSP | `Apache-2.0` | Hardware StrongBox/TEE P-256 identity |
| `Tink` (`tink-android`, optional) | `tink-crypto/tink-java` | `Apache-2.0` | Envelope / AEAD crypto |
| `caddy` (`caddy:2-alpine`) | `caddyserver/caddy` | `Apache-2.0` | Auto-TLS 1.3 reverse proxy |
| `coturn` (optional TURN profile) | `coturn/coturn` | `BSD-3-Clause` | Self-hosted TURN relay |
| `eturnal` (alt TURN option) | `processone/eturnal` | `Apache-2.0` | Self-hosted TURN relay |

## Weak-Copyleft Isolation Boundary (Only If Adopted)

- **`uniffi` (`mozilla/uniffi-rs`, `MPL-2.0`)** — If ever used instead of `jni` (`MIT OR Apache-2.0`), generated binding files must remain isolated in build-time output directories and MPL-2.0 source availability notices preserved.
- **`libdatachannel` (`MPL-2.0`)** — Not selected (we selected `str0m`). If ever reconsidered, must pin `>= 0.18` with OpenSSL 3.x / MbedTLS (never GnuTLS).

## Explicitly Excluded (Strong Copyleft / Disqualified)

`usbipd-win` (`GPL-3.0`), `RustDesk` (`AGPL-3.0`), `Sunshine`/`Apollo` (`GPL-3.0`), `Aspia` (`GPL-3.0`), GPL `FFmpeg` / `x264` / `x265`, and `Slint` (`GPLv3` / branding-encumbered) are **NOT** included in or linked with RemoteNovaDesk.
