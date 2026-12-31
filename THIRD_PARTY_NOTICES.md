# Third-Party Notices

This file tracks third-party open-source components integrated into **RemoteNovaDesk** (`v0.1.0`) or planned as optional external installers. All bundled dependencies are verified by `cargo-deny` (`deny.toml`) and allow commercial modification and redistribution under **Apache-2.0**.

For the full compatibility audit and exclusion list, see [docs/licensing/LICENSE_MATRIX.md](docs/licensing/LICENSE_MATRIX.md).

---

## Core Rust Workspace Dependencies (Integrated in `Cargo.lock`)

| Component | Version / Source | License | Notes |
| :--- | :--- | :--- | :--- |
| `str0m` / `dimpl` / `str0m-rust-crypto` | `0.26` / `0.9` / `0.7` | `MIT OR Apache-2.0` | Sans-I/O WebRTC, DTLS 1.2/1.3, pure-Rust crypto backend |
| `aws-lc-rs` / `aws-lc-sys` / `ring` | transitive via `rustls` / `str0m` | `ISC AND (Apache-2.0 OR ISC)` | TLS/DTLS cryptographic backends |
| `snow` | `0.10.3` (pinned `>= 0.10.2`) | `MIT OR Apache-2.0` | Noise protocol (`RUSTSEC-2026-0626` patched) |
| `p256`, `ecdsa`, `sha2`, `sha1`, `hmac`, `hkdf`, `argon2`, `aes-gcm`, `chacha20poly1305` | `RustCrypto` | `MIT OR Apache-2.0` | Audited RustCrypto primitives |
| `blake3` | `1.8` | `CC0-1.0 OR Apache-2.0` | Audit log hash chaining & routing IDs |
| `coset`, `ciborium` | `0.4` / `0.2` | `Apache-2.0` | Canonical CBOR / `COSE_Sign1` certs |
| `zeroize`, `subtle` | `1.8` / `2.6` | `MIT OR Apache-2.0` / `BSD-3-Clause` | Secret zeroization & constant-time compare |
| `axum`, `tokio`, `tokio-tungstenite`, `dashmap`, `tower-http`, `reqwest` | `0.8` / `1.x` / `0.26` / `6.x` / `0.6` / `0.12` | `MIT` / `MIT OR Apache-2.0` | Signaling server, WS relay, HTTP OIDC exchange |
| `rusqlite` (`bundled`) | `0.33` | `MIT` | Optional `AUTH_MODE=accounts` embedded SQLite WAL |
| `if-addrs`, `libloading`, `toml`, `regex`, `chrono`, `uuid`, `hex`, `base64` | crates.io | `MIT OR Apache-2.0` / `MIT OR BSD-3-Clause` | Networking, runtime DLL probing, `quirks.toml` |
| `windows` | `0.61` (`microsoft/windows-rs`) | `MIT OR Apache-2.0` | Official Windows CNG TPM 2.0, DXGI, `SendInput` APIs |
| `eframe`, `egui`, `egui-wgpu`, `wgpu`, `winit` | `0.31` / `24.x` / `0.30` | `MIT OR Apache-2.0` | Native cross-platform desktop host & client UI |
| `openh264` / `openh264-sys2` | `0.9.10` | `BSD-2-Clause` | Royalty-free H.264 encode/decode (Cisco OpenH264) |
| `opus-pure` | `0.2.7` | `BSD-3-Clause` | 100% pure-Rust RFC 6716 Opus encode/decode |
| `lettre` | `0.11` | `MIT` | Async SMTP Email OTP delivery (`rustls`) |
| `quoted_printable` | transitive via `lettre` | `0BSD` | Zero-Clause BSD email encoding |
| `arboard` | `3.x` | `MIT OR Apache-2.0` | Cross-platform clipboard synchronization |
| `jni` (optional `android-jni`) | `0.22` | `MIT OR Apache-2.0` | Native Android `rnova-core` bridge |
| `clipboard-win`, `error-code` | transitive via `arboard`/`eframe` | `BSL-1.0` | Permissive Boost Software License 1.0 |
| `webpki-roots` | transitive via `reqwest`/`rustls` | `CDLA-Permissive-2.0` | Permissive Mozilla CA root bundle |
| `epaint_default_fonts` | transitive via `eframe` | `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | Font-only exception explicitly scoped in `deny.toml` |

## Web PWA Dependencies (`apps/client-web/package-lock.json`)

| Component | License | Notes |
| :--- | :--- | :--- |
| `typescript` | `Apache-2.0` | Type checking (`tsc --noEmit`) |
| `vite` | `MIT` | Static bundler (served from independent origin) |
| `vitest` | `MIT` | Unit test runner |

## Android Client Dependencies (`apps/client-android`)

| Component | License | Notes |
| :--- | :--- | :--- |
| `AndroidKeyStore`, Jetpack Compose BOM (`2025.04.01`), `androidx.biometric`, `androidx.browser` | `Apache-2.0` | Hardware StrongBox/TEE P-256 identity & Compose UI |
| `junit:junit:4.13.2` | `EPL-1.0` (test-only) | JVM unit tests only; never bundled in release APK |

## Hardware Video APIs (Dynamically Loaded — Zero Bundled Proprietary SDK Code)

- **NVIDIA NVENC:** Dynamically probes `nvEncodeAPI64.dll` via `libloading` (`NvEncodeAPIGetMaxSupportedVersion`). **Zero proprietary NVIDIA SDK files** are vendored.
- **AMD AMF:** Dynamically probes `amfrt64.dll` via `libloading` (`AMFQueryVersion`).
- **Intel oneVPL:** Dynamically probes `libvpl.dll` / `vpl.dll` / `libmfx64-gen.dll`.

## Optional External Windows Drivers (Separate Installers — NOT Vendored)

| Component | Upstream | License | Compliance Rule |
| :--- | :--- | :--- | :--- |
| `Virtual-Display-Driver` | `VirtualDrivers/Virtual-Display-Driver` | `MIT` + `MS-PL` | Windows IddCx UMDF 2.x; preserve MS-PL §3(D) on any MS-PL-derived source. |
| `SudoVDA` | `SudoMaker/SudoVDA` | `MIT` / `CC0` + `MS-PL` | Windows IddCx UMDF 2.x; must be properly signed (no self-signed Root CA injection). |
| `Virtual-Audio-Driver` | `VirtualDrivers/Virtual-Audio-Driver` | `MIT` + `MS-PL` | SYSVAD-based KMDF; requires WHQL signing. |
| `WinUHid` | `cgutman/WinUHid` | `MIT` | UMDF 2.0 + Microsoft VHF virtual HID / DualSense. |
| `ViGEmBus v1.22.0` (archived, pre-signed) | `nefarius/ViGEmBus` | `BSD-3-Clause` | Optional external installer; observe Clause 3 non-endorsement. |

## Infrastructure (Self-Host Blueprint)

| Component | Upstream | License | Notes |
| :--- | :--- | :--- | :--- |
| `caddy` (`caddy:2-alpine`) | `caddyserver/caddy` | `Apache-2.0` | Auto-TLS 1.3 reverse proxy |
| `coturn` (optional `--profile turn`) | `coturn/coturn` | `BSD-3-Clause` | Optional emergency TURN relay |

## Explicitly Excluded (Strong Copyleft / Disqualified)

`usbipd-win` (`GPL-3.0`), `RustDesk` (`AGPL-3.0`), `Sunshine`/`Apollo` (`GPL-3.0`), `Aspia` (`GPL-3.0`), GPL `FFmpeg` / `x264` / `x265`, and `Slint` (`GPLv3` / branding-encumbered) are **NOT** included in or linked with RemoteNovaDesk.
