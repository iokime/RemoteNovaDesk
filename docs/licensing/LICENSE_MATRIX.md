# RemoteNovaDesk — License Compatibility Matrix (Apache-2.0 Project)

**Project License:** `Apache-2.0` (permits modification, redistribution, and commercial/closed-source derivative works, with explicit §3 patent grant & defensive termination and §6 trademark reservation).

**Verdict Legend:**
- **SAFE** — Permissive; directly compatible with Apache-2.0 & commercial use.
- **CONDITIONAL** — Compatible *only* if documented isolation/notice rules are followed.
- **TRAP / AVOID** — High copyleft, EULA, or maintenance trap; keep out of core.
- **EXCLUDED** — Strong copyleft or disqualified; MUST NOT vendor, link, or bundle.

---

## 1. WebRTC & Networking

| Component | Exact License | Verdict | Compliance Notes & Traps |
| :--- | :--- | :---: | :--- |
| `str0m` (`algesten/str0m`) | `MIT OR Apache-2.0` | **SAFE** | Selected WebRTC core (Sans-I/O). |
| `dimpl` (`algesten/dimpl`) | `MIT OR Apache-2.0` | **SAFE** | Pure-Rust DTLS 1.2/1.3 stack for `str0m`. |
| `aws-lc-rs` | `ISC AND Apache-2.0` | **SAFE** | Hardware-accelerated AES-GCM/crypto backend. |
| `webrtc-rs` (`rtc` / `webrtc`) | `MIT OR Apache-2.0` | **SAFE** | Runner-up; individual crates (`rtc-stun`, `rtc-turn`) reused cleanly. |
| `portmapper`, `crab_nat`, `igd-next` | `MIT OR Apache-2.0` / `MIT` | **SAFE** | Host UPnP / NAT-PMP / PCP port mapping. |
| `axum`, `tokio`, `dashmap`, `tower_governor` | `MIT` / `MIT OR Apache-2.0` | **SAFE** | Signaling server stack. |
| `openidconnect`, `oauth2`, `reqwest` | `MIT OR Apache-2.0` | **SAFE** | Optional Google OIDC + PKCE backend exchange & HTTP webhooks. |
| `lettre` | `MIT` | **SAFE** | Optional SMTP Email OTP delivery. |
| `sqlx` (embedded SQLite WAL) | `MIT OR Apache-2.0` | **SAFE** | Optional `AUTH_MODE=accounts` storage (E2EE vaults only). |
| `snow` (`>= 0.10.2`) | `MIT OR Apache-2.0` | **SAFE** | Noise Protocol; `< 0.10.2` banned in `deny.toml` (`RUSTSEC-2026-0626`). |
| `coturn` | `BSD-3-Clause` | **SAFE** | Optional self-hosted TURN server. |
| `eturnal` | `Apache-2.0` | **SAFE** | Alternative self-hosted TURN server. |
| `libdatachannel` (`>= 0.18`) | `MPL-2.0` | **CONDITIONAL** | Not selected (lacks GCC/TWCC). Older builds were LGPL-2.1+; GnuTLS backend pulls LGPL-2.1+. |
| Google `libwebrtc` | `BSD-3-Clause` + `PATENTS` | **TRAP / AVOID** | `rtc_use_h264=true` pulls LGPL-2.1 FFmpeg; 30–70 MB bloat. |

## 2. Video, Audio & Codecs

| Component | Exact License | Verdict | Compliance Notes & Traps |
| :--- | :--- | :---: | :--- |
| `nv-codec-headers` (`ffnvcodec`) | `MIT` | **SAFE** | Use MIT headers ONLY and load `nvEncodeAPI64.dll` dynamically at runtime. **NEVER** copy NVIDIA proprietary SDK helper classes (`NvEncoder.h/.cpp`). |
| AMD AMF headers | `MIT` | **CONDITIONAL** | Load `amfrt64.dll` dynamically; exclude optional LGPL sub-components. |
| Intel oneVPL (`libvpl`) | `MIT` | **SAFE** | Dispatcher loading system Intel GPU runtime. |
| Windows Media Foundation | OS API (`windows-rs`: `MIT OR Apache-2.0`) | **SAFE** | Last-resort fallback only. |
| `libopus` (`audiopus`) | `BSD-3-Clause` (`ISC` bindings) | **SAFE** | Royalty-free RFC 6716 audio. |
| `speexdsp` resampler | `BSD-3-Clause` | **SAFE** | 48 kHz audio resampling. |
| `dav1d`, `SVT-AV1`, `rav1e` | `BSD-2/3-Clause` | **SAFE** | Optional royalty-free AV1 software fallback. |
| `OpenH264` (Cisco) | Source `BSD-2-Clause` / Binary License | **CONDITIONAL** | Cisco patent coverage applies **only** to unmodified official binaries downloaded by end-users from Cisco. Compiling from source voids it. |
| `FFmpeg` (`LGPL` / `GPL` / `nonfree`) | `LGPL-2.1+` / `GPL` / Unredistributable | **TRAP / AVOID** | Avoid in core (`x264`/`x265` = GPL; `libfdk-aac` = nonfree; LGPL requires dynamic relinkability). |

## 3. Windows Virtual Drivers (Separate Optional Installers — Never Vendored in Core)

| Component | Exact License | Verdict | Compliance Notes & Traps |
| :--- | :--- | :---: | :--- |
| `VirtualDrivers/Virtual-Display-Driver` | `MIT` + `MS-PL` | **CONDITIONAL** | Preserve MS-PL §3(D) on MS-PL-derived source; Windows repo only (not Linux VDD). |
| `SudoMaker/SudoVDA` | `MIT` / `CC0` + `MS-PL` | **CONDITIONAL** | Preserve MS-PL §3(D); must replace self-signed cert with SignPath/WHCP before distribution. |
| `VirtualDrivers/Virtual-Audio-Driver` | `MIT` + `MS-PL` | **CONDITIONAL** | SYSVAD KMDF driver; requires Microsoft Partner Center / WHCP signing. |
| `WinUHid` (`cgutman/WinUHid`) | `MIT` | **SAFE** | UMDF 2.0 + Microsoft VHF; primary long-term gamepad backend. |
| `ViGEmBus v1.22.0` | `BSD-3-Clause` | **SAFE** | Archived 2023, pre-signed (x64/ARM64); optional Day-1 external installer; observe Clause 3 non-endorsement. |
| `LuminalVGBus` | `BSD-3-Clause` | **SAFE (Deferred)** | KMDF signing cost without DualSense advantage over `WinUHid`. |
| `usbipd-win` | **`GPL-3.0-only`** | **EXCLUDED** | Strong copyleft. MUST NOT vendor, bundle, or link. |

> **MS-PL §3(D) Rule:** Any source code derived from Microsoft `Windows-driver-samples` (MS-PL) must remain licensed under MS-PL in source form — never relicense MS-PL files to Apache-2.0. Always isolate MS-PL drivers as separate optional repositories/installers.

## 4. UI, Tooling & Reference Competitors

| Component | Exact License | Verdict | Compliance Notes |
| :--- | :--- | :---: | :--- |
| `Tauri v2`, `wgpu`, `winit`, `egui` | `MIT OR Apache-2.0` | **SAFE** | Native OS WebView / GPU rendering. |
| `xterm.js` | `MIT` | **SAFE** | Optional Web/Desktop remote terminal frontend over `ConPTY`. |
| `jni` (`jni-rs`) | `MIT OR Apache-2.0` | **SAFE** | Preferred Android Rust bridge. |
| `UniFFI` (`mozilla/uniffi-rs`) | `MPL-2.0` | **CONDITIONAL** | File-level weak copyleft; isolate generated files if adopted via ADR. |
| `Flutter` | `BSD-3-Clause` | **SAFE** | Compatible, though not selected (extra compositor latency at 120–144 Hz). |
| `Slint` | `GPLv3` / Royalty-Free (branding) / Commercial | **EXCLUDED** | Disqualified for pure Apache-2.0 branding-free distribution. |
| `RustDesk` / `HopToDesk` / `Deskreen` | **`AGPL-3.0`** | **EXCLUDED** | Strong network copyleft; zero code reuse. |
| `Sunshine` / `Apollo` / `Aspia` | **`GPL-3.0`** | **EXCLUDED** | Strong copyleft; zero code reuse. |
