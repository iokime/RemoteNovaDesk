# RemoteNovaDesk — Clients, Input, Virtual Drivers & Signing Playbook

> **Architecture Verdict:** **Shared Rust Core (`rnova-core`) + Thin Native Platform Shells** beats Flutter for 120–144 Hz zero-copy remote desktop latency (+1–2 fewer compositor frames and far less FFI plugin friction).

---

## 1. Cross-Platform Client Architecture

| Platform | Stack | Rendering Path (Zero-Copy) | Latency Advantage |
| :--- | :--- | :--- | :--- |
| **Windows Client** | Option 1 (minimal): `winit` + `D3D11` + `egui` (~10–15 MB binary).<br>Option 2 (rich launcher): Tauri v2 dashboard spawning a **separate native Win32 borderless D3D11 stream `HWND`** + `egui` HUD. | `DXGI_SWAP_EFFECT_FLIP_DISCARD` + `ALLOW_TEARING` + `FRAME_LATENCY_WAITABLE_OBJECT` → **Independent Flip / MPO direct scanout** | Bypasses DWM composition; sub-8.33 ms budget. *(Note: **Slint** is disqualified due to GPLv3 / mandatory branding.)* |
| **Android Client** | Kotlin + Jetpack Compose + **`jni` (`MIT OR Apache-2.0`)** (or isolated build-time `uniffi` `MPL-2.0`) | Rust passes *compressed* access units → Async `MediaCodec` (`KEY_LOW_LATENCY=1`) → **`SurfaceView`** (HWComposer overlay) + `Surface.setFrameRate(120f)` | Avoids Flutter Texture/Hybrid Composition jank; Kotlin keeps `AndroidKeyStore` P-256 signing inside StrongBox. |
| **Web PWA Client** | Lightweight TypeScript (~150–400 KB), zero runtime third-party deps | Standard WebRTC `<video>` (`playout-delay=(0,0)`, `jitterBufferTarget=0`) + optional Chromium `RTCRtpScriptTransform` → WebCodecs `VideoDecoder` → WebGPU `importExternalTexture` | Hosted on **independent immutable static host** (never on signaling VPS). |

---

## 2. Windows Host Input Injection & Polish / International `AltGr`

### 2.1 Mouse (`SendInput`)
- Worker MUST declare `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`.
- **Office / Absolute Mode:** `MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` normalized `[0..65535]` over `SM_XVIRTUALSCREEN..SM_CXVIRTUALSCREEN`.
- **Gaming / Relative Mode (3D/FPS):** Raw integer deltas (`MOUSEEVENTF_MOVE` only).
  - Provide opt-in toggle to snapshot & disable Windows **Enhance Pointer Precision (EPP)** during gaming sessions (restored on disconnect).
  - **Headless `WM_INPUT` Bug Mitigation:** Without a physical mouse, Raw Input can stall; mitigate via optional WinUHid virtual mouse or wake-up micro-move tick.
  - Coalesce 1000 Hz mouse updates into 1–2 ms batches preserving exact accumulated delta sum.

### 2.2 Keyboard & Polish / European `AltGr` Handling
On Polish (Programmers) and European layouts, pressing physical Right Alt (`0xE0 0x38`) causes Windows to emit `VK_RMENU` **plus a synthetic fake `VK_LCONTROL`**. Naive forwarding leaves `Left Ctrl` stuck and breaks `ą ć ę ł ń ó ś ź ż` and dead keys.

**Dual-Mode Input Engine:**
1. **Physical Scancode Mode (Default for Gaming & Desktop clients):**
   - Transmit OS-independent USB HID / PS/2 Set 1 scancodes (matching W3C `KeyboardEvent.code`).
   - Inject with `wVk = 0`, `wScan`, `KEYEVENTF_SCANCODE | (extended ? KEYEVENTF_EXTENDEDKEY : 0)`.
   - **Windows Client `AltGr` Filter:** Detect and suppress the synthetic `VK_LCONTROL` sharing the exact timestamp immediately preceding `VK_RMENU` (`EXTENDED`).
   - Track all pressed keys and emit synthetic `KEYUP` events on disconnect/focus loss (zero stuck modifiers).
2. **Unicode Text Mode (Auto for Android IME / mismatched layouts in Office mode):**
   - Inject UTF-16 code units with `KEYEVENTF_UNICODE` (handling surrogate pairs atomically in one `SendInput` call).

### 2.3 Hardware Cursor Sync
Use DXGI `LastMouseUpdateTime` + `GetFramePointerShape()` (`MONOCHROME`, `COLOR`, `MASKED_COLOR`), hashing and caching bitmaps over `"control"` DataChannel so Office mode renders cursors natively at 0 ms lag while Gaming mode hides/locks the local cursor.

---

## 3. Session 0, UAC & Secure Desktop (`Winlogon`)

- **`rnova-broker.exe` (`LocalSystem`, Session 0):** Monitors `SERVICE_CONTROL_SESSIONCHANGE` + `WTSGetActiveConsoleSessionId()`.
- **Normal Desktop:** Spawns `rnova-desktop.exe` using `WTSQueryUserToken()` + `CreateProcessAsUserW` (Authenticode-signed **`uiAccess="true"`** in `Program Files` to cross UIPI safely without running full capture/encode as `SYSTEM`).
- **Secure Desktop (UAC / Lock Screen):** When `CAP_SECURE_DESKTOP` is authorized and desktop switches to `WinSta0\Winlogon`, Broker spawns a minimal isolated `SYSTEM` shim (windowless input/capture threads — **no HWNDs/hooks** so `SetThreadDesktop` never hits `ERROR_BUSY`) calling `OpenInputDesktop(0, FALSE, MAXIMUM_ALLOWED)` + `SetThreadDesktop()`, re-initializing `IDXGIOutputDuplication`.
- **`Ctrl+Alt+Del` (SAS):** Broker invokes `SendSAS(FALSE)` (`sas.dll`), requiring installer registry policy `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration = 1` (or `3`).

---

## 4. Virtual Displays & Gamepads (Modular, Optional, Permissive)

### 4.1 Virtual Display Drivers (Headless / 2nd Screen / Privacy Blackout)
- **`SudoMaker/SudoVDA`** (MIT/CC0 over MS-PL `IddCx`) vs **`VirtualDrivers/Virtual-Display-Driver`** (MIT over MS-PL `IddCx`):
  - **SudoVDA** offers superior per-session IOCTLs (`IOCTL_ADD_VIRTUAL_DISPLAY` / `IOCTL_REMOVE_VIRTUAL_DISPLAY`) to dynamically match client resolution/Hz/HDR (Win11 24H2+ IddCx 1.10+ for HDR). **However**, upstream uses a self-signed Root CA — **RemoteNovaDesk MUST NOT inject self-signed Root CAs**.
  - **Strategy:** Day-1 x64 opt-in integration with SignPath-signed **`VirtualDrivers/Virtual-Display-Driver`**, alongside an Apache/MIT fork of SudoVDA's dynamic lifecycle built in public GitHub Actions and signed via **SignPath Foundation** (`TrustedPublisher` only, Secure Boot ON on x64).
- **CCD Crash Failsafe:** Snapshot display topology (`QueryDisplayConfig`) inside **Session 0 `rnova-broker.exe`** before toggling Privacy Blackout or virtual screens. If `rnova-desktop.exe` crashes, Broker restores physical topology via `SetDisplayConfig` and calls `LockWorkStation()` (prevents wedged black screen).

### 4.2 Virtual Gamepad Backends (`GamepadBackend` Trait)

| Backend | License | Model | Status & Signing | Role in RemoteNovaDesk |
| :--- | :--- | :--- | :--- | :--- |
| **`ViGEmBus v1.22.0`** | BSD-3-Clause | KMDF `.sys` (Xbox 360 / DS4) | Archived/EOL 2023, **already WHQL/Attestation signed** (x64 + ARM64 Secure Boot!) | **Optional Day-1 external installer** ($0, instant game compatibility) |
| **`WinUHid`** (`cgutman/WinUHid`) | **MIT** | **UMDF 2.0 + Microsoft VHF** (no custom `.sys`!) | Active; supports **DualSense (triggers/gyro)**, DS4, Switch Pro, Xbox BLE HID, virtual HID mouse | **Primary long-term backend** (SignPath x64, WHCP Phase 2) |
| `LuminalVGBus` | BSD-3-Clause | KMDF `.sys` fork | Early/unsigned | Skip for now (duplicate KMDF signing burden) |

---

## 5. Browser Client Capabilities & Fallbacks (2025/2026)

| API | Usage | Chrome / Edge | Firefox | Safari |
| :--- | :--- | :---: | :---: | :---: |
| **Pointer Lock** | `requestPointerLock({ unadjustedMovement: true })` (fallback w/o option) | Full (raw) | Standard only | macOS only (no iOS) |
| **Keyboard Lock** | `navigator.keyboard.lock()` (HTTPS + Fullscreen; captures `Alt+Tab`/`Ctrl+W`/`Esc`) | **Full** | Unsupported | Unsupported |
| **Gamepad + Rumble** | `getGamepads()` + `vibrationActuator.playEffect('dual-rumble')` | Full (+Android 12+) | Basic | Basic |
| **Async Clipboard** | `navigator.clipboard` (HTTPS + focused + gesture) | Full | Gesture read | Gesture read |
| **Touch-to-Mouse** | Pointer Events + `touch-action: none` (1-tap LMB, 2-tap/hold RMB, 1-drag trackpad/direct, 2-drag scroll) | Full | Good | iOS quirks |
| **Fullscreen + Orientation** | `requestFullscreen({ navigationUI: 'hide' })` + `screen.orientation.lock('landscape')` | Full | Full | No iPhone Web FS (use PWA) |

Always include a collapsible soft-key toolbar (`Alt+Tab`, `Win`, `Ctrl+Alt+Del`, `Clipboard`, `Keyboard`, `Mouse Mode`) for Firefox/Safari/mobile.

---

## 6. Zero-Cost Open-Source Signing & AV False-Positive Playbook

| Option | Cost | Eligibility & SmartScreen | Drivers? |
| :--- | :---: | :--- | :--- |
| **SignPath.io Free OSS Plan** | **$0** | Apache-2.0, public repo, public CI builds only (`signpath/github-action-submit-signing-request`), published Code Signing Policy. Strong Foundation reputation. | x64 UMDF only (`TrustedPublisher`) |
| **Microsoft Store (MSIX)** | **$0** (individual fee waived) | Global individual devs. **Instant 100% SmartScreen & Smart App Control trust.** | No (ideal for **Windows Client**, not Host service) |
| **Azure Artifact Signing** | $9.99/mo | **Geo restriction:** Individual tier US/Canada only; EU/Poland requires registered company. | No KMDF |
| **EV Cert + Partner Center** | $400–600+/yr | Legal entity / fiscal host required. | **Yes — WHQL/WHCP** (Phase 2) |

**Mandatory Anti-Virus Hygiene (Prevent RAT False Positives):**
1. Sign every PE binary (`.exe`, `.dll`, `.msi`, `.msix`) in CI.
2. Never use UPX, custom packers, or obfuscators.
3. Never inject self-signed certificates into `LocalMachine\Root`.
4. Submit every tagged release to **Microsoft Security Intelligence Portal** (`wdsi/filesubmission`) before broad announcement.
5. Ship via reproducible GitHub Actions (`attest-build-provenance`) + `winget-pkgs` SHA-256 manifests.

*Phase 2 (funded via sponsors / fiscal host):* Obtain EV cert + Partner Center enrollment to WHCP/HLK-sign IddCx Virtual Display, `WinUHid` UMDF, and optional Virtual Audio drivers seamlessly for x64 + ARM64.
