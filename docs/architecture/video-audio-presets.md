# RemoteNovaDesk — Video, Capture, Audio & Presets Specification

> **Design Goal:** Single zero-copy Windows GPU pipeline serving **both** ultra-low-latency gaming (up to 1080p@144 / 4K@120 HDR) and razor-sharp office text (**4:4:4 chroma + Smart VFR**) over WebRTC P2P — with **live mid-session reconfiguration** and zero GPL/proprietary-SDK encumbrance.

---

## 1. Windows Zero-Copy Screen Capture

| Capability | Primary: DXGI Desktop Duplication (`IDXGIOutput5::DuplicateOutput1`) | Fallback: Windows.Graphics.Capture (`WGC`) |
| :--- | :--- | :--- |
| **Latency** | **~0.5–1.5 ms** (direct VRAM `ID3D11Texture2D`) | ~1–3 ms (extra DWM copy) |
| **Fullscreen Games (FSO/FSE/MPO)** | Full support including FSE back-buffers | FSO/MPO OK; **MUST** set `IGraphicsCaptureSession6::put_MinUpdateInterval(0)` on Win11 24H2 or DWM caps at ~60 Hz |
| **HDR Capture** | Accepts `{RGBA16F, RGB10A2, BGRA8}` → raw linear scRGB FP16 | Supports `RGBA16F` or auto OS SDR tone-mapping |
| **Hardware Cursor** | **Separate `GetFramePointerShape()` metadata** → decoupled 0 ms client cursor rendering | Boolean only (no shape metadata) |
| **DirtyRects / MoveRects** | Native `GetFrameDirtyRects()` + `GetFrameMoveRects()` | Win11 24H2 only; no MoveRects |
| **Hybrid GPU (Optimus)** | Create capture device on output's owning `IDXGIAdapter`, share via `SHARED_NTHANDLE` | Transparently handled by DWM |
| **Secure Desktop (`Winlogon`/UAC)** | Re-binds via `OpenInputDesktop()` + `SetThreadDesktop()` in isolated shim | Fails on Secure Desktop |

**Decision:** Primary backend = **DXGI `DuplicateOutput1`** with decoupled hardware cursor & DirtyRects VFR driver. Automatic fallback = **WGC** (`CreateFreeThreaded`, `MinUpdateInterval(0)`, `IsBorderRequired(false)`) for hybrid-GPU `DXGI_ERROR_UNSUPPORTED`, per-window capture, or driver quirks.

---

## 2. Zero-Copy GPU Preprocessing & Direct Hardware Encoders

Never read captured frames back to CPU RAM. A single **D3D11 HLSL compute shader** (<0.8 ms at 4K) handles scaling + colorspace conversion directly into encoder-native VRAM surfaces:
- SDR 4:2:0 → `DXGI_FORMAT_NV12` (BT.709)
- HDR10 4:2:0 → scRGB FP16 → **BT.2020 ST.2084 PQ** → `DXGI_FORMAT_P010`
- 4:4:4 → `AYUV` / `Y410` / planar `YUV444` (or Split-Chroma 4:2:0 packed frame — see §3)

### Encoder Selection (100% Apache-2.0 Compatible)

| Backend | Integration & License | Verdict |
| :--- | :--- | :--- |
| **Direct NVENC** | MIT-licensed `FFmpeg/nv-codec-headers` (`ffnvcodec`) + runtime `LoadLibrary("nvEncodeAPI64.dll")` — **NEVER vendor proprietary NVIDIA SDK helper classes** | **Primary NVIDIA** |
| **Direct AMD AMF** | MIT-licensed `GPUOpen-LibrariesAndSDKs/AMF` + runtime `amfrt64.dll` (exclude optional LGPL sub-components) | **Primary AMD** |
| **Direct Intel oneVPL** | MIT-licensed `intel/libvpl` + driver runtime `vpl-gpu-rt` | **Primary Intel** |
| **`ID3D12VideoEncoder`** | Windows SDK (WDDM 3.0+ H.264/HEVC, 3.2+ AV1) | **Phase 2 optional unified backend** |
| **Media Foundation (MFT)** | OS runtime (opaque queues, weak 4:4:4/LTR, missing HEVC/AV1 extensions) | Last-resort H.264 fallback only |
| **FFmpeg (LGPL/GPL)** | GPL `x264`/`x265` forbidden; LGPL dynamic DLL hides zero-teardown reconfig & LTR hooks | **Excluded from host HW encode** |

### Core Low-Latency Encoder Rules

- **Zero B-frames / Zero Reorder Delay:** `frameIntervalP = 1` / `zeroReorderDelay = 1` (NVENC), `B_PICTURES_PATTERN = 0` (AMF), `AsyncDepth = 1` + `GopRefDist = 1` (oneVPL).
- **1-Frame VBV Buffer:** Gaming uses CBR / LC-VBR with `vbvBufferSize = targetBitrate / fps` to eliminate router/Wi-Fi micro-bursts.
- **Infinite GOP + Periodic Intra-Refresh + LTR/RPI:** No periodic 4K IDR spikes (5–10× larger than P-frames). Recover packet loss via LTR / `nvEncInvalidateRefFrames` (native) or immediate Intra-Refresh; reserve forced IDR for unrecoverable WebRTC PLI.
- **Zero-Teardown Live Reconfiguration:**
  - *Bitrate / FPS:* `NvEncReconfigureEncoder` (~0.1 ms), AMF `SetProperty()`, oneVPL `MFXVideoENCODE_Reset()`.
  - *Resolution:* Pre-allocate max session dims (`3840×2160`); reconfigure + emit IDR with new in-band SPS/PPS/OBU (**zero SDP renegotiation or ICE restart**).

---

## 3. Codec, 4:4:4 Chroma & 10-Bit HDR Matrix (2025/2026)

### Hardware Matrix (Desktop & Mobile)

| Silicon | H.264 4:4:4 | HEVC 4:2:0 (8/10b HDR) | HEVC 4:4:4 (8/10b) | AV1 4:2:0 (8/10b HDR) | AV1 4:4:4 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **NVIDIA RTX 20/30** | Enc ✅ / Dec ❌ | Enc ✅ / Dec ✅ | **Enc ✅ / Dec ✅** | Enc ❌ / Dec ✅ (30+) | ❌ |
| **NVIDIA RTX 40/50** | Enc ✅ / Dec ❌ | Enc ✅ / Dec ✅ | **Enc ✅ / Dec ✅** | **Enc ✅ / Dec ✅** | ❌ |
| **AMD RDNA 2** | ❌ | Enc ✅ / Dec ✅ | ❌ | Enc ❌ / Dec ✅ | ❌ |
| **AMD RDNA 3/4** | ❌ | Enc ✅ / Dec ✅ | ❌ | **Enc ✅ / Dec ✅** | ❌ |
| **Intel Gen12+/Arc/Xe2** | ❌ | Enc ✅ / Dec ✅ | **Enc ✅ / Dec ✅** | **Enc ✅ / Dec ✅** (Arc+) | ❌ |
| **Apple M1–M4** | ❌ | Enc ✅ / Dec ✅ | ❌ | Dec ✅ (M3/M4+) | ❌ |
| **Android `MediaCodec`** | SW only | Dec ✅ (Main10 common) | SW only | Dec ✅ (modern SoCs) | SW `dav1d` only |

### Browser Support Summary (Chrome/Edge 136+, Firefox, Safari)

- **H.264 4:2:0:** Universal baseline across all browsers.
- **AV1 Main (8/10-bit HDR):** Universal royalty-free default (Chrome, Firefox, Safari M3+/A17+; fast `dav1d` SW fallback).
- **HEVC Main / Main 10 HDR (RFC 7798):** Chrome 136+ (HW-only) & Safari (HW VT). **Unsupported in Firefox WebRTC** → SDP priority `AV1 → HEVC → H.264`.
- **Native 4:4:4:** Standard WebRTC `<video>` rejects 4:4:4 SDP profiles across browsers.

### 3-Tier Crisp Office 4:4:4 Strategy (Unpaywalled)

1. **Tier 1 — Native HW HEVC Main 4:4:4 (8/10-bit):** Used automatically between NVIDIA/Intel Windows hosts and Windows native or Chromium WebCodecs (NVIDIA/Intel) clients. Zero CPU overhead up to 4K60.
2. **Tier 2 — Universal HW Split-Chroma 4:2:0 Packing:** Host D3D11 compute shader packs full-resolution luma + subsampled chroma in Region A and full-res residual chroma planes in Region B inside a standard 4:2:0 frame (HEVC or AV1). Any 4:2:0 HW encoder/decoder (including **AMD hosts, Apple Silicon, Android, Firefox, Safari**) processes it at full speed, and a tiny 5-line client GPU fragment shader (WebGPU / WebGL / D3D11 / GLSL) reconstructs razor-sharp **4:4:4 RGB**.
3. **Tier 3 — Universal Zero-Shader Fallback:** 10-bit 4:2:0 (`AV1 Main 10` / `HEVC Main 10`) at native 1:1 DPI with tight `minQP = 16`.

---

## 4. Smart 3-State VFR Pacing (Office Idle Without Decoder Stalls)

Hard 0 FPS over WebRTC causes tail-loss deadlocks, stalled HW decoder reorder queues, jitter-buffer spikes on resume, GCC BWE collapse, and PLI storms. Instead, drive capture with a **3-state pacing machine** from DXGI `DirtyRects`:

1. **Active (`0–150 ms` since last dirty rect):** Encode up to preset cap (30/60 FPS).
2. **Burst-Tail Flush & Progressive Sharpening (`150–400 ms`):** Emit 1–2 low-QP sharpening P-frames (`QP 14–16`) so scrolled text snaps sharp, followed by 2 tiny Skip-P flush frames (30 ms apart) to drain 1-frame decoder buffers and expose tail loss immediately.
3. **Idle Heartbeat (`> 400 ms` static):** Emit **1–2 FPS Skip-P keepalive frames** (~100–350 bytes = **1–6 kbps**). Keeps RTP clock, TWCC feedback, NAT pinholes, and HW decoders healthy.
4. **Decoupled PLI/FIR Handler:** Cache the last `ID3D11Texture2D` in VRAM and emit IDR/Intra-Refresh immediately on PLI even while idle (rate-limited to max 1 IDR / 250 ms).
5. **Track Hints:** Set `contentHint = "text"` and `degradationPreference = "maintain-resolution"`. Decoupled cursor moves do **not** exit Idle Heartbeat.

---

## 5. Browser Low-Latency Decoding

- **Path A (Default Universal — `<video>` + RTP):** Sender injects RTP header extension `playout-delay` (`min=0, max=0`); receiver sets `receiver.jitterBufferTarget = 0` (Chrome 124+, Firefox 115+; fallback `playoutDelayHint = 0`). Best native HDR passthrough (~15–30 ms). Also drives Tier-2 Split-Chroma WebGPU/WebGL shader via `importExternalTexture(videoEl)`.
- **Path B (Optional Pro Mode — Chromium Desktop):** `RTCRtpScriptTransform` → WebCodecs `VideoDecoder` (`optimizeForLatency: true`) → WebGPU `importExternalTexture({ source: videoFrame })` (immediately call `videoFrame.close()`!). Preserves native RTP GCC/TWCC/NACK/RTX while shaving ~8–12 ms (~8–18 ms decode-to-present) and unlocking native `hev1.4` 4:4:4 decode.
- **Path C (Not default):** Unreliable SCTP DataChannel video avoids SDP limits but loses GCC/TWCC congestion control — keep out of WAN paths.

---

## 6. Audio Pipeline (WASAPI Loopback → Opus `BSD-3-Clause`)

- **Windows Capture:** `WASAPI Loopback` (48 kHz Float32 Stereo; BSD `speexdsp` resampler if endpoint differs). Optional Win10 2004+ per-process exclusion loopback to avoid voice-chat echo.
- **WASAPI Silence-Quirk Fix:** When Windows outputs no audio, WASAPI Loopback stops emitting frames entirely, stalling WebRTC clocks. Keep cadence steady via a secondary silent render `IAudioClient` (zero-filled buffer) or high-resolution 10 ms waitable timer emitting silence/DTX.
- **Optional Virtual Audio Driver:** `VirtualDrivers/Virtual-Audio-Driver` (MIT + MS-PL, separate signed installer) for headless PCs without audio hardware and muting local physical speakers.
- **Critical Opus Gotcha (RFC 6716):** In-band LBRR FEC (`useinbandfec=1`) is **inactive in pure CELT mode** (`OPUS_APPLICATION_RESTRICTED_LOWDELAY`, 5 ms frames, high-bitrate stereo)! Therefore:
  - **Gaming presets:** 48 kHz Stereo, **10 ms** (`minptime=10; ptime=10` — 5 ms breaks Firefox/Safari), `RESTRICTED_LOWDELAY`, `128–192 kbps` (`maxaveragebitrate` explicitly set), `usedtx=0`, **RFC 2198 Audio RED (`audio/red`)** enabled dynamically when loss > 1%.
  - **Office presets:** 48 kHz Stereo/Mono, **20 ms**, `OPUS_APPLICATION_AUDIO`, `32–64 kbps`, **`useinbandfec=1`**, **`usedtx=1`** (drops idle audio to ~1–2 kbps).

---

## 7. Complete Preset Table (3 Gaming + 2 Office + Live Sliders)

| Parameter | G1: Competitive | G2: Balanced | G3: 4K HDR Showcase | O1: Office Crisp Text | O2: Office Low-BW / LTE |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Res / FPS** | 1080p @ **120–144** (CFR) | 1440p @ **60–120** (CFR) | 2160p @ **60–120** (CFR) | Native @ **VFR 1–60** | 1080p/75% @ **VFR 1–30** |
| **Codec Priority** | H.264 > HEVC > AV1 | HEVC > AV1 > H.264 | **HEVC Main 10** > **AV1 Main 10** | **HEVC 4:4:4** > Split-Chroma > 10b 4:2:0 | **AV1** > HEVC > H.264 |
| **Color / Chroma** | 4:2:0 8-bit BT.709 | 4:2:0 8/10-bit BT.709 | **4:2:0 10-bit BT.2020 PQ** | **4:4:4 8/10-bit Full** | 4:2:0 8-bit BT.709 |
| **Target / Cap / Floor** | 30 / **50** / 8 Mbps | 40 / **70** / 10 Mbps | 60–90 / **80–120** / 20 Mbps | Idle <20k; **2–15 / 25** Mbps | Idle <10k; **0.5–3 / 6** Mbps |
| **Rate Control / VBV** | Strict CBR, 1.0f | CBR / LC-VBR, 1.0–1.5f | CBR / Capped VBR, 1.5f | Capped VBR/QVBR (`QP 14–26`), 2f | Capped VBR (`QP 20–34`), 2f |
| **NVENC** | `P1–P2`, ULL, MP off | `P3–P4`, ULL, 1/4-res, SAQ | `P4`, ULL, `splitEncode=AUTO` | `P4`, LL, AQ, `chroma=4:4:4` | `P4–P5`, LL, 1/4-res, SAQ |
| **AMF** | ULL, Speed, CBR, VBAQ off | ULL, Balanced, LC-VBR | ULL, 10b, BT.2020 PQ | LL, Quality, VBR (+Split-Chroma) | LL, Balanced, VBR, VBAQ |
| **oneVPL** | `TU7`, Depth 1, CBR | `TU4`, Depth 1, LowDelayBRC | `TU4`, `P010`, Main10 | `TU4`, `VUYA/Y410`, SCC 4:4:4 | `TU4`, AV1/HEVC, QVBR |
| **GOP / Recovery** | Inf + IR 30f + LTR | Inf + IR 45f + LTR | Inf + IR 60f + LTR | Inf + IR 60f + 1–2 FPS Skip-P | Inf + IR 60f + 1 FPS Skip-P |
| **CC & Playout** | `(0,0)`, `maintain-fps` | `(0,10ms)`, `maintain-fps` | `(0,15ms)`, `maintain-fps` | `(0,30ms)`, `maintain-res` | `(0,50ms)`, `maintain-res` |
| **Opus Audio** | 10 ms, 128k, RED | 10 ms, 160k, RED | 10 ms, 192k, RED | 20 ms, 64k, LBRR + DTX | 20 ms, 32–48k, LBRR + DTX |
