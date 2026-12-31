# ADR 0004: Direct Hardware Codec APIs, 3-Tier 4:4:4 & Smart VFR

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
RemoteNovaDesk must support both 120–144 FPS HDR gaming and razor-sharp office text (4:4:4 chroma + near-zero idle bandwidth) with live reconfiguration, while remaining Apache-2.0 clean and avoiding H.264/HEVC software codec patent/GPL traps.

## Decision
1. Capture via **DXGI `DuplicateOutput1`** (primary, decoupled cursor + DirtyRects) with automatic **WGC** fallback, followed by a D3D11 HLSL compute shader for zero-copy scaling/color conversion.
2. Encode directly via **MIT `nv-codec-headers` + dynamic `nvEncodeAPI64.dll`**, **MIT AMD AMF**, and **MIT Intel oneVPL** — zero B-frames, 1-frame VBV, Infinite GOP + Intra-Refresh + LTR/RPI, zero-teardown reconfiguration. Do **not** depend on FFmpeg in host HW encode or proprietary NVIDIA SDK helper classes.
3. Implement a **3-tier 4:4:4 office ladder**: Tier 1 Native HW HEVC Main 4:4:4 → Tier 2 Universal HW Split-Chroma 4:2:0 packing + client GPU shader → Tier 3 10-bit 4:2:0.
4. Implement **Smart 3-state VFR pacing** (Active → Burst-Tail Progressive Sharpening + Skip-P flush → 1–2 FPS Skip-P heartbeat + decoupled PLI→IDR).
5. Use **Opus** with `10ms RESTRICTED_LOWDELAY + RFC 2198 Audio RED` for gaming (since LBRR is inactive in CELT) and `20ms AUDIO + useinbandfec=1 + usedtx=1` for office.

## Alternatives Considered
- **FFmpeg (GPL/LGPL):** GPL taints Apache-2.0; LGPL dynamic DLL hides zero-teardown reconfig & LTR hooks and adds packaging friction.
- **Media Foundation (MFT):** Opaque queues, inconsistent low-latency/4:4:4 support, missing HEVC/AV1 codecs without extensions.
- **Hard 0 FPS idle:** Triggers WebRTC tail-loss deadlocks, stalled HW decoders, BWE collapse, and PLI storms.

## Consequences
- **Positive:** Lowest possible end-to-end latency, true 4:4:4 even on AMD/Apple/Android/browsers, clean patent/GPL posture.
- **Tradeoffs:** Three thin vendor encoder adapters (~1,000 LOC each) to maintain.
