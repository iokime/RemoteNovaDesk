# Video & Audio Codec Patent Strategy

> **Disclaimer:** This document summarizes engineering hygiene and public licensing facts to inform open-source contributors and downstream adopters. It is **not** formal legal advice.

---

## 1. Fundamental Legal Reality

Open-source copyright licenses (Apache-2.0, MIT, BSD) cover **copyright** and **contributors' own patents** (Apache-2.0 §3). They do **not** convey licenses to third-party Standard Essential Patents (SEPs) administered by patent pools such as Via LA (formerly MPEG LA + Via Licensing) or Access Advance.

---

## 2. RemoteNovaDesk's Legal-Hygiene Architecture

1. **Royalty-Free Primary Defaults (`AV1` + `Opus`):**
   - **AV1** (`AOMedia Patent License 1.0`, royalty-free cross-license) is negotiated first whenever supported by host GPU and client decoder (browsers, RTX 40+, RDNA 3+, Intel Arc, modern Android). Optional software decode fallback uses `dav1d` (`BSD-2-Clause`).
   - **Opus** (`BSD-3-Clause`, IETF RFC 6716 royalty-free declarations) is used exclusively for all audio.
2. **Hardware-API-Only Pass-Through for `H.264` & `H.265/HEVC`:**
   - RemoteNovaDesk **never ships software H.264 or H.265 encoders/decoders** (`x264`, `x265`, or GPL/nonfree FFmpeg builds are strictly banned).
   - When `H.264` or `H.265` is negotiated, RemoteNovaDesk delegates encoding/decoding exclusively to the **end-user's already-installed OS or GPU hardware APIs** (`nvEncodeAPI64.dll` via MIT `nv-codec-headers`, `amfrt64.dll` via MIT AMF, Intel `oneVPL` MIT, Windows Media Foundation, Android `MediaCodec`, and Browser WebRTC).
3. **No Unlicensed OpenH264 Rebuilds:**
   - If software H.264 fallback is ever introduced in a future phase, clients must fetch Cisco's unmodified official prebuilt OpenH264 binary directly from Cisco's servers under Cisco's binary license rules — never compile/bundle a custom OpenH264 build.
4. **No Third-Party SEP Representation:**
   - RemoteNovaDesk distributes source code and (in future phases) general-purpose binaries without implying any grant of third-party H.264/HEVC/AV1/Opus SEP licenses. Commercial redistributors deploying high-volume proprietary services should conduct independent patent counsel review for their jurisdictions and distribution models.
