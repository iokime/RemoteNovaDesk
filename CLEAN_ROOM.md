# Clean-Room Engineering & IP Hygiene Policy

RemoteNovaDesk is committed to being **100% original, legally clean, Apache-2.0 open-source software**. Every contributor, maintainer, and automated agent working in this repository MUST follow this binding clean-room policy.

---

## 1. Allowed Design & Implementation Inputs

Only the following sources may be used when designing, documenting, or implementing RemoteNovaDesk:

1. **Public Open Standards & RFCs** — e.g., IETF RFCs (ICE RFC 8445, STUN RFC 8489, TURN RFC 8656, Trickle ICE RFC 8838, DTLS 1.2/1.3, SRTP, WebRTC RFC 8827, Opus RFC 6716, Audio RED RFC 2198, H.264 RFC 6184, HEVC RFC 7798, SPAKE2+ RFC 9383, CBOR RFC 8949, COSE RFC 9052), W3C specs (WebRTC, WebCodecs, WebGPU, Pointer/Keyboard Lock, WebAuthn PRF), and the Noise Protocol specification.
2. **Official Public Vendor Documentation & OS APIs** — Microsoft Win32, DXGI, WGC, D3D11/D3D12, CNG/TPM 2.0, WASAPI, CCD, IddCx, VHF; NVIDIA MIT `nv-codec-headers` (`ffnvcodec`); AMD AMF (MIT); Intel oneVPL (MIT); Android SDK/Keystore/`MediaCodec`; MDN Web APIs.
3. **Permissively Licensed Open-Source Software** — Components verified in [docs/licensing/LICENSE_MATRIX.md](docs/licensing/LICENSE_MATRIX.md) under `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unicode-3.0`, or explicitly scoped `MPL-2.0`/`MS-PL` boundaries, with full attribution in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
4. **Original Ideas & Public RFCs** — All wire schemas, protocols, APIs, UI designs, and implementation code authored fresh in public under `docs/rfcs/` and `docs/architecture/`.

---

## 2. Strictly Prohibited Inputs & Actions

The following are **strictly forbidden** inside this repository and in any pull request:

- **NO** source code, headers, binary blobs, driver `.inf` files, `.cat` / `.cer` certificates, USB VID/PID tables, registry schemas, UI strings, or API endpoints copied, translated, or derived from any proprietary/commercial remote desktop product or decompiled binary.
- **NO** non-public or reverse-engineered specification documents committed to Git (even temporarily, even in branches, comments, issues, or PR descriptions).
- **NO** code copied from strong-copyleft projects (**GPL-2.0/3.0, AGPL-3.0, SSPL**), including RustDesk, Sunshine, Apollo, Aspia, `usbipd-win`, `x264`, `x265`, or GPL-configured FFmpeg.
- **NO** NVIDIA Video Codec SDK proprietary helper/sample classes (use only MIT-licensed `nv-codec-headers` and runtime driver loading).
- **NO** compiled binaries (`.exe`, `.dll`, `.sys`, `.so`, `.apk`) committed directly to Git history.

---

## 3. Contributor Enforcement

- Every commit MUST carry a **Developer Certificate of Origin (DCO 1.1)** `Signed-off-by:` trailer (`git commit -s`).
- Every pull request MUST complete the clean-room attestation checklist in `.github/PULL_REQUEST_TEMPLATE.md`.
- Automated CI (`.github/workflows/hygiene-and-clean-room.yml`) rejects forbidden filenames, binary blobs, and clean-room violation markers on every push and pull request.
- Once implementation begins, `cargo-deny` (configured via [deny.toml](deny.toml)) will enforce the approved SPDX license allowlist in CI on every change.

---

## 4. Reporting Potential Contamination

If you believe any commit, file, or dependency violates this policy, open a private report via **GitHub Security Advisories** (see [SECURITY.md](SECURITY.md)) so maintainers can investigate, quarantine, and remediate cleanly.
