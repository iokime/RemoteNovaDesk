# ADR 0003: Uniform ECDSA P-256 Hardware Identity & Noise/DTLS Binding

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
A root-compromised signaling VPS must not be able to authenticate to hosts, MITM WebRTC DTLS-SRTP/DataChannels, or revive revoked devices. Persistent private keys must reside in hardware-backed keystores across Windows, Android, and Web Browsers.

## Decision
1. Standardize on **ECDSA P-256 (`secp256r1`, SHA-256)** for all long-term hardware-backed device identities, `COSE_Sign1` delegated certificates, and ephemeral WebRTC DTLS certificates.
2. Run a **3-message ephemeral X25519 Noise tunnel** (`snow >= 0.10.2`, fixing `RUSTSEC-2026-0626`) over the untrusted signaling WebSocket, with hardware ECDSA P-256 SIGMA signatures binding handshake hash `h`, single SHA-256 DTLS fingerprint, and locked roles (`host=passive`, `client=active`).
3. Require a **post-DTLS DataChannel HMAC confirmation** before capturing frames or unlocking input injection.
4. Enforce **Browser Origin Separation** (never serve PWA from the signaling VPS), short-TTL capability-scoped delegated browser certs, WebAuthn PRF vault wrapping, and Ephemeral Kiosk Mode.
5. Scale fleet trust via **SPAKE2+ (RFC 9383)** QR bootstrap + **Owner Root Key** (`COSE_Sign1` / canonical CBOR) + monotonic client-stapled signed CRLs.

## Alternatives Considered
- **Ed25519 for device identity:** Unsupported in Windows TPM 2.0 `MS_PLATFORM_CRYPTO_PROVIDER`, fragmented/API 35+ in Android Keystore, unsupported in StrongBox and `RTCPeerConnection.generateCertificate()`.
- **SFrame / `RTCRtpScriptTransform` alone:** Does **not** protect SCTP DataChannels (keyboard/mouse), leaving full RCE exposure on untrusted signaling.
- **Pairwise-only pairing:** $O(N \times M)$ enrollment friction across multi-PC fleets and poor offline revocation UX.

## Consequences
- **Positive:** True silicon-backed non-exportable keys on Windows, Android, and Web; immune to signaling MITM and CRL rollback; scales cleanly across fleets.
- **Tradeoffs:** Two-stage Noise + hardware ECDSA signing adds one extra round-trip (~10–50 ms) during initial connection setup only.
