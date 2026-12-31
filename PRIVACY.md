# Privacy Policy

**Effective Date:** December 31, 2026  
**Project:** RemoteNovaDesk (`https://github.com/iokime/RemoteNovaDesk`)  
**License:** Apache-2.0

RemoteNovaDesk is designed around a **zero-telemetry, zero-trust** architecture. We do not operate a centralized tracking service, display advertisements, sell data, or collect usage analytics.

---

## 1. Data We Do **Not** Collect

RemoteNovaDesk does **not** collect, transmit, or store:
- Telemetry, crash analytics, usage metrics, or device fingerprints sent to project maintainers.
- Advertising identifiers or third-party tracking SDK data.
- Decrypted video frames, audio streams, keystrokes, mouse input, clipboard contents, or transferred files.
- Hardware private keys (`ECDSA P-256` keys remain inside Windows TPM 2.0 CNG, Android StrongBox/TEE, or non-extractable Web Crypto storage).

---

## 2. User-Initiated Network Traffic

All network connections are explicitly initiated by the user:

1. **Direct LAN / IPv6 / Tailscale Mode (default):** Connects directly between your Client and Host devices. No third-party server is contacted.
2. **Self-Hosted Signaling & STUN (`rnova-signal`):** When configured by the user, exchanges ephemeral end-to-end encrypted (`Noise` + `ECDSA P-256 SIGMA`) signaling envelopes and STUN reflexive addresses with the user's chosen server. All media, audio, and input flows peer-to-peer over DTLS-SRTP / SCTP.
3. **Optional Account & Vault Mode (`AUTH_MODE=accounts`):** When the user connects to a self-hosted server running in account mode, Google OIDC, Email OTP, or SMS OTP flows authenticate solely to that server to retrieve the user's encrypted device list and opaque **Argon2id + AES-256-GCM** Key Vault blob. Passphrases and private keys never leave the client device in plaintext.
4. **Optional STUN / TURN:** When configured, uses the STUN or TURN server specified by the user solely for NAT traversal.

---

## 3. Local Storage & Audit Logs

- **Audit Log:** When hosting on Windows, RemoteNovaDesk may write a tamper-evident BLAKE3 hash-chained session audit log locally to the user's temporary directory (`remotenovadesk-audit.jsonl`). It is never uploaded automatically.
- **Diagnostic Export:** Diagnostic reports (`rnova-broker --export-diag`) are generated strictly on demand to a local file chosen by the user.

---

## 4. Contact

For privacy or security inquiries, please open a private advisory via **GitHub Security Advisories** on `https://github.com/iokime/RemoteNovaDesk/security/advisories` or review [SECURITY.md](SECURITY.md).
