# Security Policy

RemoteNovaDesk is a zero-trust remote desktop project. Security is a foundational design requirement, not an afterthought. Even while the repository is in the Architecture & RFC Phase, we welcome private security reviews of our cryptographic protocol, threat model, and deployment blueprints.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Please report vulnerabilities privately using **GitHub Security Advisories**:
1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Include:
   - Affected component, document, or version/commit SHA.
   - Threat model assumptions and concrete attack scenario or proof of concept.
   - Suggested mitigation (if available).

### Target Response SLAs (Best-Effort OSS)

| Severity | Examples | Initial Triage | Fix / Mitigation Target |
| :--- | :--- | :--- | :--- |
| **Critical** | Auth bypass, untrusted-VPS MITM, RCE in host/network parser, input injection without Broker auth | ≤ 48 hours | ≤ 7 days |
| **High** | CRL rollback, privilege escalation (`rnova-net` → `rnova-broker`), key leakage | ≤ 72 hours | ≤ 14 days |
| **Medium** | DoS on signaling VPS, browser CSP bypass, audit-log gap | ≤ 7 days | ≤ 30 days |
| **Low / Design** | Hardening suggestions, metadata leaks, doc clarifications | ≤ 14 days | Next RFC / release |

---

## Core Security Guarantees (Threat Model Summary)

A **root-compromised signaling/TURN VPS** (full disk/RAM access, active packet modification, replay, reflection, drop, or bogus certificate injection) MUST NOT be able to:
- Authenticate to any Windows host.
- Execute a Man-in-the-Middle attack against DTLS-SRTP media or SCTP DataChannels.
- Decrypt video, audio, clipboard, file transfers, or keystrokes.
- Roll back a host's Certificate Revocation List (`CRL`) epoch to revive a revoked device.

These guarantees are enforced via:
- Hardware-backed **ECDSA P-256** device identities (TPM 2.0 CNG / Android StrongBox / Web Crypto + WebAuthn PRF).
- Ephemeral **X25519 Noise** signaling tunnel (`snow >= 0.10.2`, avoiding `RUSTSEC-2026-0626`) with SIGMA-style hardware signatures binding the handshake hash `h`, single SHA-256 DTLS fingerprint, and locked roles (`host=passive`, `client=active`).
- Post-DTLS DataChannel HMAC confirmation before capturing frames or injecting input.
- 3-process Windows host privilege separation (`rnova-net` AppContainer sandbox, `rnova-broker` Session 0 `SYSTEM` TCB with no sockets, `rnova-desktop` `uiAccess="true"` worker).

For full details, read [docs/security/threat-model.md](docs/security/threat-model.md).

---

## Explicit Non-Goals & Known Boundaries

- **Compromised Host OS / Physical Kernel Attacker:** RemoteNovaDesk cannot defend against root/SYSTEM malware already running on the Windows host.
- **Compromised Static Web Host / XSS:** Serving the web PWA from the untrusted VPS breaks E2EE completely. Users requiring maximum assurance should host the static PWA on independent immutable infrastructure or use the native Windows/Android clients.
- **Network-Level Traffic Analysis:** A malicious VPS/ISP can still observe connection timing, approximate metadata, and (when TURN is enabled) bandwidth volume.
- **Browser Ephemeral Keys in RAM:** JavaScript heap compromises on an infected client browser can abuse unlocked keys during an active session (mitigated via short-TTL, least-privilege delegated certificates and Ephemeral Kiosk Mode).

---

## Supported Versions

Security reviews and fixes apply to the `main` branch and the current **`v1.0.x`** release line.

## Related Policies

- **Code Signing Policy:** [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) (SignPath Foundation OSS signing, SLSA Build Provenance, and verification commands).
- **Privacy Policy:** [PRIVACY.md](PRIVACY.md) (zero telemetry, zero ads, user-initiated connections only).
