# ADR 0006: Two-Plane Account Authentication & Zero-Knowledge E2EE Key Vault

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
Users managing multiple personal PCs across Windows, Android, and Web Browsers benefit from convenient sign-in options (**Google OAuth/OIDC**, **Email OTP**, and optional **SMS OTP**) and automatic device-list sync. However, relying on a centralized account database or SMS/email for host access would destroy RemoteNovaDesk's core guarantee: **even a root-compromised VPS, hijacked mailbox, or SIM-swap must never grant access to any Windows Host.**

## Decision
1. **Strict Two-Plane Separation:**
   - **Plane A (Account & Discovery — Optional `AUTH_MODE=accounts`):** Supports **Google OIDC + PKCE**, **Email OTP** (`lettre` SMTP / HTTP API), and opt-in pluggable **SMS OTP** webhook. Grants **only** access to the encrypted device directory and opaque E2EE Key Vault blob — **never** host session authorization.
   - **Plane B (Host Auth & E2EE Session):** Remains 100% unchanged (Hardware ECDSA P-256 + `COSE_Sign1` delegated cert + monotonic CRL + Noise/SIGMA + pinned SHA-256 DTLS).
2. **Backend OAuth Exchange for Google PKCE:** Because Google's token endpoint enforces a `client_secret` even with PKCE, route the authorization-code exchange through `rnova-signal` (`GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` env vars) so zero secrets are shipped inside open-source binaries. Works uniformly across Windows RFC 8252 loopback, Android Custom Tabs, and Web PWA.
3. **Zero-Knowledge E2EE Key Vault:** Encrypted client-side via **Argon2id** (`m=64 MiB, t=3, p=1`) + `AES-256-GCM` or **WebAuthn PRF**. Unlocking on a new device requires Master Passphrase, Passkey/YubiKey PRF, or QR/SPAKE2+ approval from an existing trusted device. `SK_root` is **never** unwrapped inside a browser.
4. **Dual VPS Modes:** Keep **`AUTH_MODE=none`** (pure in-memory, zero DB) as the minimal default, and offer **`AUTH_MODE=accounts`** using embedded **SQLite WAL** (`sqlx`, `MIT OR Apache-2.0`, ~10–15 MB RAM overhead on a €4 VPS).

## Alternatives Considered
- **Account-only auth (SaaS style):** Rejected — VPS/email/SMS compromise would equal total takeover of all personal PCs.
- **Bundling Google `client_secret` in desktop client binaries:** Rejected — weak hygiene for public open-source repos and complicates rotation.
- **External Postgres/Redis containers:** Rejected — unnecessary RAM and ops burden for a €4/mo 1 GB RAM VPS.
- **Mandatory SMS 2FA:** Rejected — SIM-swap/SS7 exposure and per-SMS cost; kept strictly opt-in for Plane A only with explicit UI warning.

## Consequences
- **Positive:** Smooth Google/Email/SMS onboarding and synced multi-PC list with zero loss of zero-trust security; remains self-hostable on a €4 VPS.
- **Tradeoffs:** Users who forget their Master Passphrase *and* lose all trusted devices/passkeys cannot decrypt their cloud vault (true zero-knowledge property — mitigated by printable recovery phrase prompts during vault creation).
