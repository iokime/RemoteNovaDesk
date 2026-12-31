# RemoteNovaDesk — Authentication (Google / Email / SMS OTP), E2EE Vault & Productivity Features

> **Status:** Phase 0 Architecture Specification · **License:** Apache-2.0 · **Policy:** Strict Clean-Room

This specification extends RemoteNovaDesk's zero-trust P2P foundation with **optional convenient account login** (Google OIDC, Email OTP, and pluggable SMS OTP backed by a Zero-Knowledge E2EE Key Vault) plus high-value remote desktop capabilities designed independently from public standards.

---

## 1. Two-Plane Account Authentication & Zero-Knowledge E2EE Cloud Key Vault

### 1.1 The Security Invariant (Never Break Zero-Trust!)

Adding email, SMS, or Google login MUST NOT weaken RemoteNovaDesk's core guarantee against a compromised VPS, hijacked mailbox, or SIM-swap attack. Therefore, authentication is strictly split into **two independent planes**:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ PLANE A — Account Login & Discovery (Optional: AUTH_MODE=accounts)      │
│  Providers: Google OIDC + PKCE · Email OTP (SMTP) · Optional SMS OTP    │
│  Grants ONLY: fetch encrypted device list + fetch E2EE Key Vault blob   │
│  NEVER grants: access to any Windows Host or ability to forge certs!    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ Download opaque ciphertext blob
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ CLIENT-SIDE ZERO-KNOWLEDGE VAULT UNLOCK (VPS never sees key/passphrase) │
│  Requires ONE of:                                                       │
│   (a) User's Master Passphrase  (Argon2id: m=64 MiB, t=3, p=1)          │
│   (b) WebAuthn PRF Passkey / YubiKey (hardware-bound wrapping key)      │
│   (c) QR / SPAKE2+ approval from an already-trusted native device       │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ Unlocks Owner Root / mints short-TTL cert
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ PLANE B — Host Authorization & E2EE Session (Unchanged Zero-Trust Core) │
│  Hardware ECDSA P-256 + COSE_Sign1 DelegatedCert + CRL epoch +          │
│  Noise X25519 + SIGMA binding + Pinned SHA-256 DTLS + DC HMAC Confirm   │
└─────────────────────────────────────────────────────────────────────────┘
```

**Why this matters:** Even if an attacker steals your VPS database, hijacks your Google/email account, **or** executes a SIM-swap against your phone number, they **only** obtain opaque ciphertext — they **cannot** decrypt your device list/MAC addresses, **cannot** derive your Owner Root Key, and **cannot** log into a single Windows PC.

### 1.2 Dual Server Modes (`AUTH_MODE`)

Self-hosters choose the exact tradeoff they need on the same **€4/mo (1 vCPU / 1 GB RAM)** VPS:

- **`AUTH_MODE=none` (Default — Accountless Zero-DB):** Pure in-memory signaling (`DashMap`), zero database, zero email/OAuth config, pairing strictly via QR `SPAKE2+` + local Fleet PKI.
- **`AUTH_MODE=accounts` (Opt-In — Embedded SQLite WAL):** Adds embedded **SQLite** (WAL mode via `sqlx`, `MIT OR Apache-2.0`, ~10–15 MB RAM overhead, zero external DB container!) storing strictly:
  - `accounts` (`id`, `provider`, `subject_hash`, `created_at`) — no plaintext passwords
  - `otp_challenges` (`id`, `dest_hash`, `code_hmac_sha256`, `expires_at`, `attempts_left`) — CSPRNG hashed codes, purged on expiry
  - `sessions` (`token_hash`, `account_id`, `expires_at`) — opaque server session tokens (revocable)
  - `vaults` (`account_id`, `version`, `kdf_params`, `nonce`, `ciphertext`, `updated_at`) — **opaque E2EE Key Vault**
  - `device_directory` (`device_id`, `account_id`, `meta_ciphertext`, `updated_at`) — **opaque E2EE device names, groups, and WOL MAC addresses**

### 1.3 Google OAuth 2.0 / OIDC + PKCE (Backend Exchange Pattern)

Because Google's OAuth token endpoint (`https://oauth2.googleapis.com/token`) enforces a `client_secret` even for public desktop clients using PKCE, RemoteNovaDesk uses the **RFC 8252 Backend Exchange Pattern** (zero secrets embedded in open-source binaries!):

1. Client generates PKCE `code_verifier` / `code_challenge (S256)` + random `state` + `nonce`.
2. **Windows:** starts ephemeral loopback listener on `http://127.0.0.1:<random_port>/cb` and opens the system browser. **Android:** uses Chrome Custom Tabs + App Links/deep link. **Web PWA:** uses standard HTTPS redirect on its independent static origin.
3. Client calls `rnova-signal` (`GET /v1/auth/google/start`), which redirects to Google OIDC (`openid email`) with `code_challenge`.
4. Google redirects back with `code` → `rnova-signal` (`POST /v1/auth/google/exchange`) exchanges `code` + `code_verifier` using its confidential server-side `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` env vars (`openidconnect` + `oauth2` crates, `MIT OR Apache-2.0`).
5. `rnova-signal` validates the OIDC ID token signature, `iss`, `aud`, `exp`, and `nonce`, creates an opaque Plane-A session token, and returns it to the client.

*(Note: Self-hosters who do not want to configure Google Cloud credentials simply omit `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` and use Email OTP or Accountless mode.)*

### 1.4 Passwordless Email OTP (SMTP / HTTP API)

- Uses **`lettre`** (`MIT`) over TLS (SMTP) or an optional HTTP mail API webhook (`reqwest`, `MIT OR Apache-2.0`) configured via server env vars.
- Generates **6–8 digit CSPRNG code** (alphanumeric or numeric; stored strictly as `HMAC-SHA256(server_pepper, challenge_id || code)` — never plaintext!).
- **Strict Abuse & Brute-Force Defenses:**
  - Code TTL: **10 minutes** (single-use, deleted immediately on success).
  - Max verification attempts per challenge: **3 attempts** (immediate invalidation + exponential lockout on repeated requests).
  - Per-destination and per-IP `tower_governor` rate limiting (e.g., max 1 email / 60 s, 5 / hour per address).
  - Constant response timing and generic message (*"If the address is eligible, a code was sent"*) to prevent account enumeration.

### 1.5 Optional Pluggable SMS OTP (With Explicit SIM-Swap Warning)

- Implemented behind a clean **`OtpSender` trait** + generic HTTP webhook adapter (users bring their own SMS provider, e.g., Twilio/Vonage/local EU SMS gateway via `SMS_WEBHOOK_URL` + bearer secret). **Disabled by default** to avoid cost and regulatory exposure.
- **Explicit Security Warning (SIM-Swap / SS7):** SMS is inherently vulnerable to SIM-swap and SS7 interception. RemoteNovaDesk enforces that:
  1. SMS OTP can **only** satisfy **Plane A** (discovery & downloading the encrypted vault blob).
  2. It can **never** unlock the E2EE Key Vault or enroll a trusted device by itself — the user MUST still provide their Master Passphrase (Argon2id), WebAuthn PRF Passkey/YubiKey, or approve from an existing trusted device.
  3. UI displays a concise badge recommending Email + Passkey/Master Passphrase over SMS.

### 1.6 Zero-Knowledge E2EE Key Vault Format

- Encrypted entirely client-side before upload to `/v1/vault` (`PUT` with optimistic `version` check to prevent silent overwrites):
  - **KDF:** `Argon2id` (RFC 9106: `m = 64 MiB`, `t = 3`, `p = 1`, random 16-byte salt) **OR** `HKDF-SHA256` over WebAuthn PRF output.
  - **Cipher:** `AES-256-GCM` with random 96-bit nonce and Associated Data (`AAD = "RND-v1-vault" || account_id || version`).
  - **Contents (JSON/CBOR plaintext inside ciphertext):** Owner Root Key envelope (encrypted separately for native devices; **never unwrapped in browsers!**), device friendly names/groups, and encrypted Wake-on-LAN MAC addresses.
  - **Browser Constraint:** Even when logged into Plane A in a browser, the client downloads **only** the encrypted device directory and requests a **short-TTL scoped delegated certificate (1–24 h)** via Master Passphrase / WebAuthn PRF / native device approval — never persisting `SK_root` in browser storage.

---

## 2. Wake-on-LAN (WOL) via Online LAN Peer

Allows waking a sleeping/powered-off personal PC inside your home/office network without forwarding router ports:

- Requires capability bit **`CAP_POWER_WAKE`** on the requester's `COSE_Sign1` delegated certificate.
- Host MAC addresses and LAN subnet broadcast hints are stored **strictly inside E2EE device metadata** (the VPS never sees LAN MACs).
- When the user clicks **Wake** on an offline PC:
  1. Client checks if **any other trusted PC belonging to the same fleet** is currently online and shares the same LAN segment hint.
  2. Client sends an E2EE-signed `WakeRequest { target_device_id, mac }` over a P2P `"control"` channel (or E2EE signaling envelope) to the online LAN peer.
  3. The LAN peer's `rnova-broker.exe` verifies `CAP_POWER_WAKE` and emits standard **UDP port 9 Magic Packet** (`6× 0xFF` + `16× MAC`) to subnet broadcast (optionally checking NIC WOL readiness via OS APIs on setup).
- *Optional future extension:* Document router/DDNS WOL trigger for single-PC homes with no always-on LAN peer.

---

## 3. Port Mapping (TCP & UDP Tunneling over WebRTC DataChannel)

Replaces the need for separate VPNs when accessing local services (SSH, RDP, dev servers, databases, web UIs) on a remote personal PC:

- **Transport:** Multiplexed framed streams carried over an E2EE WebRTC `"control"` / dedicated `"tunnel"` PR-SCTP DataChannel (inherits full Noise/DTLS E2EE — zero VPS bandwidth).
- **Capability & SSRF Guard:** Gated by **`CAP_PORT_MAP`** AND a **local Host allowlist** (`allowed_targets`, e.g., `127.0.0.1:22`, `127.0.0.1:3000`, `127.0.0.1:8080`). Default is **deny-all** until explicitly enabled by the host owner.
- **Clean-Room Note on USB/IP:** Because `usbipd-win` is **GPL-3.0**, RemoteNovaDesk **never bundles, links, or vendors** it. However, power users who independently install upstream `usbipd-win` can cleanly tunnel **TCP port `3240`** through RemoteNovaDesk's E2EE Port Mapping without license conflict!

---

## 4. Remote Assist (One-Time Guest Access by Code / QR)

Enables ad-hoc IT support for friends, family, or coworkers without creating an account or granting permanent fleet trust:

1. Host owner clicks **Share Once (Remote Assist)** → generates a fresh ephemeral **8-character code / QR** (SPAKE2+ RFC 9383 secret, **10-minute TTL**, max **3 attempts**).
2. Guest enters the code in the **Web PWA (`Ephemeral Kiosk Mode`)**, Windows, or Android client — **zero account or install required** for browser guests!
3. SPAKE2+ completes over the untrusted VPS → derives an authenticated, single-session Noise/DTLS binding.
4. **Mandatory Local Host Consent Dialog:** Before video starts, the host displays a prominent prompt showing the guest's session fingerprint and lets the owner choose **`View Only`** (`CAP_VIDEO | CAP_AUDIO`) or **`Full Control`** (`+ CAP_INPUT`, optionally `+ CAP_CLIPBOARD` / `+ CAP_FILES`; **never** `CAP_SECURE_DESKTOP` or `CAP_ADMIN`).
5. A persistent floating **"End Assist"** bar stays visible on the host desktop during guest sessions. On disconnect, all ephemeral keys and session state are immediately zeroized.

---

## 5. Sandboxed GPU Probe (`rnova-probe`) & Open Quirk Profiles (`quirks.toml`)

Faulty GPU drivers can crash the main host process during encoder initialization (e.g., probing HEVC/AV1 10-bit or 4:4:4 support):

- **`rnova-probe.exe` (Short-Lived Child Process):** Invoked by `rnova-broker` / `rnova-desktop` on startup or GPU-driver version change. Runs with a hard timeout (e.g., 5 s), probes DXGI adapters, NVENC / AMF / oneVPL APIs, HDR, 4:4:4, and max resolutions, and writes a signed/validated JSON capability cache. If a buggy driver crashes `rnova-probe`, the host cleanly marks that codec/profile unavailable without crashing the service.
- **Open Community Quirk Profiles (`quirks.toml`):** Apache-2.0, human-readable TOML file authored strictly from public specs and real community testing (e.g., disabling broken HEVC 4:4:4 on specific driver versions, capping decoder FPS/resolution on older Android SoCs). Users can inspect, override, or disable quirks locally.

---

## 6. Local Watchdog (`rnova-broker`) & Opt-In Diagnostic Export

- **Zero Telemetry Policy:** RemoteNovaDesk includes **no Sentry, no AppsFlyer, no ad SDKs, and no phone-home analytics**.
- **Built-In Watchdog in `rnova-broker.exe`:** Monitors `rnova-net.exe` and `rnova-desktop.exe` heartbeats. Uses **exponential restart backoff** on rapid/early exits, stops crash-loops after a configurable threshold, and resets the failure counter after a sustained healthy run.
- **Opt-In Sanitized Diagnostic Bundle:** Manual "Export Diagnostics" button writes a local `.zip` containing scrubbed logs (IPs/device IDs/keys masked), `rnova-probe` output, codec negotiation summary, and ICE/RTT stats so users can attach reports to GitHub issues voluntarily.

---

## 7. Signed Auto-Updater (`stable` / `beta` Channels)

- **Opt-in Channels:** `stable` (default) and `beta` (pre-release opt-in). Also supports pointing to a self-hosted mirror URL.
- **Feed Verification (Supply-Chain Hardening):**
  1. Checks release metadata JSON (GitHub Releases API or static mirror over HTTPS).
  2. Verifies **SHA-256 hash** AND a **detached project signature** (ECDSA P-256 / Ed25519 pinned public key embedded in the binary — protects even if a CDN/mirror is compromised!).
  3. On Windows, verifies valid **Authenticode signature** (SignPath Foundation / future EV cert) matching expected publisher before launching the silent or prompted upgrade.

---

## 8. Productivity & Remote Control Ergonomics

- **Granular Remote Power Actions:** `Lock`, `Sleep`, `Reboot`, `Shutdown`, and `Open Task Manager`, gated behind dedicated capability bits (`CAP_LOCK`, `CAP_POWER_CTRL`) with optional confirmation prompt.
- **Idle Session Timeout:** Configurable auto-disconnect timer (plus auto-lock on disconnect in `rnova-broker.exe`).
- **Versioned Clipboard Sync:** Text and PNG images (plus optional file-descriptor clipboard in Phase 4) with strict size caps, bidirectional toggle, and explicit browser user-gesture support.
- **Drag-and-Drop Chunked File Transfer:** Multiplexed over `"control"` DataChannel with resumable chunking, **BLAKE3 integrity verification**, strict **path-traversal sanitization** (rejects `..`, symlinks escaping target dir, reserved Windows device names), and destination folder allowlist.
- **Remote Terminal (`ConPTY` + `xterm.js`):** Windows native `CreatePseudoConsole` (`ConPTY`) bridged over an authenticated DataChannel to **`xterm.js` (`MIT`)** in Web/Desktop clients — zero third-party terminal multiplexer required (gated behind `CAP_TERMINAL`).
- **Optional Screen Annotations (Draw Overlay):** Lightweight ephemeral vector strokes for Remote Assist mentoring (`View Only` helper can circle UI elements without taking mouse control).
- **Enhanced Tier-1 Privacy Screen (Hardening):** Alongside `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`, explicitly **suppress Windows IME candidate popups** and hide/guard the local physical hardware cursor so typed text and cursor location cannot leak visually on physical monitors during Curtain Mode.

---

## 9. Explicitly Excluded Non-Goals

To preserve Apache-2.0 freedom, minimal attack surface, and zero-trust privacy, the following are **intentionally excluded**:
- Third-party telemetry, crash clouds, analytics, ads, marketing banners, or real-name identity verification.
- Bundling, vendoring, or linking **GPL-3.0 USB/IP drivers** (`usbipd-win`, VirtualBox-derived USB drivers) — use Port Mapping `TCP:3240` with user-installed upstream tools instead.
- Bundling third-party admin binaries like `PsExec64.exe` (Session 0 `rnova-broker.exe` already manages worker launches cleanly via native Win32 APIs).
- Legacy Qt 5 / WebView2 JS-bridge desktop UI architecture (replaced by native D3D11/`egui` or Tauri v2 dashboard + lightweight standalone Web PWA).
