# RemoteNovaDesk — Security & Cryptography Threat Model

> **Core Security Invariant:** Even a **root-compromised signaling/TURN VPS** (full disk/RAM access, active packet injection/modification/drop/replay/reflection, and bogus certificate generation) MUST NOT be able to authenticate to any Windows host, execute a Man-in-the-Middle attack on DTLS-SRTP media or SCTP DataChannels, inject input, decrypt traffic, or roll back a host's Certificate Revocation List (`CRL`).

---

## 1. WebRTC E2EE Against an Untrusted Signaling Server

### 1.1 Why Naive WebRTC (and SFrame Alone) Fail

- **Default WebRTC:** Relies on `a=fingerprint` attributes carried in SDP through the signaling server. A compromised VPS can swap both DTLS fingerprints in transit and transparently terminate two DTLS sessions — reading all video, audio, clipboard, and **injecting arbitrary keyboard/mouse events**.
- **SFrame / `RTCRtpScriptTransform` Alone (RFC 9605):** **Rejected as primary E2EE** because SFrame only encrypts **RTP media tracks**. **SCTP DataChannels (keyboard, mouse, clipboard, file transfers) are NOT protected by SFrame**, leaving full remote execution exposure if DTLS isn't authenticated. SFrame remains strictly optional for any future untrusted multi-viewer SFU feature.

### 1.2 Chosen Protocol: Hybrid Three-Layer Authenticated Tunnel + DTLS Binding

Because TURN relays forward opaque UDP datagrams without terminating DTLS, **authenticated DTLS-SRTP + SCTP-over-DTLS is true end-to-end encryption** — even over an untrusted TURN relay.

#### Layer 1 — Ephemeral X25519 Noise Tunnel + Hardware ECDSA P-256 SIGMA Auth

Windows TPM 2.0 (`MS_PLATFORM_CRYPTO_PROVIDER`) and Android StrongBox do **not** natively support X25519/ECDH static secret agreements. Therefore, RemoteNovaDesk uses a **3-message SIGMA-style handshake over an ephemeral X25519 Noise tunnel** (`snow >= 0.10.2`, avoiding `RUSTSEC-2026-0626`), binding hardware **ECDSA P-256** signatures to the Noise handshake hash `h`:

```text
Msg 1 (Client -> Host via untrusted WSS):
  e_c || session_nonce (16B) || proto_version

Msg 2 (Host -> Client via untrusted WSS):
  e_h, ee, Enc(
    HostCert || host_dtls_fp (SHA-256) || dtls_role="passive" ||
    Sig_HW_Host(h_2 || "RND-v1-host" || host_dtls_fp || e_c)
  )

Msg 3 (Client -> Host via untrusted WSS):
  Enc(
    ClientCert || client_dtls_fp (SHA-256) || dtls_role="active" ||
    stapled_CRL_vN ||
    Sig_HW_Client(h_3 || "RND-v1-client" || client_dtls_fp || host_dtls_fp)
  )
```

- All subsequent SDP offers, SDP answers, and trickle ICE candidates travel **strictly as ciphertext** inside the Noise AEAD transport tunnel (`ChaCha20-Poly1305` / `AES-256-GCM`). The VPS never sees LAN IPs, codecs, or DTLS fingerprints.
- *Optional identity-hiding variant:* If hiding `HostCert` from passive observers on Msg 2 is required, run `Noise_XX` with TPM-wrapped software X25519 static keys and still bind a hardware ECDSA P-256 signature over `get_handshake_hash()` (`h`) in the first encrypted message.

#### Layer 2 — Strict DTLS Fingerprint Pinning & Role Locking

- Generate a **fresh ephemeral ECDSA P-256 DTLS certificate per session** (max 24h TTL) on both endpoints (`RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" })` in browsers; `str0m` + `dimpl` ephemeral cert on Windows/Android). Never reuse long-term identity keys as DTLS certificates.
- Before calling `setRemoteDescription`, parse decrypted SDP and enforce:
  1. **Exactly one** `a=fingerprint:sha-256 <hex>` attribute across the entire SDP (reject `sha-1` and multiple-fingerprint smuggling).
  2. Constant-time match (`subtle::ConstantTimeEq`) against the Layer-1 authenticated `host_dtls_fp` / `client_dtls_fp`.
  3. Hard-locked DTLS roles: **Host = `a=setup:passive`, Client = `a=setup:active`** (reject `actpass` in answers).
- Enforce DTLS 1.2+ AEAD cipher suites (prefer DTLS 1.3 RFC 9147 when supported; retain DTLS 1.2 AEAD baseline for cross-browser interop).

#### Layer 3 — Post-DTLS Channel-Binding Confirmation & Optional Control-DC AEAD

- Immediately when SCTP DataChannel `"control"` opens — **before capturing a single video frame or accepting a single input packet** — both endpoints exchange:
  ```text
  tag_role = HMAC-SHA256(
    HKDF(noise_ck, "RND-v1-dc-confirm"),
    h || role || client_dtls_fp || host_dtls_fp
  )
  ```
- Optional defense-in-depth: encrypt control/input/clipboard frames with `HKDF(noise_ck, "RND-v1-ctrl-aead")` using strict 64-bit monotonic counter nonces + 1-byte direction prefix.

### 1.3 Attack Vector & Mitigation Matrix

| Attack Vector | Mitigation |
| :--- | :--- |
| **Signaling Replay** | Fresh 256-bit ephemeral X25519 keys (`e_c`, `e_h`) per session; host caches recent `e_c` for 120s in RAM and rejects timestamps skewed > ±60s. |
| **DTLS Fingerprint Substitution** | Fingerprints are signed inside Noise transcript `h` by hardware ECDSA P-256 keys and verified directly in DTLS handshake callback. |
| **Multi-Fingerprint Smuggling / Hash Downgrade** | Strict SDP parser requires count(`a=fingerprint`) == 1 and algorithm == `sha-256`. |
| **Reflection Attack** | Domain-separated strings (`"RND-v1-host"` vs `"RND-v1-client"`), directional Noise `Split()` keys, asymmetric DTLS roles. |
| **Unknown Key-Share / Misbinding** | Both `host_device_id`, `client_device_id`, `HostCert`, `ClientCert`, and `h` bound into signatures & post-DTLS MAC. |
| **Active/Passive Role Swap (RFC 8122)** | Hard-enforce Host=`passive`, Client=`active`; reject `actpass` in answers. |
| **Silent Relay / Fake ICE Candidate Injection** | ICE candidates are AEAD-encrypted inside Noise; UI displays verified ICE pair status (`Direct P2P` vs `Relayed via TURN`). |
| **Unauthenticated Input Race** | Host input injector remains locked (`Unauthenticated`) until both Noise auth and post-DTLS HMAC confirmation succeed. |

---

## 2. Hardware-Backed Key Storage (Cross-Platform)

### 2.1 Why ECDSA P-256 Is the Mandatory Identity Curve

| Platform / Store | ECDSA P-256 (`secp256r1`) | Ed25519 | ECDH P-256 / X25519 |
| :--- | :---: | :---: | :---: |
| **Windows TPM 2.0** (`MS_PLATFORM_CRYPTO_PROVIDER`) | **YES — Universal HW** | NO (`NTE_NOT_SUPPORTED`) | NO / Unreliable |
| **Android Keystore — TEE** | **YES — API 23+** | Fragmented (JCA API 35+ only) | Fragmented |
| **Android Keystore — StrongBox** | **YES — API 28+ Mandatory** | NO / Optional | Optional |
| **Web Crypto API** (`extractable: false`) | **YES — Universal** + WebRTC DTLS | `crypto.subtle` only (DTLS rejects Ed25519) | Baseline X25519 (2025+) |

**Decision:** Standardize on **ECDSA P-256 (SHA-256)** for all persistent device identities, certificates, and DTLS certificates. Use **ephemeral X25519** in zeroized RAM strictly for Noise forward-secret key exchange.

### 2.2 Platform Storage Rules

1. **Windows Host (`NT AUTHORITY\SYSTEM` Broker):**
   - Open `MS_PLATFORM_CRYPTO_PROVIDER` via CNG (`NCryptOpenStorageProvider`).
   - **MUST** pass `NCRYPT_MACHINE_KEY_FLAG` to both `NCryptCreatePersistedKey` and `NCryptOpenKey` (persists in machine store bound to TPM SRK).
   - Apply explicit `NCRYPT_SECURITY_DESCR_PROPERTY` DACL before `NCryptFinalizeKey`: `SYSTEM` (Full), `Administrators` (Read/Delete), standard users denied.
   - Fallback when no TPM 2.0 exists (older VM / disabled fTPM): `MS_KEY_STORAGE_PROVIDER` + `NCRYPT_MACHINE_KEY_FLAG` + strict DACL, displaying a clear `"Software KSP (No TPM)"` status badge in Host UI.
2. **Windows Client (`CurrentUser`):**
   - Omit `NCRYPT_MACHINE_KEY_FLAG` (per-user TPM key). Optionally require Windows Hello / `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` on connect.
3. **Android Client (StrongBox → TEE Fallback):**
   - `KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)` with `secp256r1`, `DIGEST_SHA256`, `setIsStrongBoxBacked(true)`, optional biometric gating (`setUserAuthenticationRequired(true)` + `AUTH_BIOMETRIC_STRONG`).
   - Catch `StrongBoxUnavailableException` and fall back to TEE; verify via `KeyInfo.getSecurityLevel()`.
   - Keep signing strictly inside Kotlin/AndroidKeyStore (pass only 32-byte digest out of Rust over `jni`).
4. **Web Browser (`extractable: false` + WebAuthn PRF):**
   - Store opaque `CryptoKey` objects in **IndexedDB** (never `localStorage` or cookies).
   - Feature-detect `PublicKeyCredential.getClientCapabilities("public-key")` for `"prf"`.
   - When PRF is available (Chrome/Edge, Firefox, Safari 18+, Win11 Hello 24H2+, YubiKey 5), derive a 256-bit wrapping key via `HKDF-SHA256(prf_output, vault_salt, "RND-v1-browser-vault")` with `userVerification: "required"` to unwrap the browser's short-TTL delegated ECDSA P-256 key; wipe raw unwrapped bytes immediately after `importKey(..., extractable: false)`.
   - Fallback when PRF is unavailable: **Ephemeral Session Mode** (default) or Argon2id passphrase-wrapped vault.

---

## 3. Browser Threat Model & Origin Separation

Serving the Web PWA from the same untrusted signaling VPS completely breaks E2EE: a compromised VPS delivers malicious JS that abuses even `extractable: false` keys as a live signing oracle and exfiltrates frames/keystrokes. Note that SRI (`integrity=`) does **not** protect the root HTML document served by a compromised origin.

**Mandatory Mitigations:**
1. **Separate Origin & Immutable Static Hosting:** Never serve the Web PWA from the signaling VPS. Host static builds on independent read-only infrastructure (e.g., GitHub Pages / Cloudflare Pages with signed tags + SLSA provenance + branch protection). The VPS runs only `wss://relay.example.com`.
2. **Hardened Headers (No Runtime Third-Party Deps):**
   ```http
   Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob:; connect-src wss://relay.example.com; media-src blob:; worker-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script';
   Cross-Origin-Opener-Policy: same-origin
   Cross-Origin-Embedder-Policy: require-corp
   Cross-Origin-Resource-Policy: same-origin
   ```
3. **Least-Privilege, Short-TTL Browser Certs:** The **Owner Root Key MUST NEVER exist in a browser**. Browsers only receive delegated certificates with default **1–24h TTL**, host-scoped allowlists, and restricted capability bitmasks (e.g., deny `CAP_ADMIN`, `CAP_PAIR`, `CAP_SECURE_DESKTOP`).
4. **Ephemeral Kiosk Mode:** For shared/borrowed computers, generate an in-memory-only ECDSA P-256 keypair authorized for a single session via QR/SPAKE2+ approval; wipe on `pagehide` or idle timeout.

---

## 4. Multi-PC Fleet Pairing & Zero-Trust Revocation

### 4.1 Hybrid Bootstrapped Fleet PKI

- **Bootstrap (Pairwise):** Add a new host (or one-off browser session) via **SPAKE2+ (RFC 9383)** QR code (`rnd://pair?v=1&host_id=...&relay=...&s=<128-bit>&fp=...`). Manual 8-digit PIN fallback is strictly rate-limited (**3 attempts / 15 min** + exponential lockout).
- **Daily Fleet Scale:** Owner holds an **Owner Root Key** (`SK_root`, kept offline / YubiKey / primary Android StrongBox / Argon2id paper seed — **never in browsers**). Each host pins `PK_root` once ($O(N + M)$ enrollment instead of $O(N \times M)$).

### 4.2 Compact Delegated Certificates (`COSE_Sign1` / Canonical CBOR)

Avoids X.509 ASN.1 parser vulnerabilities. Deterministic CBOR map (RFC 8949 §4.2) signed by `SK_root`:
- `version` (`u8 = 1`)
- `cert_id` (`u64`, strictly monotonic per owner)
- `subject_device_id` (`[u8; 16]`)
- `subject_pubkey` (`[u8; 33]`, compressed SEC1 P-256)
- `device_class` (`OwnerAdmin | NativeClient | BrowserPersistent | BrowserEphemeral`)
- `allowed_hosts` (`Any | List(Vec<[u8; 16]>)`)
- `capabilities` (`u32` bitmask: `VIDEO | AUDIO | INPUT | CLIPBOARD | FILES | SECURE_DESKTOP | ADMIN | PAIR`)
- `not_before`, `not_after` (`i64` Unix sec — Browser ≤24h, Native 14–30d auto-renewed)
- `min_crl_epoch` (`u64`)

### 4.3 Four-Layer Anti-Rollback & Anti-Censorship Revocation

1. **Monotonic `max_seen_crl_epoch` on Host:** Stored in `%ProgramData%\RemoteNovaDesk\trust_state.bin` (`SYSTEM`-only DACL). Host rejects any signed CRL with `epoch < max_seen_crl_epoch`.
2. **Client-Stapled & Peer-Gossiped CRLs:** Every legitimate client staples its latest signed `CRL_vN` inside Noise Msg 3. Even if the VPS drops or censors CRL endpoints, legitimate connections update hosts automatically.
3. **Short Certificate TTLs:** Bounds compromise window even if a host is completely isolated from CRLs by a hostile VPS.
4. **Optional `strict_crl_freshness` & Local Emergency Block:** High-security hosts can reject unattended access if `now > crl.next_update + grace_period`, plus local CLI/UI revocation.

### 4.4 Two-Plane Account Authentication & Zero-Knowledge E2EE Key Vault

When optional account login (`AUTH_MODE=accounts`) is enabled on the VPS — supporting **Google OIDC + PKCE**, **Email OTP** (SMTP/`lettre`), and opt-in **SMS OTP** webhook — it operates strictly on **Plane A (Discovery & Vault Fetch)**. Account login **never** grants access to a Windows Host by itself.

- **Google OIDC Backend Exchange:** Because Google enforces `client_secret` even with PKCE, `rnova-signal` exchanges the authorization code server-side (`GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` env vars), keeping open-source client binaries secret-free.
- **Email & SMS OTP Defenses:** CSPRNG 6–8 digit codes stored strictly as `HMAC-SHA256`, 10-min TTL, max 3 attempts, `tower_governor` rate limits, constant-time generic responses. **SIM-swap warning:** SMS OTP is opt-in and can only retrieve opaque ciphertext.
- **Zero-Knowledge Key Vault Unlock:** Decrypting the cloud vault requires **Master Passphrase (`Argon2id` `m=64 MiB, t=3, p=1` + `AES-256-GCM`)**, **WebAuthn PRF Passkey/YubiKey**, OR **QR/SPAKE2+ approval from an already-trusted device**. `SK_root` is never unwrapped inside a browser.

Full specification: [docs/architecture/auth-and-features.md](../architecture/auth-and-features.md) · [ADR 0006](../adr/0006-two-plane-account-auth-and-e2ee-key-vault.md).

---

## 5. Windows Host OS Security (3-Process Privilege Separation)

```text
1. rnova-net.exe     (AppContainer / Low IL / LOCAL SERVICE)
   - ALL network sockets, WSS, Noise, str0m/dimpl/SDP/ICE parsing
   - ZERO filesystem/registry writes, ZERO desktop handles
   - Talks to Broker ONLY via SDDL-restricted Named Pipe + PID verification

2. rnova-broker.exe  (Session 0 NT AUTHORITY\SYSTEM — Minimal TCB)
   - NO network sockets, NO WebRTC/SDP/codec parsers
   - Holds TPM 2.0 machine ECDSA P-256 handle
   - Verifies DelegatedCerts, CRL epochs, capabilities
   - Spawns session workers, runs SendSAS(FALSE), triggers fail-closed auto-lock
   - Maintains CCD display-topology crash failsafe watchdog
   - Writes tamper-evident BLAKE3 hash-chained audit.jsonl + Windows Event Log

3. rnova-desktop.exe (Active Console Session 1+)
   - Normal desktop: spawned via WTSQueryUserToken + CreateProcessAsUserW as user
     with Authenticode uiAccess="true" (crosses UIPI without running as SYSTEM)
   - Secure Desktop (Winlogon/UAC): ONLY when desktop switches AND client cert
     holds CAP_SECURE_DESKTOP, Broker launches a minimal isolated shim bound via
     OpenInputDesktop + SetThreadDesktop, torn down immediately on exit
```

- **Named Pipe Hardening:** `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`, explicit SDDL DACL allowing only `SYSTEM` and spawned child SID, plus `GetNamedPipeClientProcessId` validation.
- **Fail-Closed Auto-Lock on Disconnect:** On *any* disconnect, timeout, or `rnova-net.exe` crash (after configurable 0–10s grace period): instruct `rnova-desktop.exe` to call `LockWorkStation()` (Event ID 4800), falling back to `WTSDisconnectSession()` (Event ID 4779) if the worker is unresponsive.
- **Privacy Screen (Curtain Mode):**
  - *Tier 1 (no driver):* Fullscreen black overlay with `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` (`uiAccess="true"` for Z-order), explicit suppression of **Windows IME candidate popups** and local physical hardware cursor visibility (preventing typed text leaks), plus `Ctrl+Alt+Del` owner emergency kill-switch.
  - *Tier 2 (high assurance / headless):* Virtual Display Driver (IddCx) + disable physical monitor paths via CCD API, with Session 0 crash-failsafe restore.
- **Tamper-Evident Local Audit Logging:** Broker logs auth successes/failures, pairing events, CRL epoch updates, Secure Desktop access, privacy toggles, disconnects, and auto-locks into Windows Event Log/ETW AND `%ProgramData%\RemoteNovaDesk\audit.jsonl` chained with `BLAKE3(prev_hash || canonical_entry)` + periodic TPM P-256 checkpoints.

---

## 6. Audited Permissive Crypto & Security Libraries

| Layer | Library | License | Critical Security Notes |
| :--- | :--- | :--- | :--- |
| **WebRTC / DTLS** | `str0m` + `dimpl` + `aws-lc-rs` | MIT / Apache-2.0 / ISC | Avoid deprecated `str0m-wincrypto` (lacks DTLS 1.3). |
| **Noise Tunnel** | `snow >= 0.10.2` | MIT OR Apache-2.0 | **Pin `>= 0.10.2`** to avoid `RUSTSEC-2026-0626` (`CipherState` rollback leak); drop `HandshakeState` on any error. |
| **ECDSA P-256** | `p256` / `ecdsa` | MIT OR Apache-2.0 | Enforce low-S normalized signatures against malleability. |
| **Ephemeral DH** | `x25519-dalek` | MIT OR Apache-2.0 | Always verify `shared_secret.was_contributory()`. |
| **AEAD / KDF / Hash** | `chacha20poly1305`, `aes-gcm`, `sha2`, `hkdf`, `blake3`, `argon2` | MIT / Apache-2.0 / CC0 | Monotonic nonces + explicit domain separation. |
| **PAKE Pairing** | `spake2plus` / `pakery-spake2plus` (RFC 9383) | MIT OR Apache-2.0 | No standalone formal audit yet — confine strictly to 5-min TTL, max 3-attempt QR/PIN pairing. |
| **Certs / CBOR** | `coset` + `ciborium` | Apache-2.0 | Canonical RFC 8949 encoding; reject trailing bytes. |
| **Memory Safety** | `zeroize` + `subtle` | MIT / Apache-2.0 / BSD-3 | Wrap secrets in `Zeroizing<T>`; `ConstantTimeEq` for all tags/fingerprints. |
| **Web Ephemeral** | Web Crypto + `@noble/curves`, `@noble/ciphers`, `@noble/hashes` | Built-in / MIT | Cure53-audited; never store long-term keys in JS heap. |
| **Android HW** | `AndroidKeyStore` + `androidx.biometric` + optional `Tink` | Apache-2.0 | StrongBox → TEE fallback; P-256 only. |
