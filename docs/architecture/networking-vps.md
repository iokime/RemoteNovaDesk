# RemoteNovaDesk — P2P Networking & €4/mo VPS Signaling Blueprint

> **Goal:** Run the signaling plane on a **1 vCPU / 1 GB RAM VPS (~€4/month)** with **zero media traffic on the VPS** under default P2P operation, supporting **40–80 Mbps / 120 FPS** video across Windows, Android, and Web Browsers — 100% Apache-2.0 / MIT / BSD compatible.

---

## 1. WebRTC Stack Selection (Host & Native Clients)

| Criterion | **`str0m` + `dimpl` + `aws-lc-rs`** (Winner) | `webrtc-rs` (`rtc`/`webrtc` 0.21) | `libdatachannel` | Google `libwebrtc` |
| :--- | :--- | :--- | :--- | :--- |
| **License** | **MIT / Apache-2.0 / ISC** | MIT / Apache-2.0 | MPL-2.0 (`libnice` trap: LGPL) | BSD-3 (`rtc_use_h264` trap: LGPL FFmpeg) |
| **Pre-encoded 40–80 Mbps / 120 FPS** | **Excellent** (direct NALU/OBU feed, zero threads/hops, H.264/HEVC/AV1) | Very Good (slight async hop unless raw `rtc`) | Poor (bursts wreck Wi-Fi) | Friction-heavy (tuned for 1–8 Mbps calls) |
| **GCC / TWCC / REMB / Pacer** | **Mature** (`LeakyBucketPacer` + BWE callbacks) | Complete (`rtc-interceptor` + FlexFEC) | **Missing** (no GCC/TWCC!) | Reference (fights >20 Mbps defaults) |
| **DataChannels (PR-SCTP)** | Full (`unordered`, `max_retransmits: 0`) | Full | Full (`usrsctp`) | Full (`dcsctp`) |
| **STUN / TURN / ICE-TCP / mDNS** | External glue (~600 LOC, reuse `rtc-stun`/`rtc-turn`/`mdns-sd`) | Batteries included | No ICE-TCP under `libjuice` | Batteries included |
| **Binary Size (Stripped)** | **~2–5 MB** | ~5–9 MB | ~3–6 MB | **+20–70 MB** |
| **Build Complexity** | **Easy** (Cargo + `aws-lc-rs`) | Easy (Cargo) | Moderate–Hard (C++/CMake) | Painful (GN/Ninja `depot_tools`) |

**Selected Stack:** **`str0m` + `dimpl` (DTLS 1.2/1.3) + `aws-lc-rs`** consistently across Windows and Android (provides DTLS 1.3 readiness and ARMv8 hardware AES-GCM assembly for sustained 80 Mbps SRTP). Avoid deprecated `str0m-wincrypto` (lacks DTLS 1.3). Use Windows CNG strictly for TPM 2.0 ECDSA P-256 identity keys.

**Browser Interop Tuning:**
- Negotiate codec order `AV1 → HEVC → H.264` (Firefox WebRTC lacks native HEVC).
- Set `maxBitrate: 80_000_000`, `maxFramerate: 120`, `b=AS:80000`, `x-google-max-bitrate=80000;x-google-start-bitrate=15000`.
- Two DataChannels: `"input-rt"` (`ordered: false, maxRetransmits: 0`) for 1000 Hz mouse deltas; `"control"` (`ordered: true`) for keyboard, presets, cursor, clipboard, and files.

---

## 2. Maximizing Direct P2P Success Rate (90–95%+ Without TURN)

1. **Dual-Stack IPv6 ICE (Top CGNAT Killer):** Bind separate IPv4 (`0.0.0.0:port`) and IPv6 (`[::]:port`, `IPV6_V6ONLY=true`) sockets. Gather global unicast IPv6 candidates (exclude link-local `fe80::/10`, temporary deprecated, Teredo/6to4). Mobile 4G/5G networks behind strict IPv4 CGNAT routinely assign routable IPv6 `/64` addresses where ICE punches stateful firewalls cleanly.
2. **Host-Side Automatic Port Mapping (`portmapper`):** Use `n0-computer/portmapper` (**MIT OR Apache-2.0**) orchestrating `igd-next` (**MIT**, UPnP IGDv1/v2 + IPv6 pinholing) and `crab_nat` (**MIT OR Apache-2.0**, PCP RFC 6887 + NAT-PMP RFC 6886). Opening **one** UDP port on the Host router lets **even Symmetric/CGNAT clients connect directly P2P**! Bind reusable UDP port (default `48000`), renew leases every 900s (1800s TTL).
3. **Tiered Trickle ICE (RFC 8838):**
   - `t=0 ms`: LAN IPv4/IPv6 `host` + cached UPnP/PCP external mapped candidate.
   - `t=20–80 ms`: Dual-STUN IPv4/IPv6 `srflx` candidates.
   - `t=50–150 ms`: Passive `ICE-TCP` candidates.
   - Stage-2 ONLY (~4–6s timeout): ICE Restart with TURN `relay` candidates (if configured).
4. **LAN Direct & mDNS `.local`:** Enumerate LAN interfaces via `if-addrs` and run `mdns-sd` (or `rtc-mdns`) on Host to resolve browser-masked `<uuid>.local` candidates bidirectionally.
5. **Two-Server STUN NAT Self-Detection (Zero Extra VPS IPs):** Query both the embedded VPS STUN (`stun:<vps>:3478`) and a public anycast STUN (`stun:stun.cloudflare.com:3478`) from the same local socket. Matching external ports = Cone NAT; differing ports = Symmetric/CGNAT → immediately surface diagnostic badge & Remediation tip.
6. **ICE-TCP Fallback (RFC 6544):** Host listens passively on TCP; when nominated over strict corporate UDP-blocking firewalls, automatically degrade to 10–15 Mbps / 60 FPS and coalesce mouse input to 125–250 Hz to avoid TCP head-of-line stalls.

---

## 3. Realistic CGNAT Failure Matrix & Graceful Fallback

| Host \ Client | Direct / UPnP / Static Port | Cone NAT (EIM) | Symmetric / CGNAT (IPv4-only) | UDP-Blocked Firewall |
| :--- | :---: | :---: | :---: | :---: |
| **Direct / UPnP / PCP** | ~99% P2P | ~99% P2P | **~95%+ P2P** | ICE-TCP / TURNS:443 |
| **IPv6 Dual-Stack (both)** | ~95–98% P2P | ~95–98% P2P | **~95%+ IPv6 P2P** | TURNS:443 |
| **Cone NAT (no UPnP)** | ~99% P2P | ~90–95% P2P | ~15–40% | TURNS:443 |
| **Symmetric / CGNAT (IPv4)** | ~95%+ P2P | ~15–40% | **~0% → TURN needed** | TURNS:443 |

**Architecture: Strict P2P Default + Optional Two-Stage TURN:**
- **Default:** `iceServers: [STUN_ONLY]`. Zero media ever hits the VPS.
- **Tier 1 (BYO-TURN):** Users may supply any `turn:`/`turns:host:443?transport=tcp` URI. Best zero-ops option: **Cloudflare Realtime TURN** (1 TB/mo free egress, 330+ PoPs; ~555 hrs/mo at 4 Mbps). Best OSS self-host: **`coturn`** (`BSD-3-Clause`) or **`eturnal`** (`Apache-2.0`).
- **Tier 2 (Optional Emergency Relay):** Signaling server issues ephemeral HMAC-SHA1 TURN REST credentials (`TTL=600s`) **only** after Stage-1 P2P fails, with hard `coturn` caps: `max-bps=500000` (4 Mbps), `user-quota=2`, `total-quota=50`, `no-multicast-peers`, `no-loopback-peers`, and strict `denied-peer-ip` SSRF blocking for all RFC 1918 / loopback / link-local / ULA ranges.
- **Honest UI Badge:** Green `Direct P2P (LAN/IPv6/UDP · X ms)` vs. Amber `Relayed via TURN (Capped 4 Mbps · X ms)`.

---

## 4. Signaling Server Architecture (`rnova-signal` — Rust `axum 0.8`)

Chosen over Go for tighter per-socket memory (**~4–8.5 KB** vs 8–15 KB), no GC pauses, ~10 MB static `musl` container image, and direct workspace sharing of `rnova-proto` + `rnova-crypto`.

- **Dual Server Modes (`AUTH_MODE`):**
  - **`AUTH_MODE=none` (Default — Zero Persistence / Zero Secrets):** Pure in-memory `DashMap<HostId, HostEntry>` where `HostId = base58(blake3(pubkey)[..16])`. No database, no Redis, no disk logs of IPs/SDPs.
  - **`AUTH_MODE=accounts` (Opt-In — Embedded SQLite WAL):** Adds embedded **SQLite** via `sqlx` (`MIT OR Apache-2.0`, zero external DB container) storing strictly hashed OTP challenges, opaque session tokens, **E2EE Key Vault ciphertexts**, and **E2EE device directory metadata** (names/groups/WOL MACs). Supports **Google OIDC + PKCE** backend exchange (`openidconnect`/`oauth2`), **Email OTP** (`lettre` SMTP / HTTP webhook), and opt-in **SMS OTP** webhook. See [auth-and-features.md](auth-and-features.md).
- **Protocol (`wss://signal.example.com/v1/ws`, TLS 1.3 via Caddy):**
  1. Server emits `Challenge { nonce: [u8; 32] }`.
  2. Host responds with `HostRegister { cert_or_pubkey, sig_p256(nonce || ts) }` (verifies ECDSA P-256 statelessly in µs).
  3. Client sends `SessionOpen` + **opaque Noise/SIGMA AEAD envelopes** (`SdpOffer`, `SdpAnswer`, `IceCandidate`, `IceRestart`).
  4. Client **closes its signaling WebSocket** as soon as the P2P DataChannel opens!
- **DDoS & Abuse Hardening:**
  - `tower_governor` per-IP GCRA limits: WS upgrade `5 req/min` (burst 10); frames `40 msg/s` (burst 60); `max_message_size = 16 KiB`.
  - Trust `X-Forwarded-For` strictly from Caddy's internal Docker subnet.
  - 5-second handshake timeout; bounded `mpsc::channel(64)` per socket (drop slow consumers immediately); `max_pending_sessions_per_host = 4`; `max_global_connections = 20_000`.
  - Optional adaptive 16–18 bit Hashcash PoW on `Challenge` under flood conditions (zero CAPTCHAs).
- **Embedded STUN Server (UDP 3478, IPv4 + IPv6):** Async Tokio task using `stun-rs`/`rtc-stun`, returning `XOR-MAPPED-ADDRESS`, per-IP token bucket (~20 req/s), drops packets >256 B or non-Binding requests (<1 MB RAM, <0.5% CPU).

---

## 5. Exact Resource Budget (1 vCPU / 1 GB RAM VPS, ~€4/mo)

| Component | RAM Budget | CPU (Typical / Peak) |
| :--- | :---: | :---: |
| Linux Kernel + systemd | 110–130 MB | < 1% |
| Docker Daemon + containerd | 60–80 MB | < 1% |
| `caddy:2-alpine` (TLS 1.3 reverse proxy) | 35–50 MB | 2–10% |
| `rnova-signal` base + embedded STUN | 12–15 MB | 1–5% |
| Optional SQLite WAL (`AUTH_MODE=accounts`) | +10–15 MB | < 1% |
| **20,000 idle online Host WS connections** | 120–170 MB | 2–5% |
| Kernel socket buffers + safety headroom | **535–650 MB free** | — |
| **Total @ 20,000 Online Hosts** | **~340–460 MB / 1,024 MB** | **~10–25% of 1 vCPU** |

- **Monthly Bandwidth:** 10,000 always-online hosts + 200,000 sessions/mo ≈ **~45 GB/mo** (<5% of a typical €4/mo VPS allowance).
- See ready-to-inspect deployment files in [`server/deploy/`](../../server/deploy/README.md).
