# ADR 0002: WebRTC (`str0m` + `dimpl` + `aws-lc-rs`) & Untrusted €4/mo VPS Signaling

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
RemoteNovaDesk must connect a Windows Host to **Windows, Android, and Web Browser** clients with 40–80 Mbps / 120 FPS media, direct P2P hole-punching, and minimal server cost (~€4/mo, 1 vCPU / 1 GB RAM).

## Decision
1. Use **WebRTC** as the universal transport (only NAT-traversing UDP/SRTP + DataChannel transport natively supported in all browsers).
2. Standardize on **`str0m` + `dimpl` (DTLS 1.2/1.3) + `aws-lc-rs`** (Rust, Sans-I/O, MIT/Apache-2.0/ISC) for host and native clients, avoiding deprecated `str0m-wincrypto`.
3. Pair `str0m` with modular permissive NAT crates: `portmapper` (`igd-next` + `crab_nat`), `rtc-stun`/`stun-rs`, `rtc-turn`, `if-addrs`, and `mdns-sd`.
4. Build `rnova-signal` in **Rust (`axum 0.8` + `tokio` + `dashmap` + embedded STUN)** with zero persistence, TLS 1.3 via Caddy, strict P2P default, and optional Stage-2 BYO-TURN / rate-limited emergency `coturn`/`eturnal`.

## Alternatives Considered
- **Google `libwebrtc`:** 30–70 MB binary bloat, GN/Ninja pain, LGPL FFmpeg trap with `rtc_use_h264=true`, conferencing-tuned BWE fights 80 Mbps.
- **`libdatachannel`:** Lacks internal GCC/TWCC congestion controller and ICE-TCP under `libjuice`.
- **`webrtc-rs`:** Strong runner-up with built-in STUN/TURN/FlexFEC; slightly heavier pre-1.0 churn vs `str0m` Sans-I/O hot path.
- **QUIC / Iroh only:** Excellent native-to-native, but cannot run raw P2P UDP in web browsers.

## Consequences
- **Positive:** Tiny binaries (~2–5 MB), full 40–80 Mbps zero-copy pre-encoded frame feeding, ~340–445 MB RAM for 20,000 idle hosts on a €4 VPS.
- **Tradeoffs:** Requires ~600 LOC of external ICE/STUN/portmapper glue around `str0m`.
