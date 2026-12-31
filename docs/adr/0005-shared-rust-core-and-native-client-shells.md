# ADR 0005: Shared Rust Core & Thin Native Client Shells

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
Clients must span Windows, Android, and Web Browsers while achieving sub-frame 120–144 Hz rendering latency, clean hardware keystore integration, and manageable long-term maintenance under Apache-2.0.

## Decision
1. Place protocol, cryptography, WebRTC (`str0m`), jitter buffer, and input framing inside a shared Rust crate (`rnova-core`).
2. Build **thin native platform shells** over `rnova-core`:
   - **Windows Client:** `winit` + D3D11 Flip Model (`ALLOW_TEARING`, Independent Flip) + `egui` HUD (or optional Tauri v2 dashboard spawning a separate native D3D11 stream `HWND`).
   - **Android Client:** Kotlin + Jetpack Compose + `jni` (`MIT OR Apache-2.0`) passing compressed access units to Async `MediaCodec` (`KEY_LOW_LATENCY=1`) → `SurfaceView`, keeping `AndroidKeyStore` P-256 signing inside Kotlin/StrongBox.
   - **Web PWA:** Lightweight standalone TypeScript (~150–400 KB), zero third-party runtime deps, WebRTC `<video>` default + optional Chromium WebCodecs/WebGPU.

## Alternatives Considered
- **Flutter across all 3 platforms:** Adds +1–2 compositor frames on Windows (ANGLE composition) and Android (`SurfaceTexture`), multi-MB WASM payload on Web, and still requires writing 3 native plugins for DXGI, `MediaCodec`, Raw Input, and Pointer Lock.
- **Slint:** Disqualified due to GPLv3 / mandatory branding in Royalty-Free tier.

## Consequences
- **Positive:** Best possible 120–144 Hz latency, tiny binaries/PWA payload, clean zero-copy hardware video paths, pure Apache-2.0/MIT dependencies.
- **Tradeoffs:** Small UI shells maintained separately per platform (launcher, settings, soft-key overlay).
