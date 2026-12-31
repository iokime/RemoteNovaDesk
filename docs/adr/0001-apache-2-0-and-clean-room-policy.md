# ADR 0001: Apache-2.0 Licensing & Strict Clean-Room Policy

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
RemoteNovaDesk must be 100% open-source, freely modifiable, and safe for unrestricted commercial adoption, while remaining legally clean against reverse-engineering or copyleft contamination.

## Decision
1. License the entire RemoteNovaDesk repository under **Apache License, Version 2.0**.
2. Enforce a strict **clean-room engineering policy** ([CLEAN_ROOM.md](../../CLEAN_ROOM.md)) allowing only public standards/RFCs, official vendor APIs, and permissively licensed OSS dependencies.
3. Enforce DCO 1.1 (`git commit -s`), `cargo-deny` ([deny.toml](../../deny.toml)), and automated CI clean-room hygiene checks.
4. Exclude all strong-copyleft components (`GPL-*`, `AGPL-*`, including RustDesk, Sunshine, Apollo, Aspia, `usbipd-win`, GPL FFmpeg, `x264`, `x265`, and `Slint`).

## Alternatives Considered
- **MIT:** Simpler, but omits the explicit §3 patent grant/retaliation clause and §6 trademark clause important for a multimedia/networking project.
- **AGPL-3.0 / GPL-3.0:** Would allow forking RustDesk or Sunshine/Apollo, but violates the requirement for unrestricted commercial derivative works without copyleft.

## Consequences
- **Positive:** Maximum enterprise/commercial adoption, explicit patent hygiene, zero copyleft surprises.
- **Tradeoffs:** Clean-room implementation takes longer than forking an existing GPL/AGPL remote desktop; MS-PL driver components remain isolated as optional external installers.
