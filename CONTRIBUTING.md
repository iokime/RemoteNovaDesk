# Contributing to RemoteNovaDesk

Thank you for your interest in contributing to **RemoteNovaDesk**! We welcome thoughtful RFCs, security reviews, documentation improvements, and (starting in Phase 1) clean-room implementations across Rust, TypeScript, and Kotlin.

---

## 1. Prerequisites & Rules

Before opening a pull request, please read:
- [CLEAN_ROOM.md](CLEAN_ROOM.md) — **Binding** clean-room engineering & IP hygiene rules.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards.
- [docs/licensing/LICENSE_MATRIX.md](docs/licensing/LICENSE_MATRIX.md) — Approved vs. excluded dependency licenses.
- [docs/rfcs/README.md](docs/rfcs/README.md) — RFC-first process for protocol and architecture changes.

---

## 2. Developer Certificate of Origin (DCO 1.1)

RemoteNovaDesk uses the **DCO** instead of a CLA. By signing off your commits, you certify that you have the legal right to submit the contribution under **Apache-2.0** and that it complies with our clean-room policy.

Always commit with `-s`:

```bash
git commit -s -m "docs: clarify DTLS fingerprint validation"
```

This appends:

```text
Signed-off-by: Your Name <you@example.com>
```

---

## 3. Workflow

1. **Check Open Issues / RFCs:** Significant architectural, cryptographic, or wire-protocol changes require an RFC under `docs/rfcs/` or an ADR under `docs/adr/` before implementation.
2. **Fork & Branch:** Create a descriptive feature branch from `main` (e.g., `docs/rfc-0001-signaling`, `feat/rnova-proto`).
3. **SPDX Headers:** New original source files should begin with:
   ```text
   // SPDX-License-Identifier: Apache-2.0
   ```
4. **Keep Licenses Permissive:** New Rust dependencies must pass [deny.toml](deny.toml). Do **not** introduce GPL, AGPL, LGPL static-link, or proprietary dependencies.
5. **Run Checks Locally:**
   - Ensure no forbidden binaries or private notes are staged (`git status`).
   - Run formatters/linters/tests applicable to your change (`cargo fmt`, `cargo clippy`, `cargo deny check`, web/android lints once code lands).
6. **Open a Pull Request:** Fill out all checkboxes in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).

---

## 4. Security-Sensitive Changes

Changes touching cryptography, signaling handshakes, TPM/StrongBox/WebCrypto key storage, Windows Session 0 privilege separation, input injection, or TURN SSRF rules require heightened review and negative/adversarial test cases. Please do **not** disclose unpatched vulnerabilities in public PRs or issues — use [SECURITY.md](SECURITY.md).
