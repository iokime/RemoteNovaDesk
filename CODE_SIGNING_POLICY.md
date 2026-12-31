# Code Signing Policy

Official tagged Windows releases signed through SignPath use the following attribution:

> **Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).**

---

## 1. Purpose & Scope

This policy governs Authenticode code signing for **RemoteNovaDesk** (`https://github.com/iokime/RemoteNovaDesk`), an open-source (**Apache-2.0**), clean-room, zero-trust peer-to-peer remote desktop application.

### Artifacts Covered by Official Signing
When SignPath Foundation signing is configured on official tagged releases (`v*`), the following Windows artifacts built exclusively on **GitHub-hosted `windows-latest` runners** by [`.github/workflows/release.yml`](.github/workflows/release.yml) are signed:

- `RemoteNovaDesk-windows-x86_64.exe` (standalone unified Client + Host executable)
- `RemoteNovaDesk-setup-windows-x86_64.exe` (Inno Setup 6 Windows installer)
- Inner Windows executables included in the installer and portable ZIP:
  - `RemoteNovaDesk.exe`
  - `rnova-broker.exe`
  - `rnova-probe.exe`
  - `rnova-net.exe`
  - `rnova-desktop.exe`
  - `rnova-signal.exe`

### Artifacts **Not** Covered
- Local developer builds, pull request artifacts, and untagged branch builds.
- Third-party libraries or external optional tools (e.g., separately installed `usbipd-win` or `ViGEmBus`).
- Non-Windows packages (Linux `rnova-signal`, Web PWA static bundle, Android APK).

---

## 2. Team Roles & Access Controls

| Role | GitHub Account | Responsibilities |
| :--- | :--- | :--- |
| **Authors / Committers** | `@iokime` | Write and commit source code with DCO sign-off (`git commit -s`). |
| **Reviewers** | `@iokime` | Review changes, CI results (`ci.yml`, `hygiene-and-clean-room.yml`, `cargo-deny`), and clean-room compliance prior to tagging. |
| **Approvers** | `@iokime` | Manually approve each production release signing request inside SignPath before any signature is issued. |

- All accounts holding Commit, Review, or SignPath Approval rights enforce **Multi-Factor Authentication (2FA)** on both GitHub and SignPath.
- Pull requests and forks can never access signing secrets or trigger signing jobs.

---

## 3. Build Provenance & Anti-Tampering Guarantees

- **GitHub-Hosted Runners Only:** All signed release binaries are compiled directly from public source code on ephemeral GitHub-hosted runners (`windows-latest`), never on personal workstations.
- **No Packers or Obfuscation:** Release binaries are compiled with a standard PE layout (`strip = false`, zero UPX, zero custom packers, zero obfuscators) and embed complete `VERSIONINFO`, icon, and `asInvoker` XML manifests via `winresource`.
- **Clean-Room & Permissive Licensing:** Every commit is gated by automated clean-room scans (`hygiene-and-clean-room.yml`) and license/advisory audits (`cargo-deny`).
- **Cryptographic Provenance:** Every official release artifact is accompanied by `SHA256SUMS.txt` and **GitHub SLSA Build Provenance Attestations** (`actions/attest-build-provenance@v2`), verifiable with:
  ```bash
  gh attestation verify <file> --repo iokime/RemoteNovaDesk
  ```

---

## 4. Privacy, Security & Related Policies

- **Privacy Policy:** [PRIVACY.md](PRIVACY.md) — zero telemetry, zero ads, user-initiated P2P/self-hosted traffic only.
- **Security Policy:** [SECURITY.md](SECURITY.md) — private vulnerability reporting via GitHub Security Advisories.
- **Clean-Room Policy:** [CLEAN_ROOM.md](CLEAN_ROOM.md) — strict independent implementation rules.
- **License:** [LICENSE](LICENSE) (Apache License, Version 2.0).
