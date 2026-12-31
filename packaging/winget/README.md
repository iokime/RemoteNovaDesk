# WinGet Package Submission (`microsoft/winget-pkgs` — $0)

Publishing signed releases to Microsoft's official **WinGet** catalog increases download trust and gives users a single verified install command (`winget install iokime.RemoteNovaDesk`).

## Quick Submission After a Release

1. Install Microsoft's official manifest creator (one-time):
   ```powershell
   winget install Microsoft.WingetCreate
   ```
2. Generate and submit a PR to `microsoft/winget-pkgs` pointing at the release installer URL:
   ```powershell
   wingetcreate new https://github.com/iokime/RemoteNovaDesk/releases/download/v1.0.1/RemoteNovaDesk-setup-windows-x86_64.exe
   ```
   For subsequent versions:
   ```powershell
   wingetcreate update iokime.RemoteNovaDesk --version 1.0.2 --urls https://github.com/iokime/RemoteNovaDesk/releases/download/v1.0.2/RemoteNovaDesk-setup-windows-x86_64.exe --submit
   ```
3. Microsoft's automated validation checks the SHA-256 hash, installer metadata, and runs malware scans before merging.

## Recommended Package Identifier

- **PackageIdentifier:** `iokime.RemoteNovaDesk`
- **Publisher:** `RemoteNovaDesk Contributors`
- **License:** `Apache-2.0`
- **LicenseUrl:** `https://github.com/iokime/RemoteNovaDesk/blob/main/LICENSE`
- **PrivacyUrl:** `https://github.com/iokime/RemoteNovaDesk/blob/main/PRIVACY.md`
