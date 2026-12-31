# Self-Hosting `rnova-signal` (€4/mo VPS Blueprint)

> **Phase 0 Notice:** These configuration templates represent the target deployment layout. The `ghcr.io/iokime/remotenovadesk-signal` container image will be built and published starting in **Phase 1** (see [docs/ROADMAP.md](../../docs/ROADMAP.md)).

## Security Rule: Separate the Web PWA Origin
**Never** host the RemoteNovaDesk Web PWA on the same untrusted VPS that runs `rnova-signal`. Serve the static Web PWA from an independent immutable static host (GitHub Pages, Cloudflare Pages, etc.) so a compromised signaling VPS cannot serve malicious JavaScript to browser clients. See [docs/security/threat-model.md](../../docs/security/threat-model.md).

## Host OS Tuning (Recommended for 20,000 Concurrent Connections)
```bash
sudo sysctl -w fs.file-max=200000
sudo sysctl -w net.core.somaxconn=8192
```

## Deployment Modes
1. **Strict P2P Default (zero media bandwidth on VPS):**
   - Edit `Caddyfile` with your domain pointing to the VPS IP (enable both IPv4 `A` and IPv6 `AAAA` records).
   - Run: `docker compose up -d`
   - Opens TCP 80/443 (TLS 1.3 WSS via Caddy) and UDP 3478 (embedded RFC 8489 STUN).
2. **Optional Account Login & Zero-Knowledge E2EE Vault (`AUTH_MODE=accounts`):**
   - Set `AUTH_MODE=accounts`, uncomment `rnova_data:/data` volume (keeps root FS `read_only: true`), and supply `OTP_HMAC_PEPPER` plus any combination of Google OAuth (`GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`), SMTP (`SMTP_URL`/`SMTP_FROM`), and optional SMS webhook (`SMS_WEBHOOK_URL`/`SMS_WEBHOOK_SECRET`).
   - Account login only serves Plane A (discovery & opaque E2EE vault ciphertext) — never host access! See [docs/architecture/auth-and-features.md](../../docs/architecture/auth-and-features.md).
3. **Optional Emergency TURN Fallback (`coturn`, capped at 4 Mbps):**
   - Copy `turnserver.conf.example` → `turnserver.conf`, set a random 256-bit `static-auth-secret`, and keep all `denied-peer-ip` SSRF protections intact.
   - Pass the matching `TURN_SECRET` to `signal` and run: `docker compose --profile turn up -d`
   - Alternatively, point clients at **Cloudflare Realtime TURN** (1 TB/month free egress) as a zero-ops BYO-TURN server.

## Expected Resource Footprint (1 vCPU / 1 GB RAM)
- **~340–445 MB RAM** and **~10–25% of 1 vCPU** at 20,000 always-online idle hosts.
- See full breakdown in [docs/architecture/networking-vps.md](../../docs/architecture/networking-vps.md).
