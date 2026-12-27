# AI Shield Total Security — Cloudflare Worker License Backend

Single Cloudflare Worker (`ai-shield`) backed by the existing D1 database `ai-shield-licenses` (`ebd7ceab-e0aa-4201-b81e-ddcab4593738`, binding `DB`).

- **Live Worker URL:** `https://ai-shield.shlokpatel303345.workers.dev`
- **Admin Console:** `https://ai-shield.shlokpatel303345.workers.dev/admin` (username: `Ravi Patel`)
- **Public Health Check:** `https://ai-shield.shlokpatel303345.workers.dev/api/v1/health`
- **Support WhatsApp:** `+91 6353017537`

## Security Model
- Zero hardcoded passwords and zero plaintext passwords in source, D1, GitHub, or logs.
- Passwords hashed with salted **PBKDF2-SHA256** (`100,000` iterations, Cloudflare Workers Web Crypto cap).
- Secrets (`ADMIN_PASSWORD_HASH`, `SESSION_SIGNING_SECRET`, `LICENSE_TOKEN_SECRET`) live exclusively in Cloudflare Worker secrets.
- Admin sessions use `HttpOnly; Secure; SameSite=Strict; Path=/admin` cookies, server-side SHA-256 token hashing in D1, CSRF tokens (`X-CSRF-Token`), 8-hour expiry, 5-fail / 15-minute lockout, audit logging, and optional TOTP authenticator 2FA.
- No public admin registration.

## Local Administration Commands (Windows PowerShell)
Always use `npx.cmd` instead of `npx` on Windows machines with restricted PowerShell script execution.

```powershell
# 1. Initialize or rotate admin password & signing secrets interactively (never printed)
& ".\scripts\setup-secrets.ps1"

# 2. Apply schema (already applied to remote D1)
npx.cmd wrangler d1 execute ai-shield-licenses --remote --file=schema.sql

# 3. Deploy updates
npx.cmd wrangler deploy
```

## Optional Extra Protection: Cloudflare Access (Zero Trust)
For an additional identity gate in front of `/admin*`:
1. Open Cloudflare Dashboard → **Zero Trust** → **Access** → **Applications**.
2. Create a **Self-hosted** application matching `ai-shield.shlokpatel303345.workers.dev/admin*`.
3. Add an **Allow** policy restricted to your administrator email address (one-time PIN or IdP).
4. Leave `/api/v1/*` un-gated so customer desktop apps can activate/verify licenses directly.
