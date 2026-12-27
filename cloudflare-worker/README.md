# AI Shield Total Security — Licensing Backend (Operator Notes)

Single Cloudflare Worker (`ai-shield`) backed by existing D1 database `ai-shield-licenses` (`ebd7ceab-e0aa-4201-b81e-ddcab4593738`, binding `DB`).

- **Public Service URL:** `https://ai-shield.shlokpatel303345.workers.dev`
- **Public Health Check:** `https://ai-shield.shlokpatel303345.workers.dev/api/v1/health`
- **Public Verification Key:** `https://ai-shield.shlokpatel303345.workers.dev/api/v1/public-key`
- **Support WhatsApp:** `+91 6353017537`

## Security Model
- Zero hardcoded passwords and zero plaintext license keys in D1 (`key_hash` via HMAC-SHA256 + masked suffix only).
- Passwords hashed with salted **PBKDF2-SHA256** (`100,000` iterations).
- Signed entitlements use **ECDSA P-256 (`ES256`)** — desktop client pins only the public SPKI key.
- Required secrets: `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `SESSION_SIGNING_SECRET`, `LICENSE_HASH_SECRET`, `LICENSE_SIGNING_PRIVATE_KEY`, `LICENSE_PUBLIC_KEY_SPKI`.
- Sessions use `HttpOnly; Secure; SameSite=Strict` cookies, server-side SHA-256 token hashing in D1, CSRF tokens, 8-hour expiry, 5-fail / 15-min lockout, audit logging, `X-Robots-Tag: noindex, nofollow, noarchive`, and optional TOTP 2FA.

## Secret Initialization (No PowerShell Policy Required)
Run from `cmd.exe` or PowerShell (always uses `npx.cmd` on Windows):

```bat
scripts\setup-secrets.cmd
```

Useful flags:
- `--status`: check which secret names are set (never prints values).
- `--reset-password`: update administrator password hash while reusing existing signing keys.
- `--rotate-signing-keys`: rotates HMAC/ECDSA keys (**invalidates existing keys/tokens**).

## Schema & Deployment
```bat
npx.cmd wrangler d1 execute ai-shield-licenses --remote --file=schema.sql
npx.cmd wrangler deploy
```
