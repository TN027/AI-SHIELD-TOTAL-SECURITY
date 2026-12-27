-- AI Shield Total Security — Cloudflare D1 Schema (v2)
-- ZERO plaintext license keys stored in D1 (HMAC-SHA256 key_hash + masked suffix only)
-- Single database: ai-shield-licenses (ebd7ceab-e0aa-4201-b81e-ddcab4593738)

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_credentials (
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  totp_secret_enc TEXT NULL,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  csrf_token TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(username, revoked, expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket_key TEXT NOT NULL,
  attempted_at TEXT NOT NULL,
  success INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_bucket ON login_attempts(bucket_key, attempted_at DESC);

CREATE TABLE IF NOT EXISTS licenses (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,           -- HMAC-SHA256(LICENSE_HASH_SECRET, normalized_key)
  key_masked TEXT NOT NULL,                -- e.g. AISH-••••-••••-••••-ABCD
  customer_name TEXT NOT NULL,
  customer_email TEXT NOT NULL DEFAULT '',
  customer_phone TEXT NOT NULL DEFAULT '',
  plan_type TEXT NOT NULL,                 -- lifetime | monthly | yearly | custom
  duration_days INTEGER NULL,              -- NULL for lifetime
  status TEXT NOT NULL,                    -- active | suspended | revoked | expired
  bound_device_id TEXT NULL,               -- SHA-256 hardware ID (1 license per PC)
  bound_device_label TEXT NULL,
  activated_at TEXT NULL,
  last_verified_at TEXT NULL,
  expires_at TEXT NULL,                    -- NULL for lifetime
  transfer_count INTEGER NOT NULL DEFAULT 0,
  pending_transfer_device_id TEXT NULL,
  pending_transfer_device_label TEXT NULL,
  pending_transfer_reason TEXT NULL,
  pending_transfer_requested_at TEXT NULL,
  approved_by TEXT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_licenses_device ON licenses(bound_device_id);

CREATE TABLE IF NOT EXISTS activation_requests (
  id TEXT PRIMARY KEY,
  license_id TEXT NULL,
  key_hash TEXT NULL,
  key_masked TEXT NULL,
  customer_name TEXT NOT NULL,
  customer_email TEXT NOT NULL DEFAULT '',
  customer_phone TEXT NOT NULL DEFAULT '',
  device_id TEXT NOT NULL,
  device_label TEXT NOT NULL DEFAULT '',
  app_version TEXT NOT NULL DEFAULT '',
  request_type TEXT NOT NULL,              -- device_approval | transfer
  status TEXT NOT NULL,                    -- pending | approved | rejected
  created_at TEXT NOT NULL,
  resolved_at TEXT NULL,
  resolved_by TEXT NULL,
  resolution_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activation_req_status ON activation_requests(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activation_req_device ON activation_requests(device_id, status);
CREATE INDEX IF NOT EXISTS idx_activation_req_lic ON activation_requests(license_id, device_id, status);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  ip_address TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);

INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
