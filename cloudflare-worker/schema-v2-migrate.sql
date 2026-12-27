-- Upgrades empty v1 licenses/activation_requests tables to v2 (hashed license keys, zero plaintext).
-- Safe only when v1 licenses & activation_requests are empty (verified 0 rows before running).
DROP TABLE IF EXISTS activation_requests;
DROP TABLE IF EXISTS licenses;

CREATE TABLE licenses (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  key_masked TEXT NOT NULL,
  customer_name TEXT NOT NULL,
  customer_email TEXT NOT NULL DEFAULT '',
  customer_phone TEXT NOT NULL DEFAULT '',
  plan_type TEXT NOT NULL,
  duration_days INTEGER NULL,
  status TEXT NOT NULL,
  bound_device_id TEXT NULL,
  bound_device_label TEXT NULL,
  activated_at TEXT NULL,
  last_verified_at TEXT NULL,
  expires_at TEXT NULL,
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
CREATE INDEX idx_licenses_status ON licenses(status, created_at DESC);
CREATE INDEX idx_licenses_device ON licenses(bound_device_id);

CREATE TABLE activation_requests (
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
  request_type TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  resolved_at TEXT NULL,
  resolved_by TEXT NULL,
  resolution_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_activation_req_status ON activation_requests(status, created_at DESC);
CREATE INDEX idx_activation_req_device ON activation_requests(device_id, status);
CREATE INDEX idx_activation_req_lic ON activation_requests(license_id, device_id, status);

INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
