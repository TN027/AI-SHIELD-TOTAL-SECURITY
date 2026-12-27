import {
  decryptText,
  encryptText,
  generateLicenseKey,
  generateTotpSecret,
  hashPasswordPbkdf2,
  hmacSha256Hex,
  maskLicenseKey,
  normalizeLicenseKey,
  randomToken,
  sha256Hex,
  signEntitlementEs256,
  verifyPasswordPbkdf2,
  verifyTotp,
} from "./crypto";
import { renderAdminDashboard, renderLandingPage, renderLoginPage } from "./adminUi";

export interface Env {
  DB: D1Database;
  DEVELOPER_BRAND: string;
  SUPPORT_WHATSAPP: string;
  SUPPORT_WHATSAPP_DIGITS: string;
  ADMIN_USERNAME?: string;
  ADMIN_PASSWORD_HASH?: string;
  SESSION_SIGNING_SECRET?: string;
  LICENSE_HASH_SECRET?: string;
  LICENSE_SIGNING_PRIVATE_KEY?: string;
  LICENSE_PUBLIC_KEY_SPKI?: string;
}

const SESSION_COOKIE = "aishield_admin_sid";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000;
const LOCKOUT_MAX_FAILS = 5;

function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      ...(extraHeaders || {}),
    },
  });
}

function html(body: string, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      ...(extraHeaders || {}),
    },
  });
}

function noindexHeaders(): Record<string, string> {
  return { "X-Robots-Tag": "noindex, nofollow, noarchive" };
}

function clientIp(req: Request): string {
  return req.headers.get("CF-Connecting-IP") || req.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() || "unknown";
}

function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

async function audit(env: Env, actor: string, action: string, target: string, ip: string, details: string): Promise<void> {
  try {
    await env.DB.prepare(
      "INSERT INTO audit_logs (id, timestamp, actor, action, target, ip_address, details) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(crypto.randomUUID(), new Date().toISOString(), actor, action, target, ip, details.slice(0, 500))
      .run();
  } catch (err) {
    console.error("audit_write_failed", err);
  }
}

function getConfiguredAdminUsername(env: Env): string | null {
  const u = (env.ADMIN_USERNAME || "").trim();
  return u.length > 0 ? u : null;
}

async function getAdminRecord(env: Env): Promise<{ username: string; passwordHash: string; totpSecretEnc: string | null; totpEnabled: boolean } | null> {
  const configuredUser = getConfiguredAdminUsername(env);
  if (!configuredUser) return null;
  const row = await env.DB.prepare(
    "SELECT username, password_hash, totp_secret_enc, totp_enabled FROM admin_credentials WHERE username = ? LIMIT 1"
  )
    .bind(configuredUser)
    .first<{ username: string; password_hash: string; totp_secret_enc: string | null; totp_enabled: number }>();
  if (row) {
    return {
      username: row.username,
      passwordHash: row.password_hash,
      totpSecretEnc: row.totp_secret_enc,
      totpEnabled: row.totp_enabled === 1,
    };
  }
  if (env.ADMIN_PASSWORD_HASH?.trim()) {
    return { username: configuredUser, passwordHash: env.ADMIN_PASSWORD_HASH.trim(), totpSecretEnc: null, totpEnabled: false };
  }
  return null;
}

async function getAuthenticatedSession(req: Request, env: Env): Promise<{ tokenHash: string; username: string; csrfToken: string } | null> {
  const sid = parseCookies(req)[SESSION_COOKIE];
  if (!sid || sid.length < 20) return null;
  const tokenHash = await sha256Hex(sid);
  const row = await env.DB.prepare(
    "SELECT token_hash, username, csrf_token, expires_at, revoked FROM admin_sessions WHERE token_hash = ? LIMIT 1"
  )
    .bind(tokenHash)
    .first<{ token_hash: string; username: string; csrf_token: string; expires_at: string; revoked: number }>();
  if (!row || row.revoked === 1) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) return null;
  return { tokenHash: row.token_hash, username: row.username, csrfToken: row.csrf_token };
}

function isValidDeviceId(id: string): boolean {
  return typeof id === "string" && /^[a-fA-F0-9]{32,128}$/.test(id.trim());
}

function isExpired(lic: { plan_type: string; expires_at: string | null }): boolean {
  if (lic.plan_type === "lifetime" || !lic.expires_at) return false;
  return new Date(lic.expires_at).getTime() <= Date.now();
}

async function hashKeyOrNull(env: Env, rawKey: string): Promise<{ keyHash: string; keyMasked: string } | null> {
  const norm = normalizeLicenseKey(rawKey);
  if (norm.length < 10) return null;
  const pepper = (env.LICENSE_HASH_SECRET || "").trim();
  if (!pepper) {
    console.error("license_hash_secret_missing");
    throw new Error("SERVER_NOT_READY");
  }
  return { keyHash: await hmacSha256Hex(norm, pepper), keyMasked: maskLicenseKey(norm) };
}

async function buildSignedEntitlement(env: Env, lic: any, deviceId: string): Promise<string> {
  const privKey = (env.LICENSE_SIGNING_PRIVATE_KEY || "").trim();
  if (!privKey) {
    console.error("license_signing_private_key_missing");
    throw new Error("SERVER_NOT_READY");
  }
  return signEntitlementEs256(
    {
      v: 2,
      alg: "ES256",
      keyMask: lic.key_masked,
      customer: lic.customer_name,
      plan: lic.plan_type,
      status: lic.status,
      deviceId,
      issuedAt: new Date().toISOString(),
      expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
      support: env.SUPPORT_WHATSAPP,
    },
    privKey
  );
}

async function isRateLimited(env: Env, bucket: string, maxFails: number, windowMs: number): Promise<boolean> {
  const cutoff = new Date(Date.now() - windowMs).toISOString();
  const row = await env.DB.prepare(
    "SELECT COUNT(*) as cnt FROM login_attempts WHERE bucket_key = ? AND success = 0 AND attempted_at >= ?"
  )
    .bind(bucket, cutoff)
    .first<{ cnt: number }>();
  return (row?.cnt ?? 0) >= maxFails;
}

async function recordAttempt(env: Env, bucket: string, success: boolean): Promise<void> {
  await env.DB.prepare("INSERT INTO login_attempts (bucket_key, attempted_at, success) VALUES (?, ?, ?)")
    .bind(bucket, new Date().toISOString(), success ? 1 : 0)
    .run();
}

async function handleCheckStatus(req: Request, env: Env, ip: string): Promise<Response> {
  const body = (await req.json().catch(() => null)) as any;
  const deviceId = String(body?.deviceId || "").trim().toLowerCase();
  const parsed = await hashKeyOrNull(env, String(body?.licenseKey || "")).catch(() => "NOT_READY" as const);
  if (parsed === "NOT_READY") return json({ ok: false, code: "SERVER_UNAVAILABLE", message: "Service temporarily unavailable." }, 503);
  if (!parsed || !isValidDeviceId(deviceId)) return json({ ok: false, code: "INVALID_REQUEST", message: "Valid license key and Device ID are required." }, 400);

  const lic = await env.DB.prepare("SELECT * FROM licenses WHERE key_hash = ? LIMIT 1").bind(parsed.keyHash).first<any>();
  if (!lic) return json({ ok: false, code: "NOT_FOUND", message: "License key not found." }, 404);
  if (lic.status === "suspended") return json({ ok: false, code: "SUSPENDED", message: `License is suspended. Contact WhatsApp ${env.SUPPORT_WHATSAPP}.` }, 403);
  if (lic.status === "revoked") return json({ ok: false, code: "REVOKED", message: "License has been revoked." }, 403);
  if (lic.status === "expired" || isExpired(lic)) {
    if (lic.status !== "expired") {
      await env.DB.prepare("UPDATE licenses SET status='expired', updated_at=? WHERE id=?").bind(new Date().toISOString(), lic.id).run();
    }
    return json({ ok: false, code: "EXPIRED", message: `License has expired. Contact WhatsApp ${env.SUPPORT_WHATSAPP} to renew.` }, 403);
  }

  if (lic.bound_device_id && lic.bound_device_id !== deviceId) {
    return json({ ok: false, code: "DEVICE_MISMATCH", message: `This license is already active on another PC (1 PC per license). Contact ${env.SUPPORT_WHATSAPP}.` }, 409);
  }

  if (!lic.bound_device_id) {
    const reqRow = await env.DB.prepare(
      "SELECT status FROM activation_requests WHERE license_id=? AND device_id=? ORDER BY created_at DESC LIMIT 1"
    )
      .bind(lic.id, deviceId)
      .first<{ status: string }>();
    if (reqRow?.status === "pending") {
      return json({
        ok: false,
        code: "PENDING_APPROVAL",
        status: "pending_approval",
        message: `Waiting for administrator approval for this PC. WhatsApp support: ${env.SUPPORT_WHATSAPP}`,
      }, 202);
    }
    if (reqRow?.status === "rejected") {
      return json({
        ok: false,
        code: "REJECTED",
        status: "rejected",
        message: `Activation request for this PC was rejected. Contact WhatsApp ${env.SUPPORT_WHATSAPP}.`,
      }, 403);
    }
    return json({
      ok: false,
      code: "NOT_ACTIVATED",
      status: "unactivated",
      message: "Click Activate License to submit this PC for approval.",
    }, 403);
  }

  await env.DB.prepare("UPDATE licenses SET last_verified_at=?, updated_at=? WHERE id=?").bind(new Date().toISOString(), new Date().toISOString(), lic.id).run();
  const token = await buildSignedEntitlement(env, lic, deviceId).catch(() => null);
  if (!token) return json({ ok: false, code: "SERVER_UNAVAILABLE", message: "Service temporarily unavailable." }, 503);

  return json({
    ok: true,
    code: "ACTIVE",
    status: "active",
    keyMasked: lic.key_masked,
    customerName: lic.customer_name,
    planType: lic.plan_type,
    expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
    deviceId,
    signedToken: token,
    supportWhatsApp: env.SUPPORT_WHATSAPP,
  });
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method.toUpperCase();
    const ip = clientIp(req);

    // Block indexing without disclosing any private path names
    if (method === "GET" && path === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=86400" },
      });
    }

    // Minimal clean public homepage (zero admin/release links)
    if (method === "GET" && path === "/") {
      return html(renderLandingPage(env.SUPPORT_WHATSAPP, env.SUPPORT_WHATSAPP_DIGITS));
    }

    // ---- PUBLIC CUSTOMER LICENSING API (/api/v1/*) ----
    if (method === "GET" && path === "/api/v1/health") {
      return json({
        ok: true,
        service: "ai-shield",
        version: "1.4.1",
        developer: env.DEVELOPER_BRAND,
        supportWhatsApp: env.SUPPORT_WHATSAPP,
      });
    }

    if (method === "GET" && path === "/api/v1/public-key") {
      if (!env.LICENSE_PUBLIC_KEY_SPKI?.trim()) {
        return json({ ok: false, message: "Public key not configured." }, 503);
      }
      return json({ ok: true, alg: "ES256", curve: "P-256", spkiBase64: env.LICENSE_PUBLIC_KEY_SPKI.trim() });
    }

    if (method === "POST" && path === "/api/v1/activate") {
      if (await isRateLimited(env, `act:${ip}`, 20, 15 * 60 * 1000)) {
        return json({ ok: false, message: "Too many activation attempts. Please wait 15 minutes." }, 429);
      }
      const body = (await req.json().catch(() => null)) as any;
      const deviceId = String(body?.deviceId || "").trim().toLowerCase();
      const deviceLabel = String(body?.deviceLabel || "").trim().slice(0, 80);
      const appVersion = String(body?.appVersion || "1.4.1").trim().slice(0, 20);
      const parsed = await hashKeyOrNull(env, String(body?.licenseKey || "")).catch(() => "NOT_READY" as const);
      if (parsed === "NOT_READY") return json({ ok: false, code: "SERVER_UNAVAILABLE", message: "Service temporarily unavailable." }, 503);
      if (!parsed || !isValidDeviceId(deviceId)) {
        return json({ ok: false, code: "INVALID_REQUEST", message: "Valid license key and Device ID are required." }, 400);
      }

      const lic = await env.DB.prepare("SELECT * FROM licenses WHERE key_hash = ? LIMIT 1").bind(parsed.keyHash).first<any>();
      if (!lic) {
        await recordAttempt(env, `act:${ip}`, false);
        return json({ ok: false, code: "NOT_FOUND", message: `License key not found. Contact WhatsApp support ${env.SUPPORT_WHATSAPP}.` }, 404);
      }
      if (lic.status === "suspended") return json({ ok: false, code: "SUSPENDED", message: `License is suspended. Contact WhatsApp ${env.SUPPORT_WHATSAPP}.` }, 403);
      if (lic.status === "revoked") return json({ ok: false, code: "REVOKED", message: "License has been revoked." }, 403);
      if (lic.status === "expired" || isExpired(lic)) {
        if (lic.status !== "expired") {
          await env.DB.prepare("UPDATE licenses SET status='expired', updated_at=? WHERE id=?").bind(new Date().toISOString(), lic.id).run();
        }
        return json({ ok: false, code: "EXPIRED", message: `License has expired. Contact WhatsApp ${env.SUPPORT_WHATSAPP} to renew.` }, 403);
      }
      if (lic.bound_device_id && lic.bound_device_id !== deviceId) {
        await audit(env, "customer", "DEVICE_REJECTED_MISMATCH", lic.key_masked, ip, `Attempted bind ${deviceId.slice(0, 16)}`);
        return json({ ok: false, code: "DEVICE_MISMATCH", message: `This license is already activated on another PC (1 PC per license). Contact WhatsApp ${env.SUPPORT_WHATSAPP}.` }, 409);
      }

      // Already approved and bound to THIS exact PC -> return ES256 signed entitlement
      if (lic.bound_device_id === deviceId) {
        await env.DB.prepare("UPDATE licenses SET last_verified_at=?, updated_at=? WHERE id=?").bind(new Date().toISOString(), new Date().toISOString(), lic.id).run();
        const token = await buildSignedEntitlement(env, lic, deviceId).catch(() => null);
        if (!token) return json({ ok: false, code: "SERVER_UNAVAILABLE", message: "Service temporarily unavailable." }, 503);
        return json({
          ok: true,
          code: "ACTIVE",
          status: "active",
          keyMasked: lic.key_masked,
          customerName: lic.customer_name,
          planType: lic.plan_type,
          expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
          deviceId,
          signedToken: token,
          supportWhatsApp: env.SUPPORT_WHATSAPP,
        });
      }

      // Unbound valid license -> create/dedupe pending device approval request
      const existingReq = await env.DB.prepare(
        "SELECT id FROM activation_requests WHERE license_id=? AND device_id=? AND request_type='device_approval' AND status='pending' LIMIT 1"
      )
        .bind(lic.id, deviceId)
        .first<{ id: string }>();
      const reqId = existingReq?.id ?? crypto.randomUUID();
      if (!existingReq) {
        await env.DB.prepare(
          "INSERT INTO activation_requests (id, license_id, key_hash, key_masked, customer_name, customer_email, customer_phone, device_id, device_label, app_version, request_type, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'device_approval', 'pending', ?)"
        )
          .bind(reqId, lic.id, lic.key_hash, lic.key_masked, lic.customer_name, lic.customer_email || "", lic.customer_phone || "", deviceId, deviceLabel, appVersion, new Date().toISOString())
          .run();
        await audit(env, "customer", "APPROVAL_REQUESTED", lic.key_masked, ip, `Device ${deviceId.slice(0, 16)} (${deviceLabel})`);
      }

      return json({
        ok: true,
        code: "PENDING_APPROVAL",
        status: "pending_approval",
        requestId: reqId,
        keyMasked: lic.key_masked,
        message: `Activation request submitted for approval. Click Check Approval Status after approval, or message WhatsApp ${env.SUPPORT_WHATSAPP}.`,
      }, 202);
    }

    if (method === "POST" && (path === "/api/v1/verify" || path === "/api/v1/check-status")) {
      return handleCheckStatus(req, env, ip);
    }

    if (method === "POST" && path === "/api/v1/request-transfer") {
      const body = (await req.json().catch(() => null)) as any;
      const newDeviceId = String(body?.newDeviceId || "").trim().toLowerCase();
      const newLabel = String(body?.newDeviceLabel || "").trim().slice(0, 80);
      const reason = String(body?.reason || "User requested PC transfer").trim().slice(0, 300);
      const parsed = await hashKeyOrNull(env, String(body?.licenseKey || "")).catch(() => "NOT_READY" as const);
      if (parsed === "NOT_READY") return json({ ok: false, message: "Service temporarily unavailable." }, 503);
      if (!parsed || !isValidDeviceId(newDeviceId)) return json({ ok: false, message: "Valid license key and Device ID required." }, 400);

      const lic = await env.DB.prepare("SELECT * FROM licenses WHERE key_hash = ? LIMIT 1").bind(parsed.keyHash).first<any>();
      if (!lic) return json({ ok: false, message: "License key not found." }, 404);
      const now = new Date().toISOString();
      await env.DB.prepare(
        "UPDATE licenses SET pending_transfer_device_id=?, pending_transfer_device_label=?, pending_transfer_reason=?, pending_transfer_requested_at=?, updated_at=? WHERE id=?"
      )
        .bind(newDeviceId, newLabel, reason, now, now, lic.id)
        .run();
      await env.DB.prepare(
        "INSERT INTO activation_requests (id, license_id, key_hash, key_masked, customer_name, customer_email, customer_phone, device_id, device_label, app_version, request_type, status, created_at, resolution_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', 'transfer', 'pending', ?, ?)"
      )
        .bind(crypto.randomUUID(), lic.id, lic.key_hash, lic.key_masked, lic.customer_name, lic.customer_email || "", lic.customer_phone || "", newDeviceId, newLabel, now, reason)
        .run();
      await audit(env, "customer", "TRANSFER_REQUEST", lic.key_masked, ip, reason);
      return json({ ok: true, message: `PC transfer request submitted for approval. WhatsApp: ${env.SUPPORT_WHATSAPP}` });
    }

    // ---- PRIVATE ADMIN PAGES (/admin) ----
    if (method === "GET" && (path === "/admin" || path === "/admin/")) {
      const sess = await getAuthenticatedSession(req, env);
      if (!sess) return html(renderLoginPage(), 200, noindexHeaders());
      return html(renderAdminDashboard(sess.csrfToken, env.SUPPORT_WHATSAPP), 200, noindexHeaders());
    }

    // ---- ADMIN LOGIN (NO AUTH REQUIRED, STRICTLY RATE LIMITED, ZERO SECRET LEAKAGE) ----
    if (method === "POST" && path === "/admin/api/login") {
      const body = (await req.json().catch(() => null)) as any;
      const username = String(body?.username || "").trim();
      const password = String(body?.password || "");
      const totpCode = String(body?.totpCode || "").trim();
      const ipBucket = `login:ip:${ip}`;
      const userBucket = `login:u:${username.toLowerCase()}`;

      if ((await isRateLimited(env, ipBucket, LOCKOUT_MAX_FAILS, LOCKOUT_WINDOW_MS)) || (await isRateLimited(env, userBucket, LOCKOUT_MAX_FAILS, LOCKOUT_WINDOW_MS))) {
        await audit(env, "login_guard", "LOGIN_LOCKED", ip, ip, "Rate-limit lockout active (15 min)");
        return json({ ok: false, message: "Too many failed attempts. Please try again in 15 minutes." }, 429, noindexHeaders());
      }

      const admin = await getAdminRecord(env);
      if (!admin || !env.SESSION_SIGNING_SECRET?.trim()) {
        console.error("admin_login_unavailable: missing required auth secrets");
        return json({ ok: false, message: "Sign-in is temporarily unavailable." }, 503, noindexHeaders());
      }

      const userOk = username === admin.username;
      const pwOk = userOk && (await verifyPasswordPbkdf2(password, admin.passwordHash));
      if (!userOk || !pwOk) {
        await recordAttempt(env, ipBucket, false);
        await recordAttempt(env, userBucket, false);
        await audit(env, "login_guard", "LOGIN_FAILED", ip, ip, "Invalid credentials");
        return json({ ok: false, message: "Invalid username or password." }, 401, noindexHeaders());
      }

      if (admin.totpEnabled && admin.totpSecretEnc) {
        if (!totpCode) {
          return json({ ok: false, totpRequired: true, message: "Enter your 6-digit authenticator code." }, 401, noindexHeaders());
        }
        const secretKey = env.SESSION_SIGNING_SECRET.trim();
        const totpSecret = await decryptText(admin.totpSecretEnc, secretKey);
        if (!(await verifyTotp(totpSecret, totpCode))) {
          await recordAttempt(env, ipBucket, false);
          await recordAttempt(env, userBucket, false);
          await audit(env, "login_guard", "LOGIN_2FA_FAILED", ip, ip, "Invalid authenticator code");
          return json({ ok: false, totpRequired: true, message: "Invalid authenticator code." }, 401, noindexHeaders());
        }
      }

      await env.DB.prepare("DELETE FROM login_attempts WHERE bucket_key IN (?, ?) AND success = 0").bind(ipBucket, userBucket).run();
      await recordAttempt(env, ipBucket, true);
      await recordAttempt(env, userBucket, true);

      const rawSid = randomToken(32);
      const tokenHash = await sha256Hex(rawSid);
      const csrfToken = randomToken(24);
      const now = new Date();
      const exp = new Date(now.getTime() + SESSION_TTL_MS);
      await env.DB.prepare(
        "INSERT INTO admin_sessions (token_hash, username, csrf_token, ip_address, user_agent, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, 0)"
      )
        .bind(tokenHash, admin.username, csrfToken, ip, (req.headers.get("User-Agent") || "").slice(0, 200), now.toISOString(), exp.toISOString())
        .run();
      await audit(env, admin.username, "LOGIN_SUCCESS", "admin_console", ip, admin.totpEnabled ? "Authenticated with 2FA" : "Authenticated");

      const cookie = `${SESSION_COOKIE}=${encodeURIComponent(rawSid)}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`;
      return json({ ok: true }, 200, { "Set-Cookie": cookie, ...noindexHeaders() });
    }

    // ---- ALL OTHER /admin/api/* REQUIRE VALID SESSION + CSRF ON MUTATIONS ----
    if (path.startsWith("/admin/api/")) {
      const sess = await getAuthenticatedSession(req, env);
      if (!sess) return json({ ok: false, message: "Unauthorized" }, 401, noindexHeaders());
      if (method !== "GET" && method !== "HEAD") {
        const csrf = req.headers.get("X-CSRF-Token") || "";
        if (csrf !== sess.csrfToken) return json({ ok: false, message: "Invalid CSRF token." }, 403, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/logout") {
        await env.DB.prepare("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?").bind(sess.tokenHash).run();
        await audit(env, sess.username, "LOGOUT", "admin_console", ip, "Signed out");
        return json({ ok: true }, 200, { "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0`, ...noindexHeaders() });
      }

      if (method === "GET" && path === "/admin/api/me") {
        const rec = await getAdminRecord(env);
        return json({ ok: true, totpEnabled: Boolean(rec?.totpEnabled) }, 200, noindexHeaders());
      }

      if (method === "GET" && path === "/admin/api/overview") {
        const total = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses").first<{ c: number }>())?.c ?? 0;
        const active = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status='active'").first<{ c: number }>())?.c ?? 0;
        const registeredDevices = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE bound_device_id IS NOT NULL").first<{ c: number }>())?.c ?? 0;
        const lifetime = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE plan_type='lifetime' AND status='active'").first<{ c: number }>())?.c ?? 0;
        const pendingRequests = (await env.DB.prepare("SELECT COUNT(*) as c FROM activation_requests WHERE status='pending'").first<{ c: number }>())?.c ?? 0;
        const suspendedOrRevoked = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status IN ('suspended','revoked')").first<{ c: number }>())?.c ?? 0;
        const in7d = new Date(Date.now() + 7 * 86_400_000).toISOString();
        const expiringSoon = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status='active' AND plan_type!='lifetime' AND expires_at IS NOT NULL AND expires_at <= ?").bind(in7d).first<{ c: number }>())?.c ?? 0;
        return json({ ok: true, total, active, registeredDevices, lifetime, pendingRequests, expiringSoon, suspendedOrRevoked }, 200, noindexHeaders());
      }

      if (method === "GET" && path === "/admin/api/requests") {
        const res = await env.DB.prepare("SELECT id, license_id, key_masked, customer_name, customer_email, customer_phone, device_id, device_label, app_version, request_type, status, created_at, resolution_note FROM activation_requests WHERE status='pending' ORDER BY created_at DESC LIMIT 200").all();
        return json({ ok: true, requests: res.results || [] }, 200, noindexHeaders());
      }

      const approveMatch = path.match(/^\/admin\/api\/requests\/([^/]+)\/approve$/);
      if (method === "POST" && approveMatch) {
        const reqId = decodeURIComponent(approveMatch[1]);
        const ar = await env.DB.prepare("SELECT * FROM activation_requests WHERE id=? AND status='pending' LIMIT 1").bind(reqId).first<any>();
        if (!ar || !ar.license_id) return json({ ok: false, message: "Pending approval request not found." }, 404, noindexHeaders());
        const lic = await env.DB.prepare("SELECT * FROM licenses WHERE id=? LIMIT 1").bind(ar.license_id).first<any>();
        if (!lic) return json({ ok: false, message: "Associated license not found." }, 404, noindexHeaders());

        const now = new Date().toISOString();
        if (ar.request_type === "transfer") {
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=?, bound_device_label=?, transfer_count=transfer_count+1, pending_transfer_device_id=NULL, pending_transfer_device_label=NULL, pending_transfer_reason=NULL, pending_transfer_requested_at=NULL, updated_at=? WHERE id=?"
          )
            .bind(ar.device_id, ar.device_label || "", now, lic.id)
            .run();
          await env.DB.prepare("UPDATE activation_requests SET status='approved', resolved_at=?, resolved_by=? WHERE id=?").bind(now, sess.username, reqId).run();
          await audit(env, sess.username, "TRANSFER_APPROVED", lic.key_masked, ip, `Device -> ${ar.device_id.slice(0, 16)}`);
          return json({ ok: true, message: `Device transfer approved for ${lic.key_masked}.` }, 200, noindexHeaders());
        }

        // Atomic 1-PC binding guard: fails safely if another device already bound concurrently
        let expiresAt = lic.expires_at;
        if (lic.plan_type !== "lifetime" && !expiresAt && lic.duration_days) {
          expiresAt = new Date(Date.now() + Number(lic.duration_days) * 86_400_000).toISOString();
        }
        const upd = await env.DB.prepare(
          "UPDATE licenses SET bound_device_id=?, bound_device_label=?, activated_at=COALESCE(activated_at,?), expires_at=?, status='active', approved_by=?, updated_at=? WHERE id=? AND (bound_device_id IS NULL OR bound_device_id=?)"
        )
          .bind(ar.device_id, ar.device_label || "", now, expiresAt, sess.username, now, lic.id, ar.device_id)
          .run();
        if (!upd.meta.changes) {
          return json({ ok: false, message: "License is already bound to another PC. Reset device binding first or approve a transfer." }, 409, noindexHeaders());
        }
        await env.DB.prepare("UPDATE activation_requests SET status='approved', resolved_at=?, resolved_by=? WHERE id=?").bind(now, sess.username, reqId).run();
        await audit(env, sess.username, "DEVICE_APPROVED", lic.key_masked, ip, `Bound ${ar.device_id.slice(0, 16)}`);
        return json({ ok: true, message: `Approved PC for ${lic.key_masked}.` }, 200, noindexHeaders());
      }

      const rejectMatch = path.match(/^\/admin\/api\/requests\/([^/]+)\/reject$/);
      if (method === "POST" && rejectMatch) {
        const reqId = decodeURIComponent(rejectMatch[1]);
        const body = (await req.json().catch(() => ({}))) as any;
        const now = new Date().toISOString();
        await env.DB.prepare("UPDATE activation_requests SET status='rejected', resolved_at=?, resolved_by=?, resolution_note=? WHERE id=? AND status='pending'")
          .bind(now, sess.username, String(body?.note || "").slice(0, 300), reqId)
          .run();
        await audit(env, sess.username, "REQUEST_REJECTED", reqId, ip, String(body?.note || ""));
        return json({ ok: true, message: "Request rejected." }, 200, noindexHeaders());
      }

      if (method === "GET" && path === "/admin/api/licenses") {
        const q = (url.searchParams.get("q") || "").trim();
        const cols = "id, key_masked, customer_name, customer_email, customer_phone, plan_type, duration_days, status, bound_device_id, bound_device_label, activated_at, last_verified_at, expires_at, transfer_count, pending_transfer_device_id, pending_transfer_device_label, notes, created_at, updated_at";
        const res = q
          ? await env.DB.prepare(
              `SELECT ${cols} FROM licenses WHERE key_masked LIKE ? OR customer_name LIKE ? OR customer_email LIKE ? OR customer_phone LIKE ? OR COALESCE(bound_device_id,'') LIKE ? ORDER BY created_at DESC LIMIT 200`
            )
              .bind(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`)
              .all()
          : await env.DB.prepare(`SELECT ${cols} FROM licenses ORDER BY created_at DESC LIMIT 200`).all();
        return json({ ok: true, licenses: res.results || [] }, 200, noindexHeaders());
      }

      if (method === "GET" && path === "/admin/api/devices") {
        const res = await env.DB.prepare(
          "SELECT id, key_masked, customer_name, status, bound_device_id, bound_device_label, activated_at, last_verified_at, transfer_count FROM licenses WHERE bound_device_id IS NOT NULL ORDER BY COALESCE(last_verified_at, activated_at) DESC LIMIT 200"
        ).all();
        return json({ ok: true, devices: res.results || [] }, 200, noindexHeaders());
      }

      if (method === "GET" && path === "/admin/api/customers") {
        const res = await env.DB.prepare(
          "SELECT customer_name, MAX(customer_email) AS customer_email, MAX(customer_phone) AS customer_phone, COUNT(*) AS total_licenses, SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active_licenses FROM licenses GROUP BY LOWER(TRIM(customer_name)) ORDER BY customer_name ASC LIMIT 200"
        ).all();
        return json({ ok: true, customers: res.results || [] }, 200, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/licenses") {
        const body = (await req.json().catch(() => null)) as any;
        const name = String(body?.customerName || "").trim();
        if (name.length < 2) return json({ ok: false, message: "Customer name is required." }, 400, noindexHeaders());
        const rawPlan = String(body?.planType || "lifetime");
        const plan = ["lifetime", "monthly", "yearly", "custom"].includes(rawPlan) ? rawPlan : "lifetime";
        const days = plan === "lifetime" ? null : plan === "yearly" ? 365 : plan === "monthly" ? 30 : Math.max(1, Math.min(3650, Number(body?.durationDays || 90)));
        const plainKey = generateLicenseKey();
        const pepper = (env.LICENSE_HASH_SECRET || "").trim();
        if (!pepper) return json({ ok: false, message: "License hashing secret is not configured." }, 503, noindexHeaders());
        const keyHash = await hmacSha256Hex(plainKey, pepper);
        const keyMasked = maskLicenseKey(plainKey);
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        await env.DB.prepare(
          "INSERT INTO licenses (id, key_hash, key_masked, customer_name, customer_email, customer_phone, plan_type, duration_days, status, expires_at, approved_by, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, ?, ?)"
        )
          .bind(id, keyHash, keyMasked, name.slice(0, 120), String(body?.customerEmail || "").trim().slice(0, 150), String(body?.customerPhone || "").trim().slice(0, 40), plan, days, sess.username, String(body?.notes || "").slice(0, 300), now, now)
          .run();
        const created = await env.DB.prepare(
          "SELECT id, key_masked, customer_name, customer_email, customer_phone, plan_type, duration_days, status, expires_at, created_at FROM licenses WHERE id=?"
        ).bind(id).first();
        await audit(env, sess.username, "LICENSE_CREATED", keyMasked, ip, `${name} (${plan}${days ? " " + days + "d" : ""})`);
        return json({ ok: true, plainLicenseKey: plainKey, license: created }, 201, noindexHeaders());
      }

      const licAct = path.match(/^\/admin\/api\/licenses\/([^/]+)\/(renew|suspend|reactivate|revoke|reset-device|approve-transfer|transfer-device|customer)$/);
      if (method === "POST" && licAct) {
        const [, rawId, act] = licAct;
        const licId = decodeURIComponent(rawId);
        const lic = await env.DB.prepare("SELECT * FROM licenses WHERE id=? LIMIT 1").bind(licId).first<any>();
        if (!lic) return json({ ok: false, message: "License not found." }, 404, noindexHeaders());
        const now = new Date().toISOString();
        const body = (await req.json().catch(() => ({}))) as any;

        if (act === "suspend") {
          await env.DB.prepare("UPDATE licenses SET status='suspended', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_SUSPENDED", lic.key_masked, ip, "");
          return json({ ok: true, message: "License suspended." }, 200, noindexHeaders());
        }
        if (act === "reactivate") {
          await env.DB.prepare("UPDATE licenses SET status='active', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_RESUMED", lic.key_masked, ip, "");
          return json({ ok: true, message: "License resumed." }, 200, noindexHeaders());
        }
        if (act === "revoke") {
          await env.DB.prepare("UPDATE licenses SET status='revoked', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_REVOKED", lic.key_masked, ip, "");
          return json({ ok: true, message: "License revoked." }, 200, noindexHeaders());
        }
        if (act === "reset-device") {
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=NULL, bound_device_label=NULL, last_verified_at=NULL, pending_transfer_device_id=NULL, pending_transfer_device_label=NULL, pending_transfer_reason=NULL, pending_transfer_requested_at=NULL, updated_at=? WHERE id=?"
          ).bind(now, licId).run();
          await audit(env, sess.username, "DEVICE_BINDING_RESET", lic.key_masked, ip, "Unbound previous PC");
          return json({ ok: true, message: "Device binding reset. Customer can activate on a new PC." }, 200, noindexHeaders());
        }
        if (act === "customer") {
          const name = String(body?.customerName || "").trim();
          if (name.length < 2) return json({ ok: false, message: "Customer name is required." }, 400, noindexHeaders());
          await env.DB.prepare(
            "UPDATE licenses SET customer_name=?, customer_email=?, customer_phone=?, notes=?, updated_at=? WHERE id=?"
          ).bind(name.slice(0, 120), String(body?.customerEmail || "").trim().slice(0, 150), String(body?.customerPhone || "").trim().slice(0, 40), String(body?.notes || "").slice(0, 300), now, licId).run();
          await audit(env, sess.username, "CUSTOMER_UPDATED", lic.key_masked, ip, name);
          return json({ ok: true, message: "Customer details saved." }, 200, noindexHeaders());
        }
        if (act === "renew") {
          if (body?.lifetime) {
            await env.DB.prepare("UPDATE licenses SET plan_type='lifetime', duration_days=NULL, expires_at=NULL, status='active', updated_at=? WHERE id=?").bind(now, licId).run();
            await audit(env, sess.username, "LICENSE_UPGRADED_LIFETIME", lic.key_masked, ip, "");
            return json({ ok: true, message: "License upgraded to Lifetime." }, 200, noindexHeaders());
          }
          const addDays = Math.max(1, Math.min(3650, Number(body?.days || 365)));
          const base = lic.expires_at && new Date(lic.expires_at).getTime() > Date.now() ? new Date(lic.expires_at).getTime() : Date.now();
          const nextExp = new Date(base + addDays * 86_400_000).toISOString();
          await env.DB.prepare("UPDATE licenses SET plan_type='custom', duration_days=?, expires_at=?, status='active', updated_at=? WHERE id=?").bind(addDays, nextExp, now, licId).run();
          await audit(env, sess.username, "LICENSE_RENEWED", lic.key_masked, ip, `+${addDays} days -> ${nextExp.slice(0, 10)}`);
          return json({ ok: true, message: `Renewed until ${nextExp.slice(0, 10)}.` }, 200, noindexHeaders());
        }
        if (act === "approve-transfer") {
          if (!lic.pending_transfer_device_id) return json({ ok: false, message: "No pending transfer." }, 400, noindexHeaders());
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=?, bound_device_label=?, transfer_count=transfer_count+1, pending_transfer_device_id=NULL, pending_transfer_device_label=NULL, pending_transfer_reason=NULL, pending_transfer_requested_at=NULL, updated_at=? WHERE id=?"
          ).bind(lic.pending_transfer_device_id, lic.pending_transfer_device_label || "", now, licId).run();
          await audit(env, sess.username, "TRANSFER_APPROVED", lic.key_masked, ip, `Device -> ${lic.pending_transfer_device_id.slice(0, 16)}`);
          return json({ ok: true, message: "PC transfer approved." }, 200, noindexHeaders());
        }
        if (act === "transfer-device") {
          const nd = String(body?.newDeviceId || "").trim().toLowerCase();
          if (!isValidDeviceId(nd)) return json({ ok: false, message: "Invalid new Device ID (expected 32-128 hex chars)." }, 400, noindexHeaders());
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=?, bound_device_label=?, transfer_count=transfer_count+1, updated_at=? WHERE id=?"
          ).bind(nd, String(body?.newDeviceLabel || "").trim().slice(0, 80), now, licId).run();
          await audit(env, sess.username, "DEVICE_TRANSFERRED", lic.key_masked, ip, `Device -> ${nd.slice(0, 16)}`);
          return json({ ok: true, message: "Device transferred successfully." }, 200, noindexHeaders());
        }
      }

      if (method === "GET" && path === "/admin/api/audit") {
        const res = await env.DB.prepare("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200").all();
        return json({ ok: true, logs: res.results || [] }, 200, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/security/change-password") {
        const body = (await req.json().catch(() => null)) as any;
        const curPw = String(body?.currentPassword || "");
        const newPw = String(body?.newPassword || "");
        if (newPw.length < 10) return json({ ok: false, message: "New password must be at least 10 characters." }, 400, noindexHeaders());
        const admin = await getAdminRecord(env);
        if (!admin || !(await verifyPasswordPbkdf2(curPw, admin.passwordHash))) {
          return json({ ok: false, message: "Current password is incorrect." }, 401, noindexHeaders());
        }
        const newHash = await hashPasswordPbkdf2(newPw);
        const now = new Date().toISOString();
        await env.DB.prepare(
          "INSERT INTO admin_credentials (username, password_hash, totp_secret_enc, totp_enabled, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at"
        )
          .bind(admin.username, newHash, admin.totpSecretEnc, admin.totpEnabled ? 1 : 0, now)
          .run();
        await env.DB.prepare("UPDATE admin_sessions SET revoked=1 WHERE username=? AND token_hash!=?").bind(admin.username, sess.tokenHash).run();
        await audit(env, admin.username, "PASSWORD_CHANGED", "admin_credentials", ip, "Other sessions revoked");
        return json({ ok: true, message: "Password updated and other sessions signed out." }, 200, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/security/totp/setup") {
        const secret = generateTotpSecret();
        const uri = `otpauth://totp/${encodeURIComponent("AI Shield:" + sess.username)}?secret=${secret}&issuer=${encodeURIComponent("AI Shield Total Security")}&digits=6&period=30`;
        return json({ ok: true, secret, otpauthUri: uri }, 200, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/security/totp/enable") {
        const body = (await req.json().catch(() => null)) as any;
        const secret = String(body?.secret || "").trim();
        const code = String(body?.code || "").trim();
        if (!(await verifyTotp(secret, code))) return json({ ok: false, message: "Invalid 6-digit code. Try again." }, 400, noindexHeaders());
        const admin = await getAdminRecord(env);
        const encKey = (env.SESSION_SIGNING_SECRET || "").trim();
        if (!admin || !encKey) return json({ ok: false, message: "Server unavailable." }, 503, noindexHeaders());
        const encSecret = await encryptText(secret, encKey);
        await env.DB.prepare(
          "INSERT INTO admin_credentials (username, password_hash, totp_secret_enc, totp_enabled, updated_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(username) DO UPDATE SET totp_secret_enc=excluded.totp_secret_enc, totp_enabled=1, updated_at=excluded.updated_at"
        )
          .bind(admin.username, admin.passwordHash, encSecret, new Date().toISOString())
          .run();
        await audit(env, admin.username, "TOTP_ENABLED", "admin_credentials", ip, "Authenticator 2FA enabled");
        return json({ ok: true, message: "Two-factor authentication enabled." }, 200, noindexHeaders());
      }

      if (method === "POST" && path === "/admin/api/security/totp/disable") {
        const body = (await req.json().catch(() => null)) as any;
        const admin = await getAdminRecord(env);
        if (!admin || !(await verifyPasswordPbkdf2(String(body?.currentPassword || ""), admin.passwordHash))) {
          return json({ ok: false, message: "Invalid current password." }, 401, noindexHeaders());
        }
        await env.DB.prepare("UPDATE admin_credentials SET totp_secret_enc=NULL, totp_enabled=0, updated_at=? WHERE username=?")
          .bind(new Date().toISOString(), admin.username)
          .run();
        await audit(env, admin.username, "TOTP_DISABLED", "admin_credentials", ip, "Authenticator 2FA disabled");
        return json({ ok: true, message: "Two-factor authentication disabled." }, 200, noindexHeaders());
      }

      return json({ ok: false, message: "Not found." }, 404, noindexHeaders());
    }

    return json({ ok: false, message: "Not found." }, 404);
  },
};
