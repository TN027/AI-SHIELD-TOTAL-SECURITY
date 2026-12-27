import {
  decryptText,
  encryptText,
  generateLicenseKey,
  generateTotpSecret,
  hashPasswordPbkdf2,
  randomToken,
  sha256Hex,
  signLicenseToken,
  verifyPasswordPbkdf2,
  verifyTotp,
} from "./crypto";
import { renderAdminDashboard, renderLandingPage, renderLoginPage } from "./adminUi";

export interface Env {
  DB: D1Database;
  ADMIN_USERNAME: string;
  DEVELOPER_BRAND: string;
  SUPPORT_WHATSAPP: string;
  SUPPORT_WHATSAPP_DIGITS: string;
  GITHUB_REPO_URL: string;
  ADMIN_PASSWORD_HASH?: string;
  SESSION_SIGNING_SECRET?: string;
  LICENSE_TOKEN_SECRET?: string;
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
  } catch {
    // never crash primary flow on audit write failure
  }
}

async function getAdminRecord(env: Env): Promise<{ username: string; passwordHash: string; totpSecretEnc: string | null; totpEnabled: boolean } | null> {
  const row = await env.DB.prepare(
    "SELECT username, password_hash, totp_secret_enc, totp_enabled FROM admin_credentials WHERE username = ? LIMIT 1"
  )
    .bind(env.ADMIN_USERNAME)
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
    return { username: env.ADMIN_USERNAME, passwordHash: env.ADMIN_PASSWORD_HASH.trim(), totpSecretEnc: null, totpEnabled: false };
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

async function buildSignedToken(env: Env, lic: any, deviceId: string): Promise<string> {
  const secret = (env.LICENSE_TOKEN_SECRET || env.SESSION_SIGNING_SECRET || "").trim();
  if (!secret) throw new Error("LICENSE_TOKEN_SECRET not configured");
  return signLicenseToken(
    {
      v: 1,
      key: lic.license_key,
      customer: lic.customer_name,
      plan: lic.plan_type,
      status: lic.status,
      deviceId,
      issuedAt: new Date().toISOString(),
      expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
      support: env.SUPPORT_WHATSAPP,
    },
    secret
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

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method.toUpperCase();
    const ip = clientIp(req);

    // Public landing page
    if (method === "GET" && path === "/") {
      return html(renderLandingPage(env.SUPPORT_WHATSAPP, env.SUPPORT_WHATSAPP_DIGITS, env.GITHUB_REPO_URL));
    }

    // ---- PUBLIC CUSTOMER ACTIVATION API (/api/v1/*) ----
    if (method === "GET" && path === "/api/v1/health") {
      return json({
        ok: true,
        service: "ai-shield",
        version: "1.4.0",
        developer: env.DEVELOPER_BRAND,
        supportWhatsApp: env.SUPPORT_WHATSAPP,
      });
    }

    if (method === "POST" && path === "/api/v1/request-activation") {
      if (await isRateLimited(env, `req:${ip}`, 10, 60 * 60 * 1000)) {
        return json({ ok: false, message: "Too many activation requests. Try again later or contact WhatsApp support." }, 429);
      }
      const body = (await req.json().catch(() => null)) as any;
      const name = String(body?.customerName || "").trim();
      const email = String(body?.customerEmail || "").trim();
      const phone = String(body?.customerPhone || "").trim();
      const licenseKey = String(body?.licenseKey || "").trim().toUpperCase();
      const deviceId = String(body?.deviceId || "").trim().toLowerCase();
      const deviceLabel = String(body?.deviceLabel || "").trim().slice(0, 80);
      const appVersion = String(body?.appVersion || "1.4.0").trim().slice(0, 20);
      if (name.length < 2 || !isValidDeviceId(deviceId)) {
        return json({ ok: false, message: "Customer name and valid hardware Device ID are required." }, 400);
      }
      const id = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO activation_requests (id, license_key, customer_name, customer_email, customer_phone, device_id, device_label, app_version, request_type, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'new_activation', 'pending', ?)"
      )
        .bind(id, licenseKey || null, name.slice(0, 120), email.slice(0, 150), phone.slice(0, 40), deviceId, deviceLabel, appVersion, new Date().toISOString())
        .run();
      await recordAttempt(env, `req:${ip}`, false);
      await audit(env, "customer", "ACTIVATION_REQUEST", deviceId.slice(0, 16), ip, `${name} requested manual activation`);
      return json({
        ok: true,
        status: "pending",
        requestId: id,
        message: `Activation request submitted for manual administrator approval. For faster approval, message WhatsApp support ${env.SUPPORT_WHATSAPP}.`,
      }, 201);
    }

    if (method === "POST" && path === "/api/v1/activate") {
      if (await isRateLimited(env, `act:${ip}`, 20, 15 * 60 * 1000)) {
        return json({ ok: false, message: "Too many activation attempts. Please wait 15 minutes." }, 429);
      }
      const body = (await req.json().catch(() => null)) as any;
      const key = String(body?.licenseKey || "").trim().toUpperCase();
      const deviceId = String(body?.deviceId || "").trim().toLowerCase();
      const deviceLabel = String(body?.deviceLabel || "").trim().slice(0, 80);
      if (!key || !isValidDeviceId(deviceId)) {
        return json({ ok: false, message: "Valid license key and Device ID are required." }, 400);
      }
      const lic = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ? LIMIT 1").bind(key).first<any>();
      if (!lic) {
        await recordAttempt(env, `act:${ip}`, false);
        return json({ ok: false, code: "NOT_FOUND", message: "License key not found. Request approval or contact WhatsApp support." }, 404);
      }
      if (lic.status === "pending") {
        return json({ ok: false, code: "PENDING_APPROVAL", message: `License is awaiting manual administrator approval. WhatsApp: ${env.SUPPORT_WHATSAPP}` }, 403);
      }
      if (lic.status === "suspended") return json({ ok: false, code: "SUSPENDED", message: `License is suspended. Contact WhatsApp support: ${env.SUPPORT_WHATSAPP}` }, 403);
      if (lic.status === "revoked") return json({ ok: false, code: "REVOKED", message: "License has been revoked by administrator." }, 403);
      if (lic.status === "expired" || isExpired(lic)) {
        if (lic.status !== "expired") {
          await env.DB.prepare("UPDATE licenses SET status='expired', updated_at=? WHERE id=?").bind(new Date().toISOString(), lic.id).run();
        }
        return json({ ok: false, code: "EXPIRED", message: `License has expired. Contact WhatsApp support ${env.SUPPORT_WHATSAPP} to renew.` }, 403);
      }
      if (lic.bound_device_id && lic.bound_device_id !== deviceId) {
        return json({ ok: false, code: "DEVICE_MISMATCH", message: `This license is already bound to another PC (1 license per PC). Submit a PC transfer request or contact ${env.SUPPORT_WHATSAPP}.` }, 409);
      }
      const now = new Date().toISOString();
      if (!lic.bound_device_id) {
        let expiresAt = lic.expires_at;
        if (lic.plan_type !== "lifetime" && !expiresAt && lic.duration_days) {
          expiresAt = new Date(Date.now() + Number(lic.duration_days) * 86_400_000).toISOString();
        }
        await env.DB.prepare("UPDATE licenses SET bound_device_id=?, bound_device_label=?, activated_at=?, expires_at=?, updated_at=? WHERE id=?")
          .bind(deviceId, deviceLabel, now, expiresAt, now, lic.id)
          .run();
        lic.bound_device_id = deviceId;
        lic.activated_at = now;
        lic.expires_at = expiresAt;
        await audit(env, "customer", "LICENSE_ACTIVATED", key, ip, `Bound to device ${deviceId.slice(0, 16)}`);
      }
      const token = await buildSignedToken(env, lic, deviceId);
      return json({
        ok: true,
        status: "active",
        licenseKey: lic.license_key,
        customerName: lic.customer_name,
        planType: lic.plan_type,
        expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
        deviceId,
        signedToken: token,
        supportWhatsApp: env.SUPPORT_WHATSAPP,
      });
    }

    if (method === "POST" && path === "/api/v1/verify") {
      const body = (await req.json().catch(() => null)) as any;
      const key = String(body?.licenseKey || "").trim().toUpperCase();
      const deviceId = String(body?.deviceId || "").trim().toLowerCase();
      if (!key || !isValidDeviceId(deviceId)) return json({ ok: false, message: "Invalid verify request." }, 400);
      const lic = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ? LIMIT 1").bind(key).first<any>();
      if (!lic) return json({ ok: false, code: "NOT_FOUND", message: "License not found." }, 404);
      if (lic.status !== "active") return json({ ok: false, code: lic.status.toUpperCase(), message: `License status: ${lic.status}.` }, 403);
      if (isExpired(lic)) {
        await env.DB.prepare("UPDATE licenses SET status='expired', updated_at=? WHERE id=?").bind(new Date().toISOString(), lic.id).run();
        return json({ ok: false, code: "EXPIRED", message: "License has expired." }, 403);
      }
      if (lic.bound_device_id !== deviceId) return json({ ok: false, code: "DEVICE_MISMATCH", message: "License bound to a different PC." }, 409);
      const token = await buildSignedToken(env, lic, deviceId);
      return json({
        ok: true,
        status: "active",
        licenseKey: lic.license_key,
        customerName: lic.customer_name,
        planType: lic.plan_type,
        expiresAt: lic.plan_type === "lifetime" ? null : lic.expires_at,
        deviceId,
        signedToken: token,
      });
    }

    if (method === "POST" && path === "/api/v1/request-transfer") {
      const body = (await req.json().catch(() => null)) as any;
      const key = String(body?.licenseKey || "").trim().toUpperCase();
      const newDeviceId = String(body?.newDeviceId || "").trim().toLowerCase();
      const newLabel = String(body?.newDeviceLabel || "").trim().slice(0, 80);
      const reason = String(body?.reason || "User requested PC transfer").trim().slice(0, 300);
      if (!key || !isValidDeviceId(newDeviceId)) return json({ ok: false, message: "Valid license key and new Device ID required." }, 400);
      const lic = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ? LIMIT 1").bind(key).first<any>();
      if (!lic) return json({ ok: false, message: "License not found." }, 404);
      const now = new Date().toISOString();
      await env.DB.prepare(
        "UPDATE licenses SET pending_transfer_device_id=?, pending_transfer_device_label=?, pending_transfer_reason=?, pending_transfer_requested_at=?, updated_at=? WHERE id=?"
      )
        .bind(newDeviceId, newLabel, reason, now, now, lic.id)
        .run();
      await env.DB.prepare(
        "INSERT INTO activation_requests (id, license_key, customer_name, customer_email, customer_phone, device_id, device_label, app_version, request_type, status, created_at, resolution_note) VALUES (?, ?, ?, ?, ?, ?, ?, '', 'transfer', 'pending', ?, ?)"
      )
        .bind(crypto.randomUUID(), key, lic.customer_name, lic.customer_email || "", lic.customer_phone || "", newDeviceId, newLabel, now, reason)
        .run();
      await audit(env, "customer", "TRANSFER_REQUEST", key, ip, reason);
      return json({ ok: true, message: `PC transfer request submitted for administrator approval. WhatsApp: ${env.SUPPORT_WHATSAPP}` });
    }

    // ---- PRIVATE ADMIN PAGES (/admin) ----
    if (method === "GET" && (path === "/admin" || path === "/admin/")) {
      const sess = await getAuthenticatedSession(req, env);
      if (!sess) return html(renderLoginPage(env.SUPPORT_WHATSAPP));
      return html(renderAdminDashboard(sess.username, sess.csrfToken, env.SUPPORT_WHATSAPP));
    }

    // ---- ADMIN LOGIN (NO AUTH REQUIRED, STRICTLY RATE LIMITED) ----
    if (method === "POST" && path === "/admin/api/login") {
      const body = (await req.json().catch(() => null)) as any;
      const username = String(body?.username || "").trim();
      const password = String(body?.password || "");
      const totpCode = String(body?.totpCode || "").trim();
      const ipBucket = `login:ip:${ip}`;
      const userBucket = `login:u:${username.toLowerCase()}`;

      if ((await isRateLimited(env, ipBucket, LOCKOUT_MAX_FAILS, LOCKOUT_WINDOW_MS)) || (await isRateLimited(env, userBucket, LOCKOUT_MAX_FAILS, LOCKOUT_WINDOW_MS))) {
        await audit(env, username || "unknown", "LOGIN_LOCKED", ip, ip, "Rate-limit lockout active (15 min)");
        return json({ ok: false, message: "Too many failed login attempts. Account temporarily locked for 15 minutes." }, 429);
      }

      const admin = await getAdminRecord(env);
      if (!admin) {
        return json({ ok: false, message: "Admin credentials secret not initialized. Run setup-secrets.ps1." }, 503);
      }

      const userOk = username === admin.username;
      const pwOk = userOk && (await verifyPasswordPbkdf2(password, admin.passwordHash));
      if (!userOk || !pwOk) {
        await recordAttempt(env, ipBucket, false);
        await recordAttempt(env, userBucket, false);
        await audit(env, username || "unknown", "LOGIN_FAILED", admin.username, ip, "Invalid credentials");
        return json({ ok: false, message: "Invalid username or password." }, 401);
      }

      if (admin.totpEnabled && admin.totpSecretEnc) {
        if (!totpCode) {
          return json({ ok: false, totpRequired: true, message: "Enter your 6-digit authenticator code." }, 401);
        }
        const secretKey = (env.SESSION_SIGNING_SECRET || env.LICENSE_TOKEN_SECRET || "").trim();
        if (!secretKey) return json({ ok: false, message: "Server encryption secret missing." }, 503);
        const totpSecret = await decryptText(admin.totpSecretEnc, secretKey);
        if (!(await verifyTotp(totpSecret, totpCode))) {
          await recordAttempt(env, ipBucket, false);
          await recordAttempt(env, userBucket, false);
          await audit(env, admin.username, "LOGIN_2FA_FAILED", admin.username, ip, "Invalid TOTP code");
          return json({ ok: false, totpRequired: true, message: "Invalid authenticator code." }, 401);
        }
      }

      await env.DB.prepare("DELETE FROM login_attempts WHERE bucket_key IN (?, ?) AND success = 0")
        .bind(ipBucket, userBucket)
        .run();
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
      await audit(env, admin.username, "LOGIN_SUCCESS", admin.username, ip, admin.totpEnabled ? "Authenticated with 2FA" : "Authenticated");

      const cookie = `${SESSION_COOKIE}=${encodeURIComponent(rawSid)}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`;
      return json({ ok: true, username: admin.username }, 200, { "Set-Cookie": cookie });
    }

    // ---- ALL OTHER /admin/api/* REQUIRE VALID SESSION + CSRF ON MUTATIONS ----
    if (path.startsWith("/admin/api/")) {
      const sess = await getAuthenticatedSession(req, env);
      if (!sess) return json({ ok: false, message: "Unauthorized" }, 401);
      if (method !== "GET" && method !== "HEAD") {
        const csrf = req.headers.get("X-CSRF-Token") || "";
        if (csrf !== sess.csrfToken) return json({ ok: false, message: "Invalid CSRF token." }, 403);
      }

      if (method === "POST" && path === "/admin/api/logout") {
        await env.DB.prepare("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?").bind(sess.tokenHash).run();
        await audit(env, sess.username, "LOGOUT", sess.username, ip, "Signed out");
        return json({ ok: true }, 200, { "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0` });
      }

      if (method === "GET" && path === "/admin/api/me") {
        const rec = await getAdminRecord(env);
        return json({ ok: true, username: sess.username, totpEnabled: Boolean(rec?.totpEnabled) });
      }

      if (method === "GET" && path === "/admin/api/overview") {
        const total = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses").first<{ c: number }>())?.c ?? 0;
        const active = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status='active'").first<{ c: number }>())?.c ?? 0;
        const lifetime = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE plan_type='lifetime' AND status='active'").first<{ c: number }>())?.c ?? 0;
        const pendingRequests = (await env.DB.prepare("SELECT COUNT(*) as c FROM activation_requests WHERE status='pending'").first<{ c: number }>())?.c ?? 0;
        const suspendedOrRevoked = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status IN ('suspended','revoked')").first<{ c: number }>())?.c ?? 0;
        const in7d = new Date(Date.now() + 7 * 86_400_000).toISOString();
        const expiringSoon = (await env.DB.prepare("SELECT COUNT(*) as c FROM licenses WHERE status='active' AND plan_type!='lifetime' AND expires_at IS NOT NULL AND expires_at <= ?").bind(in7d).first<{ c: number }>())?.c ?? 0;
        return json({ ok: true, total, active, lifetime, pendingRequests, expiringSoon, suspendedOrRevoked });
      }

      if (method === "GET" && path === "/admin/api/requests") {
        const res = await env.DB.prepare("SELECT * FROM activation_requests WHERE status='pending' ORDER BY created_at DESC LIMIT 200").all();
        return json({ ok: true, requests: res.results || [] });
      }

      const approveMatch = path.match(/^\/admin\/api\/requests\/([^/]+)\/approve$/);
      if (method === "POST" && approveMatch) {
        const reqId = approveMatch[1];
        const body = (await req.json().catch(() => ({}))) as any;
        const ar = await env.DB.prepare("SELECT * FROM activation_requests WHERE id=? AND status='pending' LIMIT 1").bind(reqId).first<any>();
        if (!ar) return json({ ok: false, message: "Pending request not found." }, 404);
        const now = new Date().toISOString();
        if (ar.request_type === "transfer" && ar.license_key) {
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=?, bound_device_label=?, transfer_count=transfer_count+1, pending_transfer_device_id=NULL, pending_transfer_device_label=NULL, pending_transfer_reason=NULL, pending_transfer_requested_at=NULL, updated_at=? WHERE license_key=?"
          )
            .bind(ar.device_id, ar.device_label || "", now, ar.license_key)
            .run();
          await env.DB.prepare("UPDATE activation_requests SET status='approved', resolved_at=?, resolved_by=? WHERE id=?").bind(now, sess.username, reqId).run();
          await audit(env, sess.username, "TRANSFER_APPROVED", ar.license_key, ip, `New device ${ar.device_id.slice(0, 16)}`);
          return json({ ok: true, message: `PC transfer approved for ${ar.license_key}.` });
        }
        const plan = body?.planType === "custom" ? "custom" : "lifetime";
        const days = plan === "lifetime" ? null : Math.max(1, Math.min(3650, Number(body?.durationDays || 365)));
        const expiresAt = days ? new Date(Date.now() + days * 86_400_000).toISOString() : null;
        let key = ar.license_key || generateLicenseKey();
        const existing = await env.DB.prepare("SELECT * FROM licenses WHERE license_key=? LIMIT 1").bind(key).first<any>();
        if (existing) {
          await env.DB.prepare("UPDATE licenses SET status='active', bound_device_id=?, bound_device_label=?, approved_by=?, activated_at=COALESCE(activated_at,?), expires_at=COALESCE(expires_at,?), updated_at=? WHERE id=?")
            .bind(ar.device_id, ar.device_label || "", sess.username, now, expiresAt, now, existing.id)
            .run();
        } else {
          await env.DB.prepare(
            "INSERT INTO licenses (id, license_key, customer_name, customer_email, customer_phone, plan_type, duration_days, status, bound_device_id, bound_device_label, activated_at, expires_at, approved_by, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, '', ?, ?)"
          )
            .bind(crypto.randomUUID(), key, ar.customer_name, ar.customer_email || "", ar.customer_phone || "", plan, days, ar.device_id, ar.device_label || "", now, expiresAt, sess.username, now, now)
            .run();
        }
        await env.DB.prepare("UPDATE activation_requests SET status='approved', license_key=?, resolved_at=?, resolved_by=? WHERE id=?").bind(key, now, sess.username, reqId).run();
        await audit(env, sess.username, "REQUEST_APPROVED", key, ip, `${ar.customer_name} (${plan}${days ? " " + days + "d" : ""})`);
        return json({ ok: true, licenseKey: key, message: `Approved & issued ${key}.` });
      }

      const rejectMatch = path.match(/^\/admin\/api\/requests\/([^/]+)\/reject$/);
      if (method === "POST" && rejectMatch) {
        const reqId = rejectMatch[1];
        const body = (await req.json().catch(() => ({}))) as any;
        const now = new Date().toISOString();
        await env.DB.prepare("UPDATE activation_requests SET status='rejected', resolved_at=?, resolved_by=?, resolution_note=? WHERE id=? AND status='pending'")
          .bind(now, sess.username, String(body?.note || "").slice(0, 300), reqId)
          .run();
        await audit(env, sess.username, "REQUEST_REJECTED", reqId, ip, String(body?.note || ""));
        return json({ ok: true, message: "Request rejected." });
      }

      if (method === "GET" && path === "/admin/api/licenses") {
        const q = (url.searchParams.get("q") || "").trim();
        const res = q
          ? await env.DB.prepare(
              "SELECT * FROM licenses WHERE license_key LIKE ? OR customer_name LIKE ? OR customer_email LIKE ? OR COALESCE(bound_device_id,'') LIKE ? ORDER BY created_at DESC LIMIT 200"
            )
              .bind(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`)
              .all()
          : await env.DB.prepare("SELECT * FROM licenses ORDER BY created_at DESC LIMIT 200").all();
        return json({ ok: true, licenses: res.results || [] });
      }

      if (method === "POST" && path === "/admin/api/licenses") {
        const body = (await req.json().catch(() => null)) as any;
        const name = String(body?.customerName || "").trim();
        if (name.length < 2) return json({ ok: false, message: "Customer name is required." }, 400);
        const rawPlan = String(body?.planType || "lifetime");
        const plan = ["lifetime", "annual", "monthly", "custom"].includes(rawPlan) ? rawPlan : "lifetime";
        const days = plan === "lifetime" ? null : plan === "annual" ? 365 : plan === "monthly" ? 30 : Math.max(1, Math.min(3650, Number(body?.durationDays || 90)));
        const expiresAt = days ? new Date(Date.now() + days * 86_400_000).toISOString() : null;
        const key = generateLicenseKey();
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        await env.DB.prepare(
          "INSERT INTO licenses (id, license_key, customer_name, customer_email, customer_phone, plan_type, duration_days, status, expires_at, approved_by, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)"
        )
          .bind(id, key, name.slice(0, 120), String(body?.customerEmail || "").trim().slice(0, 150), String(body?.customerPhone || "").trim().slice(0, 40), plan, days, expiresAt, sess.username, String(body?.notes || "").slice(0, 300), now, now)
          .run();
        const created = await env.DB.prepare("SELECT * FROM licenses WHERE id=?").bind(id).first();
        await audit(env, sess.username, "LICENSE_CREATED", key, ip, `${name} (${plan})`);
        return json({ ok: true, license: created }, 201);
      }

      const licAct = path.match(/^\/admin\/api\/licenses\/([^/]+)\/(renew|suspend|reactivate|revoke|approve-transfer)$/);
      if (method === "POST" && licAct) {
        const [, licId, act] = licAct;
        const lic = await env.DB.prepare("SELECT * FROM licenses WHERE id=? LIMIT 1").bind(licId).first<any>();
        if (!lic) return json({ ok: false, message: "License not found." }, 404);
        const now = new Date().toISOString();
        if (act === "suspend") {
          await env.DB.prepare("UPDATE licenses SET status='suspended', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_SUSPENDED", lic.license_key, ip, "");
          return json({ ok: true, message: "License suspended." });
        }
        if (act === "reactivate") {
          await env.DB.prepare("UPDATE licenses SET status='active', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_REACTIVATED", lic.license_key, ip, "");
          return json({ ok: true, message: "License reactivated." });
        }
        if (act === "revoke") {
          await env.DB.prepare("UPDATE licenses SET status='revoked', updated_at=? WHERE id=?").bind(now, licId).run();
          await audit(env, sess.username, "LICENSE_REVOKED", lic.license_key, ip, "");
          return json({ ok: true, message: "License revoked." });
        }
        if (act === "renew") {
          const body = (await req.json().catch(() => ({}))) as any;
          if (body?.lifetime) {
            await env.DB.prepare("UPDATE licenses SET plan_type='lifetime', duration_days=NULL, expires_at=NULL, status='active', updated_at=? WHERE id=?").bind(now, licId).run();
            await audit(env, sess.username, "LICENSE_UPGRADED_LIFETIME", lic.license_key, ip, "");
            return json({ ok: true, message: "License upgraded to Lifetime." });
          }
          const addDays = Math.max(1, Math.min(3650, Number(body?.days || 365)));
          const base = lic.expires_at && new Date(lic.expires_at).getTime() > Date.now() ? new Date(lic.expires_at).getTime() : Date.now();
          const nextExp = new Date(base + addDays * 86_400_000).toISOString();
          await env.DB.prepare("UPDATE licenses SET plan_type='custom', expires_at=?, status='active', updated_at=? WHERE id=?").bind(nextExp, now, licId).run();
          await audit(env, sess.username, "LICENSE_RENEWED", lic.license_key, ip, `+${addDays} days -> ${nextExp.slice(0, 10)}`);
          return json({ ok: true, message: `Renewed until ${nextExp.slice(0, 10)}.` });
        }
        if (act === "approve-transfer") {
          if (!lic.pending_transfer_device_id) return json({ ok: false, message: "No pending transfer." }, 400);
          await env.DB.prepare(
            "UPDATE licenses SET bound_device_id=?, bound_device_label=?, transfer_count=transfer_count+1, pending_transfer_device_id=NULL, pending_transfer_device_label=NULL, pending_transfer_reason=NULL, pending_transfer_requested_at=NULL, updated_at=? WHERE id=?"
          )
            .bind(lic.pending_transfer_device_id, lic.pending_transfer_device_label || "", now, licId)
            .run();
          await audit(env, sess.username, "TRANSFER_APPROVED", lic.license_key, ip, `Device -> ${lic.pending_transfer_device_id.slice(0, 16)}`);
          return json({ ok: true, message: "PC transfer approved." });
        }
      }

      if (method === "GET" && path === "/admin/api/audit") {
        const res = await env.DB.prepare("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200").all();
        return json({ ok: true, logs: res.results || [] });
      }

      if (method === "POST" && path === "/admin/api/security/change-password") {
        const body = (await req.json().catch(() => null)) as any;
        const curPw = String(body?.currentPassword || "");
        const newPw = String(body?.newPassword || "");
        if (newPw.length < 10) return json({ ok: false, message: "New password must be at least 10 characters." }, 400);
        const admin = await getAdminRecord(env);
        if (!admin || !(await verifyPasswordPbkdf2(curPw, admin.passwordHash))) {
          return json({ ok: false, message: "Current password is incorrect." }, 401);
        }
        const newHash = await hashPasswordPbkdf2(newPw);
        const now = new Date().toISOString();
        await env.DB.prepare(
          "INSERT INTO admin_credentials (username, password_hash, totp_secret_enc, totp_enabled, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at"
        )
          .bind(admin.username, newHash, admin.totpSecretEnc, admin.totpEnabled ? 1 : 0, now)
          .run();
        // Revoke all other sessions
        await env.DB.prepare("UPDATE admin_sessions SET revoked=1 WHERE username=? AND token_hash!=?").bind(admin.username, sess.tokenHash).run();
        await audit(env, admin.username, "PASSWORD_CHANGED", admin.username, ip, "Other sessions revoked");
        return json({ ok: true, message: "Password updated and other sessions signed out." });
      }

      if (method === "POST" && path === "/admin/api/security/totp/setup") {
        const secret = generateTotpSecret();
        const uri = `otpauth://totp/${encodeURIComponent("AI Shield Admin:" + sess.username)}?secret=${secret}&issuer=${encodeURIComponent("AI Shield Total Security")}&digits=6&period=30`;
        return json({ ok: true, secret, otpauthUri: uri });
      }

      if (method === "POST" && path === "/admin/api/security/totp/enable") {
        const body = (await req.json().catch(() => null)) as any;
        const secret = String(body?.secret || "").trim();
        const code = String(body?.code || "").trim();
        if (!(await verifyTotp(secret, code))) return json({ ok: false, message: "Invalid 6-digit code. Try again." }, 400);
        const admin = await getAdminRecord(env);
        if (!admin) return json({ ok: false, message: "Admin record missing." }, 500);
        const encKey = (env.SESSION_SIGNING_SECRET || env.LICENSE_TOKEN_SECRET || "").trim();
        if (!encKey) return json({ ok: false, message: "Server encryption secret missing." }, 503);
        const encSecret = await encryptText(secret, encKey);
        await env.DB.prepare(
          "INSERT INTO admin_credentials (username, password_hash, totp_secret_enc, totp_enabled, updated_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(username) DO UPDATE SET totp_secret_enc=excluded.totp_secret_enc, totp_enabled=1, updated_at=excluded.updated_at"
        )
          .bind(admin.username, admin.passwordHash, encSecret, new Date().toISOString())
          .run();
        await audit(env, admin.username, "TOTP_ENABLED", admin.username, ip, "Authenticator 2FA enabled");
        return json({ ok: true, message: "Two-factor authentication enabled." });
      }

      if (method === "POST" && path === "/admin/api/security/totp/disable") {
        const body = (await req.json().catch(() => null)) as any;
        const admin = await getAdminRecord(env);
        if (!admin || !(await verifyPasswordPbkdf2(String(body?.currentPassword || ""), admin.passwordHash))) {
          return json({ ok: false, message: "Invalid current password." }, 401);
        }
        await env.DB.prepare("UPDATE admin_credentials SET totp_secret_enc=NULL, totp_enabled=0, updated_at=? WHERE username=?")
          .bind(new Date().toISOString(), admin.username)
          .run();
        await audit(env, admin.username, "TOTP_DISABLED", admin.username, ip, "Authenticator 2FA disabled");
        return json({ ok: true, message: "Two-factor authentication disabled." });
      }

      return json({ ok: false, message: "Admin API endpoint not found." }, 404);
    }

    return json({ ok: false, message: "Not found." }, 404);
  },
};
