#!/usr/bin/env node
/**
 * AI Shield Total Security — Cloudflare Worker Secret Initializer
 * Pure Node.js built-ins (no npm packages, zero PowerShell execution-policy dependency).
 * Uses `npx.cmd` on Windows so restricted `npx.ps1` never blocks execution.
 *
 * Flags:
 *   --status                 List configured vs missing secret names only (never values)
 *   --init-non-interactive   Generate & upload missing non-password CSPRNG secrets only
 *   --reset-password         Prompt & update ADMIN_PASSWORD_HASH even if already set
 *   --rotate-session         Rotate SESSION_SIGNING_SECRET even if already set
 *   --rotate-signing-keys    WARNING: Rotate LICENSE_HASH_SECRET + ECDSA P-256 keypair (invalidates existing keys/tokens)
 */
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_DIR = path.resolve(__dirname, "..");
const WRANGLER_CMD = process.platform === "win32" ? "npx.cmd" : "npx";
const ADMIN_USERNAME_VALUE = "Ravi Patel";
const PBKDF2_ITERATIONS = 100_000; // Cloudflare Workers Web Crypto cap

const args = new Set(process.argv.slice(2));
const statusOnly = args.has("--status");
const nonInteractive = args.has("--init-non-interactive");
const resetPassword = args.has("--reset-password");
const rotateSession = args.has("--rotate-session");
const rotateSigningKeys = args.has("--rotate-signing-keys");

const REQUIRED_SECRETS = [
  "ADMIN_USERNAME",
  "ADMIN_PASSWORD_HASH",
  "SESSION_SIGNING_SECRET",
  "LICENSE_HASH_SECRET",
  "LICENSE_SIGNING_PRIVATE_KEY",
  "LICENSE_PUBLIC_KEY_SPKI",
];

function runWrangler(wranglerArgs, input) {
  const fullCmd = [WRANGLER_CMD, "wrangler", ...wranglerArgs].join(" ");
  const res = spawnSync(fullCmd, {
    cwd: WORKER_DIR,
    input,
    encoding: "utf8",
    shell: true,
    stdio: [input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
  });
  return res;
}

function listExistingSecretNames() {
  const res = runWrangler(["secret", "list", "--format", "json"]);
  if (res.status !== 0) {
    throw new Error(`wrangler secret list failed (exit ${res.status}): ${(res.stderr || res.stdout || "").trim()}`);
  }
  const parsed = JSON.parse((res.stdout || "[]").trim() || "[]");
  return new Set(parsed.map((item) => item.name));
}

function putSecret(name, value) {
  const res = runWrangler(["secret", "put", name], value);
  if (res.status !== 0) {
    throw new Error(`Failed to upload secret ${name} (exit ${res.status}): ${(res.stderr || res.stdout || "").trim()}`);
  }
  console.log(`  [OK] Uploaded secret: ${name}`);
}

function hashPasswordPbkdf2(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, PBKDF2_ITERATIONS, 32, "sha256");
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${salt.toString("hex")}$${derived.toString("hex")}`;
}

function readHiddenLine(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("Interactive terminal (TTY) required for hidden password entry."));
      return;
    }
    process.stdout.write(promptText);
    const stdin = process.stdin;
    const prevRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let buf = "";

    const onData = (ch) => {
      if (ch === "\r" || ch === "\n" || ch === "\u0004") {
        stdin.removeListener("data", onData);
        stdin.setRawMode(Boolean(prevRaw));
        stdin.pause();
        process.stdout.write("\n");
        resolve(buf);
      } else if (ch === "\u0003") {
        stdin.removeListener("data", onData);
        stdin.setRawMode(Boolean(prevRaw));
        stdin.pause();
        process.stdout.write("\n");
        reject(new Error("Cancelled by user."));
      } else if (ch === "\u007f" || ch === "\b") {
        if (buf.length > 0) {
          buf = buf.slice(0, -1);
          process.stdout.write("\b \b");
        }
      } else if (ch >= " ") {
        buf += ch;
        process.stdout.write("*");
      }
    };
    stdin.on("data", onData);
  });
}

async function main() {
  console.log("=== AI Shield Total Security — Worker Secret Setup ===");
  const existing = listExistingSecretNames();

  if (statusOnly) {
    for (const name of REQUIRED_SECRETS) {
      console.log(`  ${existing.has(name) ? "[SET]    " : "[MISSING]"} ${name}`);
    }
    process.exit(existing.size >= REQUIRED_SECRETS.length ? 0 : 2);
  }

  // 1. Admin username secret (never stored in public wrangler.toml [vars])
  if (!existing.has("ADMIN_USERNAME")) {
    putSecret("ADMIN_USERNAME", ADMIN_USERNAME_VALUE);
  } else {
    console.log("  [REUSE] ADMIN_USERNAME already set.");
  }

  // 2. Session signing secret
  if (!existing.has("SESSION_SIGNING_SECRET") || rotateSession) {
    putSecret("SESSION_SIGNING_SECRET", crypto.randomBytes(32).toString("base64"));
  } else {
    console.log("  [REUSE] SESSION_SIGNING_SECRET already set.");
  }

  // 3. License key HMAC pepper
  if (!existing.has("LICENSE_HASH_SECRET") || rotateSigningKeys) {
    putSecret("LICENSE_HASH_SECRET", crypto.randomBytes(32).toString("base64"));
  } else {
    console.log("  [REUSE] LICENSE_HASH_SECRET already set.");
  }

  // 4. ECDSA P-256 (ES256) license entitlement keypair
  if (!existing.has("LICENSE_SIGNING_PRIVATE_KEY") || !existing.has("LICENSE_PUBLIC_KEY_SPKI") || rotateSigningKeys) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const privDerB64 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
    const pubSpkiB64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
    putSecret("LICENSE_SIGNING_PRIVATE_KEY", privDerB64);
    putSecret("LICENSE_PUBLIC_KEY_SPKI", pubSpkiB64);
    console.log(`  [PUBLIC_SPKI_BASE64] ${pubSpkiB64}`);
  } else {
    console.log("  [REUSE] LICENSE_SIGNING_PRIVATE_KEY & LICENSE_PUBLIC_KEY_SPKI already set.");
  }

  // 5. Admin password hash (strictly interactive hidden input)
  if (!existing.has("ADMIN_PASSWORD_HASH") || resetPassword) {
    if (nonInteractive) {
      console.log("  [PENDING] ADMIN_PASSWORD_HASH requires interactive local input via scripts\\setup-secrets.cmd.");
      return;
    }
    const pw1 = await readHiddenLine("Enter NEW administrator password (min 10 chars): ");
    if (pw1.length < 10) throw new Error("Password must be at least 10 characters.");
    const pw2 = await readHiddenLine("Confirm administrator password: ");
    if (pw1 !== pw2) throw new Error("Passwords do not match.");
    const hash = hashPasswordPbkdf2(pw1);
    putSecret("ADMIN_PASSWORD_HASH", hash);
  } else {
    console.log("  [REUSE] ADMIN_PASSWORD_HASH already set (use --reset-password to change).");
  }

  console.log("\nSecret verification:");
  const after = listExistingSecretNames();
  let allOk = true;
  for (const name of REQUIRED_SECRETS) {
    const ok = after.has(name);
    if (!ok) allOk = false;
    console.log(`  ${ok ? "[SET]    " : "[MISSING]"} ${name}`);
  }
  if (!allOk) process.exit(1);
  console.log("\nAll required production Worker secrets are configured.");
}

main().catch((err) => {
  console.error(`\n[ERROR] ${err.message}`);
  process.exit(1);
});
