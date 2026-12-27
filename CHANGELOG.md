# Changelog

## [1.4.0] — 2026-12-27
### Added
- **Single Cloudflare Worker Licensing & Private Admin Console (`cloudflare-worker/`):** Deployed `ai-shield` (`https://ai-shield.shlokpatel303345.workers.dev`) bound to existing D1 database `ai-shield-licenses` (`ebd7ceab-e0aa-4201-b81e-ddcab4593738`).
  - Public activation API: `/api/v1/health`, `/request-activation`, `/activate`, `/verify`, `/request-transfer`.
  - Private admin console (`/admin`): salted PBKDF2-SHA256 (`100,000` iterations) auth for `Ravi Patel`, HttpOnly/Secure/SameSite=Strict session cookies, CSRF protection, `5`-fail `15`-min lockout, audit logs, optional TOTP 2FA, Change Password, manual approval queue, 1-license-per-PC binding, lifetime/custom plans, renew/suspend/reactivate/revoke, and admin-approved PC transfer.
  - Zero hardcoded passwords; `scripts/setup-secrets.ps1` prompts locally via `Read-Host -AsSecureString` and uploads only hashes/secrets via `npx.cmd wrangler secret put`.
- **Compulsory Desktop License Activation Gate & WhatsApp Support (`+91 6353017537`):** Added `LicenseService` (`DPAPI`-encrypted `%LocalAppData%\AIShield\Config\license.dat`, deterministic hardware SHA-256 Device ID, strict offline fallback for active cached tokens, server revocation persistence), blocking overlay in `MainWindow.xaml`, manual approval & PC transfer request tabs, dynamic sidebar license badge, and WhatsApp support links (`+91 6353017537`) in the activation gate, sidebar, Help, and `Settings → About`.
- **Unit Tests (`LicenseServiceTests`):** Verifies deterministic Device ID hashing, expiry/revocation/suspension/mismatch rules, DPAPI round-trip caching, offline validity, and persistent revocation enforcement.

### Preserved
- Zero external malware analysis APIs — all antivirus, real-time `clamd`, YARA, ML.NET ClaMP, DNS ad/phishing blocker, cleaner, parental controls, and Water Reminder features remain 100% local.

## [1.3.0] — 2026-12-27
### Added
- **Persistent Loopback `clamd` Engine (`ClamAvDaemonClient`):** Runs bundled `clamd.exe` strictly on `127.0.0.1` (`zINSTREAM\0` protocol) for millisecond real-time scans without reloading ~112 MB of CVDs per file, with clean fallback to `clamscan.exe`.
- **Upgraded Real-Time Protection (`RealtimeProtectionEngine`):** Monitors real user `Downloads`, `BrowserDownloads`, `Desktop` (incl. OneDrive), `Documents` (incl. OneDrive), `Temp`, `Startup`, `CommonStartup`, configured folders, and removable drives. Adds incomplete download deferral (`.crdownload`/`.part`), symlink/junction guards, 60-second periodic reconciliation sweeps, overflow-triggered reconciliation, and persistent `pending_notifications` queue delivery.
- **Extension-Free System-Wide Ad & Phishing Blocker (`LocalDnsFilterServer` + `WindowsDnsConfigurator`):** Loopback RFC 1035 UDP DNS filter (`127.0.0.1:53` / `[::1]:53`) with zero browser extension required, EasyList/EasyPrivacy/Peter Lowe/Indian regional domain loading, allowlist & captive-portal safety bypasses, VPN/enterprise DoH detection, reversible per-adapter DNS backup & restore (also runs on `--cleanup-network`), `Test Ad Blocker` self-probe, and real DNS query counters.
- **Native Windows Toast Notifications & Per-User Tray Agent (`NativeToastService`):** Session-0-safe notification bridge using `Windows.UI.Notifications` for `AI Shield — Threat Detected`, `Dangerous Website Blocked`, and `Time to Drink Water!` with action buttons and upgraded system tray toggles (`Ad Blocker ON/OFF`, `Water Reminder ON/OFF`, `Pause Water Reminders`).
- **Water Reminder & Local Hydration Tracking (`Settings → Water Reminder`):** Master toggle, presets (`15m`–`3h`) + custom hours/minutes, active days, start/end window, quiet hours, snooze/skip/pause, live countdown, original synthesized offline WAV droplet sound (`0–100%` volume), blue droplet PNG icon, configurable goal/glass size, quick add (`150`/`200`/`250`/`500` ml + custom), undo last, and reset today (zero auto-record).

### Security
- **SQLite Schema v4:** Added `water_reminder_settings`, `hydration_logs`, and `pending_notifications` tables while preserving split `security.db`/`user.db` ownership and hardened ACLs.

## [1.2.0] — 2026-12-27
### Fixed (Critical Antivirus Detection Release)
- **Split-Brain Definitions Fallback (`AIShieldStorageOptions`):** Fixed the root cause where an empty `C:\ProgramData\AIShield\Definitions` directory (containing only `parental_browser_rules.json`) shadowed valid ClamAV `.cvd` databases in `%LocalAppData%\AIShield\Definitions`, causing ClamAV to be silently skipped in scans and updates to report `Not downloaded`.
- **YARA 4.6.0 Win64 `--scan-list` Encoding Bug (`YaraEngine`):** Fixed the upstream UTF-8 bug where `yara64.exe --scan-list` misinterpreted UTF-8 file paths as `wchar_t*` (`error scanning ????: could not open file` with exit code `0`). Now writes UTF-16LE (no BOM, LF-only) and inspects stderr so engine errors are never silently ignored.
- **ClamAV Exit Code & Error Reporting (`ClamAvEngine` / `ScanOrchestrator`):** Correctly interprets exit code `0` (clean), `1` (threat detected), and `2` (error), propagates engine errors into `ScanReport.EngineErrors`, and refuses to report a fake clean scan when an engine errors out or a target file disappears (e.g., intercepted by Microsoft Defender / Win32 `ERROR_VIRUS_INFECTED` `225`).
- **Real-Time User Folder Resolution (`UserShellFoldersResolver`):** Fixed `AIShieldService` (`LocalSystem`) watching `systemprofile` instead of real interactive user folders. Now resolves `Downloads`, `Desktop` (including OneDrive-redirected Desktop), `AppData\Local\Temp`, and `Startup` via loaded `HKEY_USERS\<SID>\...\User Shell Folders` and user profile enumeration.
- **Official EICAR Spec Tolerance (`EicarDetector` / `aishield_baseline.yar`):** Content-only validation (no filename shortcut, no literal EICAR string in source) now accepts both exact 68-byte EICAR and 69..128-byte files with strictly ASCII trailing whitespace (`CR`/`LF`/space/tab).
- **Shared Definition Updates & Live Tray Notifications:** Increased `NamedPipeIpcClient` timeouts (`6m` for FreshClam, `150s` for Self-Test), routed definition updates through `AIShieldService` IPC when connected so shared `%ProgramData%\AIShield\Definitions` updates directly, and added 8-second IPC event polling to surface live tray notifications for service-side detections/quarantines.

### Added
- **Validated Local ML.NET Malware Classifier (`AIShield-ClaMP-MLNet-SDCA` v1.2.0):** Bundled 5.2 KB SHA-256-verified ML.NET model trained on `ClaMP_Integrated-5184.csv` (CC BY 4.0, 5,210 real PE samples, 21 architecture-invariant PE features). Holdout: 95.11% accuracy, 94.75% precision, 95.96% recall, 0.984 AUC, 5.82% FPR (`@0.50`), 0/55 false positives on real Windows 11 benign binaries (`maxProb=0.280`). Advisory only — never auto-deletes solely on AI score.
- **Built-In 12-Point Protection Self-Test (`Settings → Self-Test`):** Tests service IPC, ClamAV, CVD integrity, harmless EICAR detection (reporting `NOT VERIFIED` honestly if Defender intercepts), YARA UTF-16LE, Local AI model, real-time user-folder monitoring, quarantine ACLs, event logging, notification readiness, Firewall, and split SQLite DB health.

## [1.1.0] — 2026-12-27
### Added
- **AI Shield Ad Blocker** integrated under *Internet Security*: Peter Lowe's list, EasyList, EasyPrivacy, optional EasyList Indian Regional, custom allowed/blocked domains, Pause toggle, VPN/tunnel notice, real SQLite event counters, atomic filter updates with offline fallback, and reversible delimited hosts-file blocking with backup & restore.
- **Upgraded MV3 Browser Extension (`browser-extension/`):** Supports Edge, Chrome, Brave, Chromium, and Firefox 115+. Added cosmetic element hiding, optional cookie-banner filter, popup controls, allowlist, pause, and red-shield `Dangerous Website Blocked` warning page.
- **Advanced Anti-Phishing Heuristics:** Offline detection for unencrypted banking/UPI/KYC lures, tech-support scams, raw IP hosts, punycode IDNs, and high-abuse TLDs.
- **Advanced PC Cleaner & Storage Analyzer:** `Quick Clean` and `Custom Clean` modes, large-file analysis, SHA-256 Duplicate File Finder (zero auto-deletion), and SSD/HDD-aware `Optimize-Volume` (`-ReTrim` for SSDs).
- **About Page & Indian Branding:** Respectful vector Indian Tricolor emblem, `Developed by Ravi Patidar`, `Made in India`, `Made For India`, open-source attribution, and non-affiliation notice.
- **Uninstall Network Cleanup:** `--cleanup-network` removes AI Shield hosts-file entries cleanly on uninstall.
- **GitHub Actions CI/CD:** Complete `windows-2025` pipeline publishing `AIShieldSetup.exe`, `AIShieldTotalSecurity-win-x64.zip`, `SHA256SUMS.txt`, `SIGNING_STATUS.txt`, `sbom.json`, and prerelease GitHub Releases on `v*` tags.

### Security
- **Hardened ACLs:** Explicit language-independent `icacls /inheritance:r` rules strip inherited `BUILTIN\Users` permissions from `%ProgramData%\AIShield\Database`, `Quarantine`, `Config`, `Logs`, `Reports`, `DefinitionsBackup`, and `DefinitionsStaging`.
- **SQLite Schema v3:** Added `adblock_policy` and `adblock_events` tables.

## [1.0.0] — 2026-12-27
- Initial **AI Shield Total Security** release: zero external analysis APIs, split-ownership SQLite (`security.db` / `user.db`, permanent `SQLite Error 8` fix), 10-step verified First-Time Setup, compact centered `960 × 600` window, dynamic 5-state vector shield, ClamAV 1.5.5 + FreshClam, batched YARA 4.6.0, Smart Incremental Scan, PC Health Checkup, Family Protection & Parental Control, Controlled Folder Access & Exploit Protection, Offline Scan readiness, and `.asq` AES-256-GCM quarantine.
