# Changelog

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
