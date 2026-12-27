# Changelog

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
