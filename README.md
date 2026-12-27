<p align="center">
  <img src="assets/aishield_logo.png" alt="AI Shield Total Security Logo" width="110" />
</p>

<h1 align="center">AI Shield Total Security</h1>
<p align="center"><b>Smarter Protection. A Safer You.</b></p>
<p align="center">
  Developed by <b>Ravi Patidar</b> • <b>Made in India 🇮🇳</b> • <b>Made For India</b>
</p>

<p align="center">
  <a href="https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/actions/workflows/build-windows.yml">
    <img src="https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/actions/workflows/build-windows.yml/badge.svg" alt="Windows Build Status" />
  </a>
  <a href="https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/releases">
    <img src="https://img.shields.io/github/v/release/TN027/AI-SHIELD-TOTAL-SECURITY?include_prereleases&label=release" alt="Latest Release" />
  </a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0788F5" alt="Windows x64" />
  <img src="https://img.shields.io/badge/external%20APIs-zero-48E329" alt="Zero External APIs" />
</p>

---

**AI Shield Total Security** is a **local-first, zero-external-API** native Windows x64 antivirus, ad blocker, anti-phishing shield, family protection, and advanced PC performance application built with **C# / .NET 10 LTS**, **WPF (MVVM)**, **SQLite**, **ClamAV 1.5.5 + FreshClam**, **YARA 4.6.0**, **Microsoft Defender integration**, **ONNX Runtime / ML.NET**, and **Inno Setup 6**.

> **Honest Notice:** No antivirus guarantees detection of every threat, and domain-based filtering cannot block every first-party ad. AI Shield is independent open-source software — no government affiliation or endorsement is claimed. It coexists with Microsoft Defender, Windows Firewall, and SmartScreen.

---

## Download

- **All Releases & Pre-releases:** [https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/releases](https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/releases)
- **Latest Release Page:** [https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/releases/latest](https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/releases/latest)
- **Recommended Install:** Download `AIShieldSetup.exe` and `SHA256SUMS.txt`, verify the SHA-256 hash (`Get-FileHash .\AIShieldSetup.exe -Algorithm SHA256`), check `SIGNING_STATUS.txt` (unsigned development builds trigger standard Windows SmartScreen warnings), and run Setup.

---

## Key Features (v1.4.0)

- **Mandatory PC-Bound License Activation & WhatsApp Support (`+91 6353017537`):** Single Cloudflare Worker (`ai-shield`) backed by D1 (`ai-shield-licenses`) with 1-license-per-PC binding, manual admin approval, PC transfer requests, lifetime/custom plans, DPAPI-encrypted offline verification cache, private PBKDF2-SHA256 admin console (`/admin` with CSRF, lockout, audit history, optional TOTP 2FA), and direct WhatsApp support.
- **Zero External Malware Analysis APIs:** No VirusTotal API, MalwareBazaar API, cloud AI, API keys, ads, Firebase, or telemetry. All malware scanning, real-time monitoring, ad blocking, local AI, cleaning, and water reminders run 100% locally.
- **Lifetime Security:** All core features available offline without activation or payment.
- **Compact Centered Desktop Window:** `960 × 600` logical px (min `800 × 520`, max `85% × 85%` working area, never fullscreen), dark navy `#061426` / neon green `#48E329` / blue `#0788F5`, dynamic 5-state beveled vector shield, and **Reduced Motion** support.
- **10-Item Sidebar:** `Home`, `Scan`, `Protection`, `Internet Security`, `Privacy`, `Family Protection`, `PC Performance`, `Reports`, `Update`, `Settings`.
- **Antivirus & Fast Real-Time Scanning:** **Quick Scan**, **Full System Scan**, **Smart Incremental Scan**, **Custom Scan**, **USB Scan**, **Scheduled Scan**, **Microsoft Defender**, and **Offline Scan readiness**. Includes persistent loopback `clamd.exe` daemon (`127.0.0.1` `zINSTREAM\0`), `clamscan --file-list` (exit `0`/`1`/`2`), UTF-16LE no-BOM `yara64 --scan-list`, real user-folder monitoring (incl. OneDrive Desktop/Documents, browser downloads, `.crdownload` deferral, 60 s reconciliation sweeps), and native Windows Toast notifications.
- **Extension-Free System-Wide Ad & Phishing Blocker (*Internet Security*):** Loopback RFC 1035 UDP DNS filter (`127.0.0.1:53` / `[::1]:53`) with zero browser extension required (Chrome, Edge, Firefox, Brave, Opera, desktop apps), reversible per-adapter DNS backup & restore (`--cleanup-network`), VPN/enterprise DoH detection, EasyList/EasyPrivacy/Peter Lowe/Indian regional filters, `Test Ad Blocker` self-probe, and real DNS query counters.
- **Water Reminder & Local Hydration Tracking (*Settings → Water Reminder*):** Independent optional wellness feature with master toggle, presets (`15m`–`3h`) + custom hours/minutes, active days, quiet hours, snooze/skip/pause, live countdown, original offline WAV droplet sound (`0–100%` volume), blue droplet icon, daily goal/glass size, quick add (`150`/`200`/`250`/`500` ml), undo last, and reset today (zero auto-record).
- **Validated Local ML.NET Malware Classifier (`AIShield-ClaMP-MLNet-SDCA` v1.2.0):** Bundled 5.2 KB SHA-256-verified model trained offline on `ClaMP_Integrated-5184.csv` (CC BY 4.0, 5,210 real Windows PE samples, 21 architecture-invariant features). Holdout: 95.11% accuracy, 94.75% precision, 95.96% recall, 0.984 AUC, 5.82% FPR (`@0.50`), 0/55 false positives on real Windows 11 benign binaries. Advisory only — never auto-deletes solely on AI score.
- **Built-In 12-Point Protection Self-Test (*Settings → Self-Test*):** Live verification of service IPC, ClamAV, CVD integrity, harmless EICAR test signature, YARA UTF-16LE, Local AI model, real-time user-folder monitoring (including OneDrive-redirected Desktop), quarantine ACLs, event logging, notifications, Firewall, and SQLite DB health.
- **Hardened Split-Ownership SQLite (schema v3):**
  - Service-owned `%ProgramData%\AIShield\Database\security.db` & `Quarantine\` (`SYSTEM` and `Administrators` only via `icacls /inheritance:r`).
  - Per-user writable `%LocalAppData%\AIShield\Database\user.db` (permanently resolves `SQLite Error 8`).
- **AI Shield Ad Blocker & Anti-Phishing (*Internet Security*):** EasyList, EasyPrivacy, Peter Lowe's list, optional EasyList Indian Regional, real SQLite event counters, VPN warning, reversible delimited hosts-file blocking (`--cleanup-network` on uninstall), and offline anti-phishing heuristics.
- **MV3 Browser Extension (`browser-extension/`):** Compatible with Edge, Chrome, Brave, Chromium, and Firefox 115+. Includes cosmetic element hiding, optional cookie-banner hiding, allowlist, pause, custom rules, and red-shield `Dangerous Website Blocked` page.
- **Family Protection & Parental Control:** Salted PBKDF2-SHA256 PIN (5-attempt lockout), local Windows accounts, weekday/weekend schedules, daily limits, blocked domains & restricted app lists, temporary exceptions, and admin recovery.
- **PC Health Checkup, Advanced Cleaner & Storage Analyzer (*PC Performance*):** Live diagnostics with transparent score formula, `Quick Clean` / `Custom Clean`, symlink-safe path guards, large-file analysis, SHA-256 Duplicate File Finder (zero auto-deletion), SSD/HDD-aware `Optimize-Volume`, reversible Startup Manager, Gaming & Battery Saver modes.
- **Ransomware, Exploit Protection, Firewall & Quarantine:** Controlled Folder Access controls, `Set-ProcessMitigation` (DEP+ASLR), Windows Firewall profiles + duplicate-rule guard + rollback, and AES-256-GCM `.asq` quarantine with mandatory rescan before restore.

---

## Browser Extension Activation

1. Open `edge://extensions`, `chrome://extensions`, or `brave://extensions` (or `about:debugging` in Firefox 115+).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `C:\Program Files\AI Shield Total Security\browser-extension` (or the `browser-extension/` folder inside the portable ZIP).

---

## Build From Source

```powershell
dotnet restore AIShieldTotalSecurity.sln --force-evaluate
dotnet build AIShieldTotalSecurity.sln -c Release --no-restore
dotnet test tests/AIShield.Tests/AIShield.Tests.csproj -c Release --no-build
dotnet publish src/AIShield.UI/AIShield.UI.csproj -c Release -r win-x64 --self-contained true -o artifacts/publish/ui
dotnet publish src/AIShield.Service/AIShield.Service.csproj -c Release -r win-x64 --self-contained true -o artifacts/publish/service
./installer/scripts/stage-engines.ps1 -OutputDir "installer/staged/engines" -FailOnError
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" "/DAppVersion=1.3.0" "/DRequireEngines=1" "/DStagedEnginesDir=staged\engines" "installer\AIShieldTotalSecurity.iss"
```

---

## Known Limitations

- **Local AI model (`AIShield-ClaMP-MLNet-SDCA`):** Trained on 1992–2012 PE32/PE samples from ClaMP (CC BY 4.0); complements — never replaces — ClamAV, YARA, and Microsoft Defender, and never auto-deletes solely on AI predictions. (`cycloevan/ember-model` 2,568-feature ONNX remains unbundled.)
- **Browser extension:** Requires manual load until published/signed in browser stores; Chromium `onRuleMatchedDebug` match counters are restricted to developer/unpacked builds.
- **System-wide hosts filtering:** Cannot block first-party ads served from an app's own domain or inject HTML pages into DNS-blocked HTTPS connections.
- **Real-time monitoring:** User-mode `FileSystemWatcher` cannot guarantee kernel pre-execution blocking; keep Microsoft Defender enabled.
- **Signing:** Builds without Authenticode secrets are clearly marked `UNSIGNED`.

---

## License & Acknowledgments

Original AI Shield Total Security code is MIT-licensed ([LICENSE](LICENSE)). Third-party open-source engines and libraries (ClamAV GPL-2.0, YARA BSD-3-Clause, Inno Setup, NuGet packages) are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
