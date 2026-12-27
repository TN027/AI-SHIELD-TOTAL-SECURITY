# Third-Party Notices — AI Shield Total Security

AI Shield Total Security's original source code is MIT-licensed (`LICENSE`).

## External Security Engines (Executed Out-of-Process, Local Binaries Only)
- **ClamAV 1.5.5 & FreshClam** — GNU General Public License v2.0 (GPL-2.0). Upstream release source: https://github.com/Cisco-Talos/clamav/releases
- **YARA 4.6.0** — BSD-3-Clause License. Local rule-matching binary only (zero web API calls). Upstream open-source release: https://github.com/VirusTotal/yara/releases

## Managed Libraries
- `CommunityToolkit.Mvvm` (MIT)
- `Microsoft.Data.Sqlite` (MIT) + `SQLitePCLRaw.bundle_e_sqlite3` 3.0.3 (Apache-2.0 / Public Domain)
- `Microsoft.Extensions.*` (MIT)
- `Serilog`, `Serilog.Extensions.Logging`, `Serilog.Sinks.File` (Apache-2.0)
- `System.Management`, `System.Security.Cryptography.ProtectedData`, `System.Security.Cryptography.Pkcs` 10.0.13 (MIT)
- `PeNet` (MIT)
- `Microsoft.ML`, `Microsoft.ML.OnnxRuntime` (MIT)
- `xunit`, `xunit.runner.visualstudio`, `Microsoft.NET.Test.Sdk` (Apache-2.0 / MIT)

## Local Machine Learning Model & Dataset
- **ClaMP (`ClaMP_Integrated-5184.csv`)** — Creative Commons Attribution 4.0 International (CC BY 4.0). Ajit Kumar, K.S. Kuppusamy, and G. Aghila, *A learning model to detect maliciousness of portable executable using integrated feature set*. Source: https://github.com/urwithajit9/ClaMP. Used solely to train the bundled 5.2 KB `AIShield-ClaMP-MLNet-SDCA` model offline with `Microsoft.ML` 4.0.2 (zero live malware execution).

## Installer
- **Inno Setup 6** — Inno Setup License (https://jrsoftware.org/isinfo.php)
