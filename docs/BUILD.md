# Building AI Shield Total Security

## Prerequisites

- Windows 10/11 x64
- .NET 10 LTS SDK (`10.0.x`)
- Inno Setup 6 (`ISCC.exe`)

## Restore, Build & Test

```powershell
dotnet restore AIShieldTotalSecurity.sln --force-evaluate
dotnet build AIShieldTotalSecurity.sln -c Release --no-restore
dotnet test tests/AIShield.Tests/AIShield.Tests.csproj -c Release --no-build
```

## Self-Contained Windows x64 Publish

```powershell
dotnet publish src/AIShield.UI/AIShield.UI.csproj -c Release -r win-x64 --self-contained true -o artifacts/publish/ui
dotnet publish src/AIShield.Service/AIShield.Service.csproj -c Release -r win-x64 --self-contained true -o artifacts/publish/service
```

## Staging Antivirus Engines

```powershell
.\installer\scripts\stage-engines.ps1 -OutputDir "installer\staged\engines" -FailOnError
```

Verify `installer\staged\engines\engines-manifest.json` confirms `clamscan.exe`, `freshclam.exe`, and `yara64.exe` are present with recorded SHA-256 hashes.

## Compiling the Installer

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" `
  "/DAppVersion=1.0.0" `
  "/DRequireEngines=1" `
  "/DPublishUiDir=..\artifacts\publish\ui" `
  "/DPublishServiceDir=..\artifacts\publish\service" `
  "/DStagedEnginesDir=staged\engines" `
  "installer\AIShieldTotalSecurity.iss"
```

Output: `installer\output\AIShieldSetup.exe`.

## GitHub Actions Signing Secrets (Optional)

To Authenticode-sign release installers automatically in `.github/workflows/build-windows.yml`, configure repository secrets:
- `SIGNING_CERT_PFX_BASE64`: Base64-encoded `.pfx` code-signing certificate.
- `SIGNING_CERT_PASSWORD`: Certificate password.

Without these secrets, builds succeed cleanly and emit `SIGNING_STATUS.txt` stating `UNSIGNED`.
