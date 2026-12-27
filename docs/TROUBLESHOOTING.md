# Troubleshooting

## "Standalone UI mode"
- Open `services.msc` or run `sc query AIShieldService`.
- Start it from an elevated terminal: `sc start AIShieldService`.
- On developer machines running directly from source without the installer, standalone UI mode is expected and on-demand scanning, cleaning, optimization, and quarantine still function.

## ClamAV or YARA shows "Not installed"
- Run `.\installer\scripts\stage-engines.ps1` or install ClamAV (`C:\Program Files\ClamAV`) and YARA (`C:\Program Files\YARA`).
- For ClamAV, click **Check for Virus Updates** in **Update** when online to download `.cvd` databases via `freshclam.exe`.

## Definition Update Fails
- Check internet/proxy access to `database.clamav.net`.
- AI Shield Total Security respects ClamAV rate limits and preserves your last known valid database automatically.
- Offline scanning remains fully available using previously downloaded databases plus local SHA-256 signatures and YARA rules.

## Permission Denied During Scanning or Cleaning
- Standard Windows user accounts cannot inspect every system folder (e.g., `Windows\Temp` or other users' profiles). Locked or denied items are counted as **Skipped** and never crash the application.

## Logs Location
- Service logs: `%ProgramData%\AIShieldTotalSecurity\logs\aishield-service-YYYYMMDD.log`
- Desktop UI logs: `%ProgramData%\AIShieldTotalSecurity\logs\aishield-ui-YYYYMMDD.log` (or `%LocalAppData%\AIShieldTotalSecurity\logs\`)
