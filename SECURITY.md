# Security Policy — AI Shield Total Security

## Supported Versions
| Version | Supported |
| --- | --- |
| `1.1.x` | Yes |
| `< 1.1.0` | No (upgrade to latest) |

## Reporting a Vulnerability
Report security issues privately via GitHub Security Advisories for [TN027/AI-SHIELD-TOTAL-SECURITY](https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/security/advisories).

Please include: application version, Windows build, account privilege level, safe reproduction steps (use harmless EICAR — never send live malware), and impact.

## Security Architecture & Boundaries
- **Least Privilege:** `AIShieldTotalSecurity.exe` runs `asInvoker` (non-elevated) and stores per-user preferences in `%LocalAppData%\AIShield\Database\user.db`.
- **Service Isolation:** `AIShieldService` owns `%ProgramData%\AIShield\Database\security.db` and `Quarantine\` with stripped inheritance (`icacls /inheritance:r` — `SYSTEM` and `Administrators` only).
- **Authenticated Local IPC:** Named Pipe `\\.\pipe\AIShield.Service.v1` enforces strict `PipeSecurity` ACLs, 64 KB message cap, and an explicit `IpcCommandType` allowlist (no arbitrary shell execution).
- **Update Safety:** GitHub Releases checks use HTTPS without API keys; silent executable updates are disabled for `UNSIGNED` builds.
- **Network Safety:** Hosts-file ad/parental blocks use delimited reversible markers with `--cleanup-network` uninstall rollback. Zero TLS interception or unauthorized root certificates.
- **Coexistence:** AI Shield never disables Microsoft Defender, Windows Firewall, SmartScreen, or UAC.
