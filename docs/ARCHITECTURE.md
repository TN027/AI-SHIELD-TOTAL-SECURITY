# AI Shield Total Security Architecture

## High-Level Design

AI Shield Total Security uses a clean layered, modular, zero-external-API architecture with strict separation between the **least-privilege desktop UI** (`AIShield.UI`, `AIShieldTotalSecurity.exe`) and the **privileged background Windows Service** (`AIShield.Service`).

```
[ AIShield.UI (WPF, asInvoker, compact 960x600 centered) ]
        |
        |  Windows Named Pipe: \\.\pipe\AIShield.Service.v1
        |  (PipeSecurity ACL + 64 KB cap + strict IpcCommandType allowlist)
        v
[ AIShield.Service (Windows Service) ]
        |
        +--> ScanOrchestrator (Quick / Smart Incremental / Full + batched ClamAV --file-list)
        |      +--> StaticSignatureEngine / ClamAvEngine / YaraEngine / OnnxThreatAnalyzer
        +--> QuarantineManager (AES-256-GCM .asq vault + local DPAPI master key + ACLs)
        +--> RealtimeProtectionEngine (FileSystemWatcher + bounded Channel + BehaviorMonitor)
        +--> SchedulerHostedWorker (ScheduleEvaluator + calendar-aware monthly + SQLite persistence)
        +--> FreshClamUpdater (staging -> verify -> backup -> atomic swap -> rollback)
        +--> OfflineWebProtectionService (local blocked_domains.txt + phishing heuristics)
        +--> WindowsFirewallService (profile queries + duplicate guard + RestoreAll rollback)
```

## Process Separation & Coexistence

- **Out-of-process security engines:** `clamscan.exe`, `freshclam.exe`, `yara64.exe`, and `MpCmdRun.exe` run as child processes via `ProcessRunner` using `ArgumentList` (never shell string interpolation) with bounded stdout/stderr capture and strict timeout/cancellation kill-tree handling.
- **GPL-2.0 boundary:** ClamAV executables are invoked strictly out-of-process, preserving licensing separation.
- **Zero external APIs:** All security decisions execute locally using local engines, SQLite databases, and Windows OS APIs.
- **Coexistence:** AI Shield Total Security does not install kernel hooks or unsigned drivers and never registers via undocumented Windows Security Center APIs.

## Data Persistence

SQLite (`%ProgramData%\AIShieldTotalSecurity\data\aishield.db` with user-local fallback in `%LocalAppData%\AIShieldTotalSecurity\data\aishield.db` if unwritable) operates in WAL mode with foreign keys enabled and indexed tables for:
- `settings`
- `activity_logs`
- `scan_reports` and `scan_findings`
- `scan_cache` (Smart Incremental Scan cache keyed by path, size, mtime, engine/def/AI version)
- `quarantine_entries`
- `scheduled_tasks`
- `cleaner_history`
- `startup_ledger`
- `firewall_rules`

Only the quarantine AES-256 master key (and optional local secrets if ever needed) is encrypted locally via Windows DPAPI (`ProtectedData`). No API keys are stored or requested.
