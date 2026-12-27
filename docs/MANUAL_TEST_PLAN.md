# Manual Windows Verification & Test Plan

Features that require an interactive Windows desktop, UAC prompts, removable media, or offline VM state should be verified manually using this checklist before declaring a production release:

1. **Fresh Install (Standard User + UAC):** Run `AIShieldSetup.exe` on a clean Windows 10/11 x64 VM. Confirm UAC explains why elevation is needed, Desktop/Start Menu shortcuts appear, `AIShieldService` is `Running`, and `AIShieldTotalSecurity.exe` launches as `asInvoker`.
2. **Compact Centered Window & Controls:** Verify startup size is centered at `960 × 600` (clamped to `85% × 85%` on smaller displays), taskbar is uncovered, Maximize toggles compact `85%` expand/restore without entering fullscreen, and preferred dimensions persist on reopen.
3. **EICAR Detection & Quarantine:** Create a harmless EICAR test file inside Downloads (do NOT use real malware). Confirm Quick Scan / Real-time Monitor flags it, encrypts it to `.asq` in Quarantine, refuses silent overwrite when a file exists at the original path, rescans before restoring, and restores cleanly when confirmed.
4. **Smart Incremental Scan:** Run Smart Incremental Scan twice; verify second run reports cached files with minimal rescans, and modifying a file or changing definitions invalidates its cache entry.
5. **Offline Mode:** Disconnect networking. Confirm Quick Scan, Smart Incremental Scan, Custom Scan, Offline Web URL check (`blocked_domains.txt` + heuristics), PC Cleaner, AI static heuristics, and Quarantine continue working with zero external API errors, crashes, or hangs.
6. **Zero API Keys / Missing ONNX Model:** Confirm Settings (10 tabs) and Privacy contain zero API key or cloud provider fields, and AI Threat Analysis explicitly displays `AI Protection Unavailable` until a verified model is installed.
7. **Firewall Controls & Rollback:** Test profile display, adding an outbound block rule (duplicate blocked), removing a single managed rule, and **Restore All Managed Rules** without touching system rules.
8. **Definition Updates & Interrupted Update:** Run Check for Virus Updates online, then simulate disconnection mid-update; verify existing valid `.cvd` files remain intact.
9. **USB Device Arrival:** Insert a clean FAT32/NTFS USB drive containing a harmless test file; confirm USB scan and real-time watcher pick it up cleanly without crashing on removal.
10. **Reboot, Schedule Persistence & Service Recovery:** Create a schedule, reboot Windows, verify monthly/daily schedules persist and execute once. Kill `AIShield.Service.exe` and verify SCM restarts it cleanly.
11. **Multi-Monitor / High-DPI & Themes:** Test at 100%, 125%, 150%, and 200% scaling across Dark, Light, and System themes, plus **Reduced Motion** mode.
12. **Clean Uninstall & Upgrade:** Upgrade over an existing install and verify SQLite settings/history/quarantine persist. Then uninstall and verify service removal, shortcut removal, and separate prompts for settings/logs vs quarantine.
