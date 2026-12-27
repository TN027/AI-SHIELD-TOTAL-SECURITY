using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using Microsoft.Win32;

namespace AIShield.Security;

/// <summary>
/// Supported Windows native security integrations:
/// Exploit Protection (Get-ProcessMitigation), Ransomware / Controlled Folder Access (Get-MpPreference),
/// Defender Offline Boot-Time Scan readiness (reagentc + MpCmdRun), Defender signature updates, and
/// read-only Windows privacy checks. Never disables Defender or modifies unrelated policies.
/// </summary>
public sealed class WindowsAdvancedSecurityService : IAdvancedSecurityService
{
    private readonly IActivityRepository _activity;
    public WindowsAdvancedSecurityService(IActivityRepository activity) => _activity = activity;

    public async Task<ExploitProtectionStatus> GetExploitProtectionStatusAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var res = await ProcessRunner.RunAsync("powershell.exe",
                ["-NoProfile", "-Command", "Get-ProcessMitigation -System | Select-Object @{N='DEP';E={$_.Dep.Enable}},@{N='ASLR';E={$_.Aslr.BottomUp}},@{N='SEHOP';E={$_.SEHOP.Enable}},@{N='CFG';E={$_.CFG.Enable}} | ConvertTo-Json -Compress"],
                TimeSpan.FromSeconds(6), cancellationToken: cancellationToken);
            if (!res.TimedOut && res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StandardOutput))
            {
                using JsonDocument doc = JsonDocument.Parse(res.StandardOutput.Trim());
                JsonElement r = doc.RootElement;
                string dep = ReadProp(r, "DEP");
                string aslr = ReadProp(r, "ASLR");
                string sehop = ReadProp(r, "SEHOP");
                string cfg = ReadProp(r, "CFG");
                return new(true, dep, aslr, sehop, cfg,
                    "Read-only Windows Exploit Protection mitigations queried from OS. AI Shield does not disable or blindly overwrite system mitigations.",
                    DateTimeOffset.UtcNow);
            }
            return new(false, "Unavailable", "Unavailable", "Unavailable", "Unavailable",
                res.TimedOut ? "Get-ProcessMitigation timed out." : "Exploit Protection query unavailable on this Windows configuration.",
                DateTimeOffset.UtcNow);
        }
        catch (Exception ex)
        {
            return new(false, "Unavailable", "Unavailable", "Unavailable", "Unavailable", ex.Message, DateTimeOffset.UtcNow);
        }
    }

    public async Task<RansomwareProtectionStatus> GetRansomwareProtectionStatusAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var res = await ProcessRunner.RunAsync("powershell.exe",
                ["-NoProfile", "-Command", "$p = Get-MpPreference -ErrorAction Stop; @{ Mode = [string]$p.EnableControlledFolderAccess; Folders = @($p.ControlledFolderAccessProtectedFolders) } | ConvertTo-Json -Compress"],
                TimeSpan.FromSeconds(6), cancellationToken: cancellationToken);
            if (!res.TimedOut && res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StandardOutput))
            {
                using JsonDocument doc = JsonDocument.Parse(res.StandardOutput.Trim());
                string modeRaw = ReadProp(doc.RootElement, "Mode");
                string modeLabel = modeRaw switch { "1" => "Enabled", "2" => "AuditOnly", "0" => "Disabled", _ => modeRaw };
                List<string> folders = [];
                if (doc.RootElement.TryGetProperty("Folders", out JsonElement fa) && fa.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement el in fa.EnumerateArray()) if (el.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(el.GetString())) folders.Add(el.GetString()!);

                return new(true, modeLabel, folders,
                    modeLabel == "Enabled"
                        ? $"Windows Controlled Folder Access is active ({folders.Count} extra protected folder(s))."
                        : $"Windows Controlled Folder Access is {modeLabel}. AI Shield user-mode burst monitoring complements Defender (no guaranteed ransomware prevention).",
                    DateTimeOffset.UtcNow);
            }
            return new(false, "Unavailable", [], res.TimedOut ? "Defender preference query timed out." : "Controlled Folder Access query requires Microsoft Defender access.", DateTimeOffset.UtcNow);
        }
        catch (Exception ex) { return new(false, "Unavailable", [], ex.Message, DateTimeOffset.UtcNow); }
    }

    public async Task<(bool Success, string Message)> SetControlledFolderAccessModeAsync(string mode, CancellationToken cancellationToken = default)
    {
        string normalized = mode?.Trim() switch
        {
            "Enabled" or "1" => "Enabled",
            "AuditMode" or "AuditOnly" or "2" => "AuditMode",
            "Disabled" or "0" => "Disabled",
            _ => ""
        };
        if (normalized.Length == 0) return (false, "Mode must be Enabled, AuditMode, or Disabled.");
        var res = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-Command", $"Set-MpPreference -EnableControlledFolderAccess {normalized} -ErrorAction Stop"],
            TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        bool ok = !res.TimedOut && res.ExitCode == 0;
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.System,
            ok ? ActivitySeverity.Success : ActivitySeverity.Warning,
            $"Controlled Folder Access -> {normalized}", ok ? "Applied via Microsoft Defender." : $"Requires Administrator privileges: {res.StandardError.Trim()}"), cancellationToken);
        return ok
            ? (true, $"Windows Controlled Folder Access set to {normalized}.")
            : (false, $"Requires administrator privileges or Defender policy allows change (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    public async Task<(bool Success, string Message)> AddProtectedFolderAsync(string folderPath, CancellationToken cancellationToken = default)
    {
        if (!AIShield.Core.Security.PathGuard.TryNormalizePath(folderPath, out string norm) || !Directory.Exists(norm))
            return (false, "Provide an existing directory path.");
        string escaped = norm.Replace("'", "''");
        var res = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-Command", $"Add-MpPreference -ControlledFolderAccessProtectedFolders '{escaped}' -ErrorAction Stop"],
            TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        return !res.TimedOut && res.ExitCode == 0
            ? (true, $"Added protected folder '{norm}' to Controlled Folder Access.")
            : (false, $"Administrator privileges required (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    public async Task<(bool Success, string Message)> AddAllowedAppAsync(string exePath, CancellationToken cancellationToken = default)
    {
        if (!AIShield.Core.Security.PathGuard.TryNormalizePath(exePath, out string norm) || !File.Exists(norm))
            return (false, "Provide an existing executable path.");
        string escaped = norm.Replace("'", "''");
        var res = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-Command", $"Add-MpPreference -ControlledFolderAccessAllowedApplications '{escaped}' -ErrorAction Stop"],
            TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        return !res.TimedOut && res.ExitCode == 0
            ? (true, $"Allowed '{Path.GetFileName(norm)}' in Controlled Folder Access.")
            : (false, $"Administrator privileges required (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    public async Task<(bool Success, string Message)> ApplyExploitMitigationAsync(string processName, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(processName)) return (false, "Enter a process filename (e.g. app.exe).");
        string safe = Path.GetFileName(processName.Trim());
        if (!safe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) safe += ".exe";
        string escaped = safe.Replace("'", "''");
        var res = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-Command", $"Set-ProcessMitigation -Name '{escaped}' -Enable DEP,BottomUp -ErrorAction Stop"],
            TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        bool ok = !res.TimedOut && res.ExitCode == 0;
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ExploitProtection,
            ok ? ActivitySeverity.Success : ActivitySeverity.Warning,
            $"Exploit mitigation ({safe})", ok ? "Enabled DEP and BottomUp ASLR." : $"Requires Administrator privileges: {res.StandardError.Trim()}"), cancellationToken);
        return ok
            ? (true, $"Enabled DEP and BottomUp ASLR for '{safe}'.")
            : (false, $"Administrator privileges required (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    public async Task<OfflineScanReadiness> CheckOfflineScanReadinessAsync(CancellationToken cancellationToken = default)
    {
        bool defender = WindowsDefenderIntegration.FindMpCmdRunPath() is not null;
        bool winRe = false;
        bool bitLocker = false;

        try
        {
            var re = await ProcessRunner.RunAsync("reagentc.exe", ["/info"], TimeSpan.FromSeconds(5), cancellationToken: cancellationToken);
            winRe = !re.TimedOut && re.StandardOutput.Contains("Enabled", StringComparison.OrdinalIgnoreCase);
        }
        catch { }

        try
        {
            var bl = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", "try { (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus } catch { 'Unknown' }"], TimeSpan.FromSeconds(5), cancellationToken: cancellationToken);
            bitLocker = bl.StandardOutput.Contains("On", StringComparison.OrdinalIgnoreCase);
        }
        catch { }

        bool supported = defender && winRe;
        string summary = supported
            ? (bitLocker
                ? "Microsoft Defender Offline Scan is available. BitLocker is ON — ensure your recovery key is safely backed up before rebooting."
                : "Microsoft Defender Offline Scan is ready. Running it will restart Windows into a trusted offline environment.")
            : $"Offline scan unavailable (Defender: {(defender ? "Found" : "Missing")}, WinRE: {(winRe ? "Enabled" : "Not verified / requires admin")}). Use Quick or Full System Scan instead.";
        return new(supported, winRe, defender, bitLocker, summary);
    }

    public async Task<(bool Success, string Message)> TriggerDefenderOfflineScanAsync(bool userConfirmedRestart, CancellationToken cancellationToken = default)
    {
        if (!userConfirmedRestart)
            return (false, "Explicit restart confirmation is required before starting Microsoft Defender Offline Scan.");
        var ready = await CheckOfflineScanReadinessAsync(cancellationToken);
        if (!ready.DefenderAvailable)
            return (false, "Microsoft Defender offline scanning is not available on this computer.");

        var res = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", "Start-MpWDOScan"], TimeSpan.FromSeconds(15), cancellationToken: cancellationToken);
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.OfflineScan,
            res.ExitCode == 0 ? ActivitySeverity.Warning : ActivitySeverity.Info,
            "Defender Offline Scan requested", res.ExitCode == 0 ? "Windows will restart to perform offline scan." : $"Start-MpWDOScan exited {res.ExitCode}: {res.StandardError.Trim()}"), cancellationToken);
        return res.ExitCode == 0
            ? (true, "Microsoft Defender Offline Scan scheduled. Save your work — Windows will restart.")
            : (false, $"Requires administrator privileges or WinRE enabled (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    public async Task<(bool Success, string Message)> TriggerDefenderSignatureUpdateAsync(CancellationToken cancellationToken = default)
    {
        string? mp = WindowsDefenderIntegration.FindMpCmdRunPath();
        if (mp is null) return (false, "Microsoft Defender MpCmdRun.exe not found.");
        var res = await ProcessRunner.RunAsync(mp, ["-SignatureUpdate"], TimeSpan.FromMinutes(2), cancellationToken: cancellationToken);
        bool ok = !res.TimedOut && res.ExitCode == 0;
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Update,
            ok ? ActivitySeverity.Success : ActivitySeverity.Warning,
            "Microsoft Defender signature update", ok ? "Update check succeeded." : $"Exit {res.ExitCode} (offline or admin required)."), cancellationToken);
        return ok ? (true, "Microsoft Defender security intelligence updated.") : (false, $"Defender signature update returned exit {res.ExitCode}.");
    }

    public Task<IReadOnlyList<WindowsPrivacyCheckResult>> CheckWindowsPrivacyAsync(CancellationToken cancellationToken = default)
        => Task.Run<IReadOnlyList<WindowsPrivacyCheckResult>>(() =>
        {
            List<WindowsPrivacyCheckResult> list = [];
            try
            {
                using RegistryKey? ad = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo");
                int enabled = ad?.GetValue("Enabled") is int i ? i : 0;
                list.Add(new("Windows Advertising ID", enabled == 0 ? "Disabled (Good)" : "Enabled", enabled == 0 ? "No action needed." : "Turn off in Windows Settings → Privacy & Security → General."));
            }
            catch { list.Add(new("Windows Advertising ID", "Unavailable", "Check Windows Settings.")); }

            try
            {
                using RegistryKey? loc = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location");
                string v = loc?.GetValue("Value")?.ToString() ?? "Unknown";
                list.Add(new("Location Access", v, "Review app location access in Windows Privacy settings."));
            }
            catch { list.Add(new("Location Access", "Unavailable", "Check Windows Settings.")); }

            try
            {
                using RegistryKey? cam = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam");
                string v = cam?.GetValue("Value")?.ToString() ?? "Unknown";
                list.Add(new("Camera Access", v, "AI Shield never accesses webcams or microphones."));
            }
            catch { list.Add(new("Camera Access", "Unavailable", "Check Windows Settings.")); }

            list.Add(new("AI Shield Telemetry & External APIs", "Disabled (0 APIs)", "Strictly local-first; zero browsing history or files uploaded."));
            return list;
        }, cancellationToken);

    private static string ReadProp(JsonElement obj, string name)
        => obj.TryGetProperty(name, out var p) ? (p.ValueKind == JsonValueKind.String ? p.GetString() ?? "Unknown" : p.ToString()) : "Unknown";
}
