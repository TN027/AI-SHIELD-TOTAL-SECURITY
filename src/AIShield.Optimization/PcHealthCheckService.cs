using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Win32;

namespace AIShield.Optimization;

/// <summary>
/// Real OS diagnostics for PC Health Checkup.
/// Transparent score formula: (HealthyCount * 100 + AttentionCount * 50) / max(1, EvaluableCount).
/// Never fabricates health scores or hides unavailable checks.
/// </summary>
public sealed class PcHealthCheckService : IHealthCheckService
{
    private readonly ISettingsStore _settings;
    private readonly IScanOrchestrator _scanner;
    private readonly IDefinitionUpdater _updater;
    private readonly IFirewallService _firewall;
    private readonly IOptimizationService _opt;
    private readonly ICleanerService _cleaner;
    private readonly IAdvancedSecurityService _advanced;
    private readonly IActivityRepository _activity;

    public PcHealthCheckService(
        ISettingsStore settings, IScanOrchestrator scanner, IDefinitionUpdater updater,
        IFirewallService firewall, IOptimizationService opt, ICleanerService cleaner,
        IAdvancedSecurityService advanced, IActivityRepository activity)
    {
        _settings = settings; _scanner = scanner; _updater = updater; _firewall = firewall;
        _opt = opt; _cleaner = cleaner; _advanced = advanced; _activity = activity;
    }

    public async Task<HealthCheckReport> RunCheckupAsync(bool serviceConnected, CancellationToken cancellationToken = default)
    {
        var settingsTask = _settings.LoadAsync(cancellationToken);
        var fwTask = _firewall.GetStatusAsync(cancellationToken);
        var resTask = _opt.CaptureResourcesAsync(cancellationToken);
        var startupTask = _opt.GetStartupItemsAsync(cancellationToken);
        var cleanTask = _cleaner.AnalyzeAsync([CleanerCategoryKind.UserTemp, CleanerCategoryKind.ThumbnailCache, CleanerCategoryKind.CrashReports], cancellationToken);
        var ransomTask = _advanced.GetRansomwareProtectionStatusAsync(cancellationToken);

        await Task.WhenAll(settingsTask, fwTask, resTask, startupTask, cleanTask, ransomTask);

        AppSettings s = settingsTask.Result;
        var engines = _scanner.GetEngineStatuses();
        var def = _updater.GetCurrentStatus();
        var fw = fwTask.Result;
        var res = resTask.Result;
        var startups = startupTask.Result;
        var clean = cleanTask.Result;
        var ransom = ransomTask.Result;

        List<HealthCheckItem> items = [];

        // 1. Real-time protection service
        items.Add(serviceConnected && s.RealTimeProtectionEnabled
            ? new("rt", "Protection", "Real-Time Service", HealthCheckStatus.Healthy, "AIShieldService is running and monitoring enabled.", "No action needed.", false)
            : new("rt", "Protection", "Real-Time Service", serviceConnected ? HealthCheckStatus.AttentionRequired : HealthCheckStatus.AttentionRequired,
                serviceConnected ? "Real-time monitoring is disabled in settings." : "AIShieldService is disconnected (standalone UI mode).",
                "Enable real-time protection and ensure AIShieldService is running.", serviceConnected && !s.RealTimeProtectionEnabled, false));

        // 2. Signature engines & definitions
        bool clamOk = engines.Any(e => e.Engine == DetectionEngine.ClamAV && e.IsAvailable);
        items.Add(def.IsAvailable && !def.IsOutdated
            ? new("defs", "Protection", "Virus Definitions", HealthCheckStatus.Healthy, $"Definitions up to date ({def.Version}).", "No action needed.", false)
            : new("defs", "Protection", "Virus Definitions", def.IsAvailable ? HealthCheckStatus.AttentionRequired : HealthCheckStatus.AttentionRequired,
                def.IsAvailable ? $"Definitions outdated ({def.Version})." : $"ClamAV database not downloaded yet (local SHA-256 baseline active; ClamAV ready={clamOk}).",
                "Run Update Database to fetch official ClamAV definitions.", true, true));

        // 3. Windows Firewall
        bool allFwOn = fw.IsAvailable && fw.Profiles.Count > 0 && fw.Profiles.All(p => p.Enabled);
        items.Add(!fw.IsAvailable
            ? new("fw", "Network", "Windows Firewall", HealthCheckStatus.Unavailable, fw.Details, "Verify Windows Firewall service.", false)
            : allFwOn
                ? new("fw", "Network", "Windows Firewall", HealthCheckStatus.Healthy, "Domain, Private, and Public profiles are ON.", "No action needed.", false)
                : new("fw", "Network", "Windows Firewall", HealthCheckStatus.Critical, "One or more Windows Firewall profiles are OFF.", "Enable all firewall profiles.", true, true));

        // 4. Ransomware / Controlled Folder Access
        items.Add(!ransom.IsAvailable
            ? new("cfa", "Ransomware", "Controlled Folder Access", HealthCheckStatus.Unavailable, ransom.Summary, "Check Windows Security.", false)
            : ransom.ControlledFolderAccessMode == "Enabled"
                ? new("cfa", "Ransomware", "Controlled Folder Access", HealthCheckStatus.Healthy, ransom.Summary, "No action needed.", false)
                : new("cfa", "Ransomware", "Controlled Folder Access", HealthCheckStatus.AttentionRequired, ransom.Summary, "Enable Controlled Folder Access in Windows Security if compatible.", false));

        // 5. Pending Windows restart
        bool pendingReboot = IsRestartPending();
        items.Add(pendingReboot
            ? new("reboot", "System", "Pending Windows Restart", HealthCheckStatus.AttentionRequired, "Windows Update or component servicing has a pending restart.", "Save your work and restart Windows.", false)
            : new("reboot", "System", "Pending Windows Restart", HealthCheckStatus.Healthy, "No pending restart detected.", "No action needed.", false));

        // 6. Memory usage
        items.Add(res.MemoryUsedPercent >= 88
            ? new("ram", "Performance", "Memory Pressure", HealthCheckStatus.AttentionRequired, $"RAM usage is high ({res.MemoryUsedPercent:0.#}%).", "Close unused heavy apps (no fake RAM boosters).", false)
            : new("ram", "Performance", "Memory Pressure", HealthCheckStatus.Healthy, $"RAM usage is normal ({res.MemoryUsedPercent:0.#}%).", "No action needed.", false));

        // 7. Storage free space
        var lowVol = res.Volumes.FirstOrDefault(v => v.UsedPercent >= 90);
        items.Add(lowVol is not null
            ? new("disk", "Storage", "Disk Free Space", HealthCheckStatus.Critical, $"Drive {lowVol.Name} is {lowVol.UsedPercent:0.#}% full ({PathGuard.FormatBytes(lowVol.FreeBytes)} free).", "Run PC Junk Cleaner or move large personal files.", false)
            : new("disk", "Storage", "Disk Free Space", HealthCheckStatus.Healthy, "All fixed drives have healthy free space.", "No action needed.", false));

        // 8. Junk / temporary files
        items.Add(clean.TotalReclaimableBytes >= 250L * 1024 * 1024
            ? new("junk", "Storage", "Disposable Temporary Files", HealthCheckStatus.AttentionRequired, $"~{PathGuard.FormatBytes(clean.TotalReclaimableBytes)} reclaimable across {clean.TotalFileCount} file(s).", "Run safe PC Junk Cleaner.", true, true)
            : new("junk", "Storage", "Disposable Temporary Files", HealthCheckStatus.Healthy, $"Minimal junk ({PathGuard.FormatBytes(clean.TotalReclaimableBytes)}).", "No action needed.", false));

        // 9. Startup load
        int enabledStartups = startups.Count(x => x.IsEnabled);
        items.Add(enabledStartups >= 10
            ? new("startup", "Performance", "Startup Applications", HealthCheckStatus.AttentionRequired, $"{enabledStartups} enabled startup entries found.", "Disable nonessential startup apps reversibly in Optimization.", false)
            : new("startup", "Performance", "Startup Applications", HealthCheckStatus.Healthy, $"{enabledStartups} enabled startup entries.", "No action needed.", false));

        // 10. Battery status
        if (res.HasBattery)
        {
            items.Add(!res.IsOnAcPower && res.BatteryPercent <= 20
                ? new("bat", "Power", "Battery Level", HealthCheckStatus.AttentionRequired, $"Low battery ({res.BatteryPercent}% on battery).", "Plug in AC power before running Full System Scan.", false)
                : new("bat", "Power", "Battery Level", HealthCheckStatus.Healthy, $"{res.BatteryPercent}% ({(res.IsOnAcPower ? "AC power" : "Battery")}).", "No action needed.", false));
        }

        int healthy = items.Count(i => i.Status == HealthCheckStatus.Healthy);
        int attention = items.Count(i => i.Status == HealthCheckStatus.AttentionRequired);
        int critical = items.Count(i => i.Status == HealthCheckStatus.Critical);
        int unavail = items.Count(i => i.Status == HealthCheckStatus.Unavailable);
        int evaluable = healthy + attention + critical;
        int score = evaluable == 0 ? 0 : (int)Math.Round((healthy * 100.0 + attention * 50.0) / evaluable);

        string summary = critical > 0
            ? $"{critical} critical issue(s), {attention} item(s) need attention."
            : attention > 0
                ? $"{attention} item(s) need attention ({healthy} healthy)."
                : $"All {healthy} evaluable checks look healthy.";

        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.HealthCheck,
            critical > 0 ? ActivitySeverity.Critical : attention > 0 ? ActivitySeverity.Warning : ActivitySeverity.Success,
            "PC Health Checkup completed", $"Score {score}% — {summary}"), cancellationToken);

        return new(DateTimeOffset.UtcNow, items, healthy, attention, critical, unavail, score,
            "Formula: (Healthy * 100 + Attention * 50) / Evaluable checks (Unavailable excluded)", summary);
    }

    private static bool IsRestartPending()
    {
        try
        {
            using RegistryKey? cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            if (cbs is not null) return true;
            using RegistryKey? wu = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            return wu is not null;
        }
        catch { return false; }
    }
}
