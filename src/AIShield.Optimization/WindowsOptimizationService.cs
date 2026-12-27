using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Win32;

namespace AIShield.Optimization;

public sealed partial class WindowsOptimizationService : IOptimizationService
{
    private const string RunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string DisabledSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\AIShieldDisabledStartup";
    private static readonly string[] EssentialNames = ["SecurityHealth", "WindowsDefender", "AIShield", "ctfmon"];

    private readonly IStartupLedgerRepository _ledger;
    private readonly IActivityRepository _activity;
    private ulong _prevIdle, _prevKernel, _prevUser;
    private long _lastSampleTickMs;
    private double _lastCpuPercent;
    private readonly object _cpuSync = new();

    public WindowsOptimizationService(IStartupLedgerRepository ledger, IActivityRepository activity)
    {
        _ledger = ledger; _activity = activity;
        GetSystemTimes(out long i, out long k, out long u); _prevIdle = (ulong)i; _prevKernel = (ulong)k; _prevUser = (ulong)u;
        _lastSampleTickMs = Environment.TickCount64;
    }

    public Task<SystemResourceSnapshot> CaptureResourcesAsync(CancellationToken cancellationToken = default) => Task.Run(() =>
    {
        double cpu = SampleCpu();
        MEMORYSTATUSEX mem = new() { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        GlobalMemoryStatusEx(ref mem);
        bool hasBat = false, onAc = true; int batPct = 100;
        if (GetSystemPowerStatus(out SYSTEM_POWER_STATUS sp))
        {
            hasBat = (sp.BatteryFlag & 128) == 0 && sp.BatteryLifePercent <= 100;
            onAc = sp.ACLineStatus == 1;
            batPct = sp.BatteryLifePercent <= 100 ? sp.BatteryLifePercent : 100;
        }
        List<StorageVolumeInfo> vols = [];
        foreach (DriveInfo d in DriveInfo.GetDrives())
        {
            // Skip network/optical drives to avoid 30s+ stalls on unreachable shares or sleeping media
            if (d.DriveType is DriveType.Network or DriveType.CDRom) continue;
            try { if (d.IsReady) vols.Add(new(d.Name, string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Local Disk" : d.VolumeLabel, d.DriveType.ToString(), d.TotalSize, d.AvailableFreeSpace)); } catch { }
        }

        // Capture RAM first without stalling on TotalProcessorTime across 250+ protected/system processes
        List<(Process Proc, int Id, string Name, double Mb)> raw = [];
        foreach (Process p in Process.GetProcesses())
        {
            try { raw.Add((p, p.Id, p.ProcessName, Math.Round(p.WorkingSet64 / 1048576.0, 1))); }
            catch { p.Dispose(); }
        }
        List<ProcessUsageInfo> procs = [];
        foreach (var item in raw.OrderByDescending(x => x.Mb).Take(25))
        {
            double cs = 0;
            if (item.Id > 4) { try { cs = Math.Round(item.Proc.TotalProcessorTime.TotalSeconds, 1); } catch { } }
            procs.Add(new(item.Id, item.Name, item.Mb, cs, item.Mb >= 700));
        }
        foreach (var item in raw) item.Proc.Dispose();

        return new SystemResourceSnapshot(cpu, (long)mem.ullTotalPhys, (long)mem.ullAvailPhys, 0.0, hasBat, batPct, onAc, vols, procs.Take(15).ToList(), DateTimeOffset.UtcNow);
    }, cancellationToken);

    public Task<IReadOnlyList<StartupItem>> GetStartupItemsAsync(CancellationToken cancellationToken = default) => Task.Run<IReadOnlyList<StartupItem>>(() =>
    {
        List<StartupItem> items = [];
        ReadRun(items, Registry.CurrentUser, RunSubKey, "CurrentUser", true);
        ReadRun(items, Registry.CurrentUser, DisabledSubKey, "CurrentUser (Disabled)", false);
        ReadRun(items, Registry.LocalMachine, RunSubKey, "LocalMachine", true);
        return items.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }, cancellationToken);

    public async Task<(bool Success, string Message)> SetStartupEnabledAsync(StartupItem item, bool enable, CancellationToken cancellationToken = default)
    {
        if (item.IsEssentialWindowsComponent && !enable) return (false, $"'{item.Name}' is an essential system/security entry.");
        if (!item.Scope.StartsWith("CurrentUser", StringComparison.OrdinalIgnoreCase)) return (false, "Machine-wide startup entries require Task Manager.");
        try
        {
            if (!enable && item.IsEnabled)
            {
                using RegistryKey? src = Registry.CurrentUser.OpenSubKey(RunSubKey, true);
                using RegistryKey dst = Registry.CurrentUser.CreateSubKey(DisabledSubKey, true);
                if (src?.GetValue(item.Name) is string val)
                {
                    dst.SetValue(item.Name, val, RegistryValueKind.String);
                    src.DeleteValue(item.Name, false);
                    await _ledger.RecordAsync(new(Guid.NewGuid().ToString("N"), item.Id, item.Name, item.Location, val, true, DateTimeOffset.UtcNow, true), cancellationToken);
                    await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Optimization, ActivitySeverity.Info, $"Disabled startup item: {item.Name}", "Reversible via Undo Optimization."), cancellationToken);
                    return (true, $"Disabled '{item.Name}' (reversible).");
                }
            }
            else if (enable && !item.IsEnabled)
            {
                using RegistryKey? src = Registry.CurrentUser.OpenSubKey(DisabledSubKey, true);
                using RegistryKey dst = Registry.CurrentUser.CreateSubKey(RunSubKey, true);
                if (src?.GetValue(item.Name) is string val) { dst.SetValue(item.Name, val, RegistryValueKind.String); src.DeleteValue(item.Name, false); return (true, $"Re-enabled '{item.Name}'."); }
            }
            return (false, "Entry not found.");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    public async Task<(bool Success, string Message)> UndoStartupChangeAsync(string recordId, CancellationToken cancellationToken = default)
    {
        var rec = (await _ledger.GetAllAsync(cancellationToken)).FirstOrDefault(r => r.Id == recordId && r.CanUndo);
        if (rec is null) return (false, "Undo record not found.");
        try
        {
            using RegistryKey run = Registry.CurrentUser.CreateSubKey(RunSubKey, true);
            using RegistryKey? dis = Registry.CurrentUser.OpenSubKey(DisabledSubKey, true);
            run.SetValue(rec.Name, rec.PreviousValue, RegistryValueKind.String);
            dis?.DeleteValue(rec.Name, false);
            await _ledger.MarkUndoneAsync(rec.Id, cancellationToken);
            return (true, $"Restored '{rec.Name}'.");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    public Task<IReadOnlyList<StartupChangeRecord>> GetStartupChangeHistoryAsync(CancellationToken cancellationToken = default) => _ledger.GetAllAsync(cancellationToken);

    public async Task<IReadOnlyList<PowerPlanInfo>> GetPowerPlansAsync(CancellationToken cancellationToken = default)
    {
        var res = await ProcessRunner.RunAsync("powercfg.exe", ["/list"], TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        List<PowerPlanInfo> plans = [];
        if (res.ExitCode != 0) return plans;
        foreach (string line in res.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            Match m = PlanRegex().Match(line);
            if (m.Success) plans.Add(new(m.Groups["g"].Value, m.Groups["n"].Value.Trim(), line.Contains('*')));
        }
        return plans;
    }

    public async Task<(bool Success, string Message)> SetActivePowerPlanAsync(string planGuid, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParse(planGuid, out Guid g)) return (false, "Invalid power plan GUID.");
        var res = await ProcessRunner.RunAsync("powercfg.exe", ["/setactive", g.ToString("D")], TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        return res.ExitCode == 0 ? (true, "Power plan updated.") : (false, $"powercfg exited {res.ExitCode}.");
    }

    public IReadOnlyList<OptimizationRecommendation> BuildRecommendations(SystemResourceSnapshot s, long junk)
    {
        List<OptimizationRecommendation> r = [];
        if (junk >= 200L * 1024 * 1024) r.Add(new("Clean disposable temporary files", "Storage", $"~{PathGuard.FormatBytes(junk)} reclaimable via PC Cleaner.", "Moderate", true));
        foreach (var v in s.Volumes.Where(v => v.UsedPercent >= 88)) r.Add(new($"Low disk space on {v.Name}", "Storage", $"{v.UsedPercent:0.#}% full ({PathGuard.FormatBytes(v.FreeBytes)} free).", "High", true));
        if (s.MemoryUsedPercent >= 85) r.Add(new("High RAM usage", "Memory", $"{s.MemoryUsedPercent:0.#}% used. Close unused apps (no fake RAM boosters).", "Moderate", true));
        if (r.Count == 0) r.Add(new("System looks balanced", "General", "No urgent resource pressure detected.", "Low", true));
        return r;
    }

    private static void ReadRun(List<StartupItem> list, RegistryKey root, string key, string scope, bool enabled)
    {
        try
        {
            using RegistryKey? k = root.OpenSubKey(key, false); if (k is null) return;
            foreach (string n in k.GetValueNames())
            {
                string val = k.GetValue(n)?.ToString() ?? "";
                list.Add(new() { Id = $"{scope}:{n}", Name = n, Command = val, Location = $@"{root.Name}\{key}", Scope = scope, IsEnabled = enabled, IsEssentialWindowsComponent = EssentialNames.Any(e => n.Contains(e, StringComparison.OrdinalIgnoreCase)), Publisher = val.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ? "Microsoft" : "Third-party" });
            }
        }
        catch { }
    }

    private double SampleCpu()
    {
        lock (_cpuSync)
        {
            long now = Environment.TickCount64;
            if (now - _lastSampleTickMs < 200 && _lastCpuPercent > 0) return _lastCpuPercent;
            if (!GetSystemTimes(out long i, out long k, out long u)) return _lastCpuPercent;
            ulong idle = (ulong)i - _prevIdle, total = ((ulong)k - _prevKernel) + ((ulong)u - _prevUser);
            _prevIdle = (ulong)i; _prevKernel = (ulong)k; _prevUser = (ulong)u;
            _lastSampleTickMs = now;
            if (total > 0) _lastCpuPercent = Math.Round(Math.Clamp((double)(total - idle) / total * 100.0, 0, 100), 1);
            return _lastCpuPercent;
        }
    }

    [DllImport("kernel32.dll")] private static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    [StructLayout(LayoutKind.Sequential)] private struct MEMORYSTATUSEX { public uint dwLength; public uint dwMemoryLoad; public ulong ullTotalPhys; public ulong ullAvailPhys; public ulong ullTotalPageFile; public ulong ullAvailPageFile; public ulong ullTotalVirtual; public ulong ullAvailVirtual; public ulong ullAvailExtendedVirtual; }
    [DllImport("kernel32.dll")] private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);
    [StructLayout(LayoutKind.Sequential)] private struct SYSTEM_POWER_STATUS { public byte ACLineStatus; public byte BatteryFlag; public byte BatteryLifePercent; public byte SystemStatusFlag; public int BatteryLifeTime; public int BatteryFullLifeTime; }
    [DllImport("kernel32.dll")] private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS s);
    [GeneratedRegex(@"Power Scheme GUID:\s*(?<g>[0-9a-fA-F-]{36})\s*\((?<n>[^)]+)\)")] private static partial Regex PlanRegex();
}

public static class OptimizationServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldOptimization(this IServiceCollection s)
    {
        s.AddSingleton<IOptimizationService, WindowsOptimizationService>();
        s.AddSingleton<IHealthCheckService, PcHealthCheckService>();
        s.AddSingleton<IStorageAnalyzerService, StorageAnalyzerService>();
        return s;
    }
}
