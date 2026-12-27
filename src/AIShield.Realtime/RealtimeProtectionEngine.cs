using System.Collections.Concurrent;
using System.Threading.Channels;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Realtime;

/// <summary>
/// User-mode FileSystemWatcher engine with bounded queues, deduplication,
/// write-stabilization waits, buffer-overflow recovery, and removable USB tracking.
/// Does not claim kernel pre-execution blocking; coexists with Microsoft Defender.
/// </summary>
public sealed class RealtimeProtectionEngine : IDisposable
{
    private readonly ISettingsStore _settings;
    private readonly IScanOrchestrator _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly BehaviorMonitor _behavior;
    private readonly IActivityRepository _activity;
    private readonly IProtectedSystemGuard _guard;
    private readonly ILogger<RealtimeProtectionEngine> _logger;

    private readonly Channel<string> _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(500) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recent = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _knownRemovableDrives = new(StringComparer.OrdinalIgnoreCase);
    private volatile AppSettings _cachedSettings = AppSettings.CreateDefaults();

    public long EventsProcessed;
    public long ThreatsDetected;
    public long OverflowRecoveries;
    public int WatchedFolderCount => _watchers.Count;

    public RealtimeProtectionEngine(ISettingsStore settings, IScanOrchestrator scanner, IQuarantineManager quarantine,
        BehaviorMonitor behavior, IActivityRepository activity, IProtectedSystemGuard guard, ILogger<RealtimeProtectionEngine> logger)
    { _settings = settings; _scanner = scanner; _quarantine = quarantine; _behavior = behavior; _activity = activity; _guard = guard; _logger = logger; }

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        AppSettings initial = await _settings.LoadAsync(stoppingToken);
        _cachedSettings = initial;
        SyncWatchers(initial);
        Task consumer = ConsumeAsync(stoppingToken);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
                AppSettings s = await _settings.LoadAsync(stoppingToken);
                _cachedSettings = s;
                SyncWatchers(s);
                DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddSeconds(-30);
                foreach (var kv in _recent) if (kv.Value < cutoff) _recent.TryRemove(kv.Key, out _);
            }
        }
        catch (OperationCanceledException) { }
        finally { DisposeWatchers(); _queue.Writer.TryComplete(); await consumer; }
    }

    private async Task ConsumeAsync(CancellationToken ct)
    {
        await foreach (string path in _queue.Reader.ReadAllAsync(ct))
        {
            try
            {
                AppSettings s = _cachedSettings;
                if (!s.RealTimeProtectionEnabled || s.ScanExclusions.Any(e => !string.IsNullOrWhiteSpace(e) && PathGuard.IsSubPathOf(path, e))) continue;
                if (!await WaitStableAsync(path, TimeSpan.FromSeconds(3), ct)) continue;
                FileInfo fi = new(path);
                if (!fi.Exists || fi.Length == 0 || fi.Length > s.MaxFileSizeBytes) continue;

                Interlocked.Increment(ref EventsProcessed);
                ScanFinding f = await _scanner.ScanSingleFileInternalAsync(path, ct);
                if (f.Verdict >= ThreatVerdict.Suspicious)
                {
                    Interlocked.Increment(ref ThreatsDetected);
                    string note = "Review required.";
                    if (f.Verdict == ThreatVerdict.ConfirmedThreat && !f.IsProtectedSystemFile && !_guard.IsProtectedSystemPath(path) && s.AutoQuarantinePolicy == AutoQuarantinePolicy.AutoQuarantineConfirmedOnly)
                        note = (await _quarantine.QuarantineFileAsync(f, ct)).Message;
                    await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.RealTime,
                        f.Verdict == ThreatVerdict.ConfirmedThreat ? ActivitySeverity.Critical : ActivitySeverity.Warning,
                        $"Real-time detection: {f.FileName}", $"{f.Verdict} ({f.PrimaryEngine}). {note}", path), ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogDebug(ex, "Realtime scan skipped {Path}", path); }
        }
    }

    private void SyncWatchers(AppSettings s)
    {
        if (!s.RealTimeProtectionEnabled) { DisposeWatchers(); return; }
        HashSet<string> desired = new(StringComparer.OrdinalIgnoreCase);
        string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        void Add(string? p) { if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) desired.Add(p); }
        Add(Path.Combine(user, "Downloads"));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Path.GetTempPath());
        Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        foreach (string c in s.RealTimeMonitoredFolders) Add(c);

        if (s.UsbProtectionMode != UsbProtectionMode.ManualOnly)
        {
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                if (d.DriveType != DriveType.Removable) continue;
                try
                {
                    if (!d.IsReady) continue;
                    Add(d.RootDirectory.FullName);
                    if (_knownRemovableDrives.Add(d.RootDirectory.FullName))
                    {
                        _ = _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Usb, ActivitySeverity.Info,
                            $"Removable drive detected: {d.Name}", $"USB mode: {s.UsbProtectionMode}.", d.RootDirectory.FullName));
                    }
                }
                catch { }
            }
        }

        foreach (string old in _watchers.Keys.Where(k => !desired.Contains(k)).ToList()) { _watchers[old].Dispose(); _watchers.Remove(old); }
        foreach (string dir in desired.Where(k => !_watchers.ContainsKey(k))) TryWatch(dir, s.BehaviorMonitoringEnabled);
    }

    private void TryWatch(string dir, bool behavior)
    {
        try
        {
            FileSystemWatcher w = new(dir) { IncludeSubdirectories = true, InternalBufferSize = 32768, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime };
            w.Created += (_, e) => OnEvent(e.FullPath, false, null, behavior);
            w.Changed += (_, e) => OnEvent(e.FullPath, false, null, behavior);
            w.Renamed += (_, e) => OnEvent(e.FullPath, true, e.OldFullPath, behavior);
            w.Error += (_, e) => { Interlocked.Increment(ref OverflowRecoveries); _watchers.Remove(dir, out var old); old?.Dispose(); if (Directory.Exists(dir)) TryWatch(dir, behavior); };
            w.EnableRaisingEvents = true;
            _watchers[dir] = w;
        }
        catch (Exception ex) { _logger.LogWarning(ex, "Watcher failed on {Dir}", dir); }
    }

    private void OnEvent(string path, bool isRename, string? oldPath, bool behavior)
    {
        if (string.IsNullOrWhiteSpace(path) || Directory.Exists(path) || PathGuard.IsSubPathOf(path, AIShieldPaths.QuarantineDirectory)) return;
        if (behavior && _behavior.RecordFileEvent(path, isRename, oldPath) is { } alert)
            _ = _activity.AddAsync(new(alert.Id, alert.DetectedAtUtc, ActivityCategory.Behavior, alert.IsLikelyBenignDevActivity ? ActivitySeverity.Info : ActivitySeverity.Warning, $"Behavior Alert: {alert.RuleName}", alert.Summary, alert.AffectedDirectory));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (_recent.TryGetValue(path, out var prev) && (now - prev) < TimeSpan.FromSeconds(5)) return;
        _recent[path] = now;
        _queue.Writer.TryWrite(path);
    }

    private static async Task<bool> WaitStableAsync(string path, TimeSpan maxWait, CancellationToken ct)
    {
        DateTimeOffset end = DateTimeOffset.UtcNow + maxWait; long prev = -1;
        while (DateTimeOffset.UtcNow < end)
        {
            try
            {
                FileInfo fi = new(path); if (!fi.Exists) return false;
                if (fi.Length == prev) { using FileStream _ = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return true; }
                prev = fi.Length;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { return false; }
            await Task.Delay(250, ct);
        }
        return File.Exists(path);
    }

    private void DisposeWatchers() { foreach (var w in _watchers.Values) w.Dispose(); _watchers.Clear(); }
    public void Dispose() => DisposeWatchers();
}

public static class RealtimeServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldRealtime(this IServiceCollection services)
    {
        services.AddSingleton<RealtimeProtectionEngine>();
        return services;
    }
}
