using System.Collections.Concurrent;
using System.Threading.Channels;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using AIShield.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Realtime;

/// <summary>
/// User-mode real-time filesystem monitor with bounded queues, deduplication,
/// write-stabilization waits, incomplete download deferral, symlink/junction guards,
/// periodic reconciliation sweeps, buffer-overflow recovery, USB tracking,
/// persistent clamd pre-warming, and native notification queue publishing.
/// Does not claim kernel pre-execution blocking; coexists with Microsoft Defender.
/// </summary>
public sealed class RealtimeProtectionEngine : IDisposable
{
    private static readonly string[] IncompleteDownloadExts = [".crdownload", ".part", ".opdownload", ".download"];
    private static readonly EnumerationOptions SafeReconcileOpts = new()
    {
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false
    };

    private readonly ISettingsStore _settings;
    private readonly IScanOrchestrator _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly BehaviorMonitor _behavior;
    private readonly IActivityRepository _activity;
    private readonly IProtectedSystemGuard _guard;
    private readonly IScanHistoryRepository? _scanHistory;
    private readonly IPendingNotificationStore? _notifications;
    private readonly ClamAvDaemonClient? _clamDaemon;
    private readonly ILogger<RealtimeProtectionEngine> _logger;

    private readonly Channel<string> _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly ConcurrentDictionary<string, (DateTimeOffset SeenAt, long Size, long MtimeTicks)> _recent = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _knownRemovableDrives = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _watcherLock = new();
    private volatile AppSettings _cachedSettings = AppSettings.CreateDefaults();
    private DateTimeOffset _lastReconcileUtc = DateTimeOffset.UtcNow.AddMinutes(-2);

    public long EventsProcessed;
    public long ThreatsDetected;
    public long OverflowRecoveries;
    public long ReconcileFilesQueued;
    public double LastDetectionLatencyMs;
    public int WatchedFolderCount { get { lock (_watcherLock) return _watchers.Count; } }
    public IReadOnlyList<string> WatchedFolders { get { lock (_watcherLock) return _watchers.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList(); } }

    public RealtimeProtectionEngine(ISettingsStore settings, IScanOrchestrator scanner, IQuarantineManager quarantine,
        BehaviorMonitor behavior, IActivityRepository activity, IProtectedSystemGuard guard, ILogger<RealtimeProtectionEngine> logger,
        IScanHistoryRepository? scanHistory = null, IPendingNotificationStore? notifications = null, ClamAvDaemonClient? clamDaemon = null)
    {
        _settings = settings; _scanner = scanner; _quarantine = quarantine; _behavior = behavior;
        _activity = activity; _guard = guard; _logger = logger; _scanHistory = scanHistory;
        _notifications = notifications; _clamDaemon = clamDaemon;
    }

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        AppSettings initial = await _settings.LoadAsync(stoppingToken);
        _cachedSettings = initial;
        SyncWatchers(initial);
        Task consumer = ConsumeAsync(stoppingToken);

        // Pre-warm persistent clamd daemon in background without blocking service startup
        if (_clamDaemon is not null)
            _ = Task.Run(() => _clamDaemon.EnsureStartedAsync(stoppingToken), stoppingToken);

        int loopCount = 0;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
                AppSettings s = await _settings.LoadAsync(stoppingToken);
                _cachedSettings = s;
                SyncWatchers(s);
                DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddSeconds(-45);
                foreach (var kv in _recent) if (kv.Value.SeenAt < cutoff) _recent.TryRemove(kv.Key, out _);

                // Periodic reconciliation every 60s catches any rapid-burst event missed during overflow
                loopCount++;
                if (s.RealTimeProtectionEnabled && loopCount % 4 == 0)
                    RunReconciliationSweep();
            }
        }
        catch (OperationCanceledException) { }
        finally { DisposeWatchers(); _queue.Writer.TryComplete(); await consumer; }
    }

    private async Task ConsumeAsync(CancellationToken ct)
    {
        await foreach (string path in _queue.Reader.ReadAllAsync(ct))
        {
            DateTimeOffset started = DateTimeOffset.UtcNow;
            try
            {
                AppSettings s = _cachedSettings;
                if (!s.RealTimeProtectionEnabled) continue;
                if (PathGuard.IsSubPathOf(path, AIShieldPaths.QuarantineDirectory)) continue;
                if (s.ScanExclusions.Any(e => !string.IsNullOrWhiteSpace(e) && PathGuard.IsSubPathOf(path, e))) continue;

                // Defer incomplete browser download stubs until final rename completes
                string ext = Path.GetExtension(path);
                if (IncompleteDownloadExts.Contains(ext, StringComparer.OrdinalIgnoreCase)) continue;

                var (ready, removedReason) = await WaitStableAsync(path, TimeSpan.FromSeconds(4), ct);
                if (!ready)
                {
                    if (removedReason is not null)
                    {
                        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.RealTime,
                            ActivitySeverity.Info, $"File intercepted or removed: {Path.GetFileName(path)}",
                            $"{removedReason} (Possibly Microsoft Defender — not attributed to AI Shield.)", path), ct);
                    }
                    continue;
                }

                FileInfo fi = new(path);
                if (!fi.Exists || (fi.Attributes & FileAttributes.ReparsePoint) != 0 || fi.Length == 0 || fi.Length > s.MaxFileSizeBytes) continue;

                Interlocked.Increment(ref EventsProcessed);
                ScanFinding f = await _scanner.ScanSingleFileInternalAsync(path, ct);
                LastDetectionLatencyMs = (DateTimeOffset.UtcNow - started).TotalMilliseconds;

                if (f.Verdict == ThreatVerdict.Unknown && f.RemediationStatus.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase))
                {
                    await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.RealTime,
                        ActivitySeverity.Info, $"Real-time scan skipped: {Path.GetFileName(path)}",
                        f.RemediationStatus, path), ct);
                    continue;
                }

                if (f.Verdict >= ThreatVerdict.Suspicious)
                {
                    Interlocked.Increment(ref ThreatsDetected);
                    string actionTaken = "Review required (not auto-deleted).";
                    if (f.Verdict == ThreatVerdict.ConfirmedThreat && !f.IsProtectedSystemFile && !_guard.IsProtectedSystemPath(path) && s.AutoQuarantinePolicy == AutoQuarantinePolicy.AutoQuarantineConfirmedOnly)
                    {
                        var qr = await _quarantine.QuarantineFileAsync(f, ct);
                        bool verifiedGone = qr.Succeeded && !File.Exists(path);
                        actionTaken = verifiedGone ? $"Automatically quarantined ({qr.Entry?.VaultFileName})." : qr.Message;
                        if (verifiedGone) f.RemediationStatus = "Quarantined";
                    }

                    if (_scanHistory is not null)
                    {
                        try
                        {
                            await _scanHistory.SaveReportAsync(new ScanReport
                            {
                                ScanId = f.ScanId.Length > 0 ? f.ScanId : Guid.NewGuid().ToString("N"),
                                ScanType = ScanType.RealTime,
                                Status = ScanStatus.CompletedWithThreats,
                                CompletedAtUtc = DateTimeOffset.UtcNow,
                                Duration = DateTimeOffset.UtcNow - started,
                                TargetPaths = [path],
                                FilesScanned = 1,
                                ThreatsDetected = 1,
                                EnginesUsed = f.ReportingEngines.Select(e => e.ToString()).ToList(),
                                Findings = [f],
                                InitiatedBy = "AIShieldService (Real-Time)"
                            }, ct);
                        }
                        catch { }
                    }

                    await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.RealTime,
                        f.Verdict == ThreatVerdict.ConfirmedThreat ? ActivitySeverity.Critical : ActivitySeverity.Warning,
                        $"Real-time detection: {f.FileName}", $"{f.ThreatName} — {f.Verdict} ({f.PrimaryEngine}). {actionTaken}", path), ct);

                    if (_notifications is not null)
                    {
                        await _notifications.EnqueueAsync(new PendingUserNotification(
                            $"rt_{f.Sha256}_{DateTimeOffset.UtcNow:yyyyMMddHHmm}",
                            DateTimeOffset.UtcNow,
                            "ThreatDetected",
                            "AI Shield — Threat Detected",
                            $"{f.ThreatName} detected by {f.PrimaryEngine} in {f.FileName}. {actionTaken}",
                            f.ThreatName, f.PrimaryEngine.ToString(), path, actionTaken), ct);
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogDebug(ex, "Realtime scan skipped {Path}", path); }
        }
    }

    private void RunReconciliationSweep()
    {
        DateTimeOffset cutoff = _lastReconcileUtc;
        _lastReconcileUtc = DateTimeOffset.UtcNow;
        foreach (string dir in WatchedFolders)
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                // Bounded shallow sweep (top level + 1 level) to stay CPU/disk lightweight
                ScanDirSince(dir, cutoff, depth: 1);
            }
            catch { }
        }
    }

    private void ScanDirSince(string dir, DateTimeOffset sinceUtc, int depth)
    {
        try
        {
            DirectoryInfo di = new(dir);
            foreach (FileInfo fi in di.EnumerateFiles("*", SafeReconcileOpts))
            {
                if (fi.LastWriteTimeUtc >= sinceUtc.UtcDateTime && !PathGuard.IsSubPathOf(fi.FullName, AIShieldPaths.QuarantineDirectory))
                {
                    if (ShouldEnqueue(fi.FullName, fi.Length, fi.LastWriteTimeUtc.Ticks))
                    {
                        Interlocked.Increment(ref ReconcileFilesQueued);
                        _queue.Writer.TryWrite(fi.FullName);
                    }
                }
            }
            if (depth > 0)
            {
                foreach (DirectoryInfo sub in di.EnumerateDirectories("*", SafeReconcileOpts))
                {
                    string name = sub.Name;
                    if (name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || name.Equals(".git", StringComparison.OrdinalIgnoreCase)) continue;
                    ScanDirSince(sub.FullName, sinceUtc, depth - 1);
                }
            }
        }
        catch { }
    }

    private void SyncWatchers(AppSettings s)
    {
        if (!s.RealTimeProtectionEnabled) { DisposeWatchers(); return; }
        HashSet<string> desired = new(StringComparer.OrdinalIgnoreCase);
        void Add(string? p) { if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) desired.Add(p); }

        foreach (string dl in UserShellFoldersResolver.ResolveBrowserDownloadFolders()) Add(dl);
        foreach (string dk in UserShellFoldersResolver.ResolveDesktopFolders()) Add(dk);
        foreach (string doc in UserShellFoldersResolver.ResolveDocumentsFolders()) Add(doc);
        foreach (string tp in UserShellFoldersResolver.ResolveTempFolders()) Add(tp);
        foreach (string st in UserShellFoldersResolver.ResolveStartupFolders()) Add(st);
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

        lock (_watcherLock)
        {
            foreach (string old in _watchers.Keys.Where(k => !desired.Contains(k)).ToList()) { _watchers[old].Dispose(); _watchers.Remove(old); }
        }
        foreach (string dir in desired)
        {
            bool exists;
            lock (_watcherLock) exists = _watchers.ContainsKey(dir);
            if (!exists) TryWatch(dir, s.BehaviorMonitoringEnabled);
        }
    }

    private void TryWatch(string dir, bool behavior)
    {
        try
        {
            FileSystemWatcher w = new(dir)
            {
                IncludeSubdirectories = true,
                InternalBufferSize = 65536,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.Size
            };
            w.Created += (_, e) => OnEvent(e.FullPath, false, null, behavior);
            w.Changed += (_, e) => OnEvent(e.FullPath, false, null, behavior);
            w.Renamed += (_, e) => OnEvent(e.FullPath, true, e.OldFullPath, behavior);
            w.Error += (_, _) =>
            {
                Interlocked.Increment(ref OverflowRecoveries);
                lock (_watcherLock)
                {
                    if (_watchers.Remove(dir, out var old)) old.Dispose();
                }
                if (Directory.Exists(dir)) TryWatch(dir, behavior);
                // Immediately trigger reconciliation so dropped overflow events are not missed
                _ = Task.Run(RunReconciliationSweep);
            };
            w.EnableRaisingEvents = true;
            lock (_watcherLock) _watchers[dir] = w;
        }
        catch (Exception ex) { _logger.LogWarning(ex, "Watcher failed on {Dir}", dir); }
    }

    private void OnEvent(string path, bool isRename, string? oldPath, bool behavior)
    {
        if (string.IsNullOrWhiteSpace(path) || Directory.Exists(path) || PathGuard.IsSubPathOf(path, AIShieldPaths.QuarantineDirectory)) return;
        if (behavior && _behavior.RecordFileEvent(path, isRename, oldPath) is { } alert)
            _ = _activity.AddAsync(new(alert.Id, alert.DetectedAtUtc, ActivityCategory.Behavior, alert.IsLikelyBenignDevActivity ? ActivitySeverity.Info : ActivitySeverity.Warning, $"Behavior Alert: {alert.RuleName}", alert.Summary, alert.AffectedDirectory));

        long size = 0, mtime = 0;
        try { FileInfo fi = new(path); if (fi.Exists) { if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) return; size = fi.Length; mtime = fi.LastWriteTimeUtc.Ticks; } } catch { }

        if (ShouldEnqueue(path, size, mtime))
            _queue.Writer.TryWrite(path);
    }

    private bool ShouldEnqueue(string path, long size, long mtimeTicks)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (_recent.TryGetValue(path, out var prev) &&
            prev.Size == size && prev.MtimeTicks == mtimeTicks &&
            (now - prev.SeenAt) < TimeSpan.FromSeconds(4))
            return false;
        _recent[path] = (now, size, mtimeTicks);
        return true;
    }

    private static async Task<(bool Ready, string? RemovedReason)> WaitStableAsync(string path, TimeSpan maxWait, CancellationToken ct)
    {
        DateTimeOffset end = DateTimeOffset.UtcNow + maxWait; long prev = -1; bool sawExist = false;
        while (DateTimeOffset.UtcNow < end)
        {
            try
            {
                FileInfo fi = new(path);
                if (!fi.Exists) return (false, sawExist ? "File disappeared during write stabilization." : null);
                sawExist = true;
                if (fi.Length == prev && fi.Length > 0)
                {
                    using FileStream _ = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    return (true, null);
                }
                prev = fi.Length;
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) == 225)
            {
                return (false, "Blocked by Windows / Microsoft Defender (ERROR_VIRUS_INFECTED).");
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { return (false, "Access denied while opening file (locked by another security tool)."); }
            await Task.Delay(200, ct);
        }
        return (File.Exists(path), null);
    }

    private void DisposeWatchers()
    {
        lock (_watcherLock)
        {
            foreach (var w in _watchers.Values) w.Dispose();
            _watchers.Clear();
        }
    }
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
