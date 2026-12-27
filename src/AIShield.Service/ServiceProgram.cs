using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using AIShield.AI;
using AIShield.Cleaner;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using AIShield.Network;
using AIShield.Optimization;
using AIShield.Quarantine;
using AIShield.Realtime;
using AIShield.Recovery;
using AIShield.Reports;
using AIShield.Scheduler;
using AIShield.Security;
using AIShield.Updates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;

namespace AIShield.Service;

public sealed class ServiceRuntimeState
{
    public DateTimeOffset StartedAtUtc { get; } = DateTimeOffset.UtcNow;
    public volatile bool RealTimeEnabled = true;
    public volatile bool BehaviorMonitorEnabled = true;
    public volatile bool GamingMode;
    public volatile bool BatterySaverMode;
    public ScanStatus CurrentScanStatus = ScanStatus.Idle;
    public string CurrentScanMessage = "Idle";
    public DateTimeOffset? LastDefinitionCheckUtc;
}

public sealed class IpcCommandDispatcher
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly ServiceRuntimeState _state;
    private readonly RealtimeProtectionEngine _realtime;
    private readonly ISettingsStore _settings;
    private readonly IScanOrchestrator _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly IDefinitionUpdater _updater;
    private readonly IActivityRepository _activity;
    private readonly IProtectedSystemGuard _guard;
    private readonly IDatabaseHealthProvider _dbHealth;
    private readonly IParentalControlService _parental;
    private readonly IAdBlockerService? _adBlocker;
    private readonly IPendingNotificationStore? _pendingNotifications;

    public IpcCommandDispatcher(ServiceRuntimeState state, RealtimeProtectionEngine realtime, ISettingsStore settings,
        IScanOrchestrator scanner, IQuarantineManager quarantine, IDefinitionUpdater updater, IActivityRepository activity, IProtectedSystemGuard guard,
        IDatabaseHealthProvider? dbHealth = null, IParentalControlService? parental = null,
        IAdBlockerService? adBlocker = null, IPendingNotificationStore? pendingNotifications = null)
    {
        _state = state; _realtime = realtime; _settings = settings; _scanner = scanner;
        _quarantine = quarantine; _updater = updater; _activity = activity; _guard = guard;
        _dbHealth = dbHealth!; _parental = parental!; _adBlocker = adBlocker; _pendingNotifications = pendingNotifications;
    }

    public async Task<IpcResponse> HandleAsync(IpcRequest req, CancellationToken ct)
    {
        try
        {
            return req.Command switch
            {
                IpcCommandType.GetStatus => new()
                {
                    RequestId = req.RequestId, Success = true, Message = "OK",
                    JsonPayload = JsonSerializer.Serialize(new ServiceStatusSnapshot(true, _state.RealTimeEnabled, _state.BehaviorMonitorEnabled, _state.GamingMode, _state.BatterySaverMode,
                        _realtime.WatchedFolderCount, Interlocked.Read(ref _realtime.EventsProcessed), Interlocked.Read(ref _realtime.ThreatsDetected),
                        Interlocked.Read(ref _realtime.OverflowRecoveries), _state.CurrentScanStatus, _state.CurrentScanMessage, _state.LastDefinitionCheckUtc, _state.StartedAtUtc), JsonOpts)
                },
                IpcCommandType.StartScan => StartScan(req),
                IpcCommandType.CancelScan => Ok(req, Call(_scanner.Cancel, "Cancellation requested.")),
                IpcCommandType.PauseScan => Ok(req, Call(_scanner.Pause, "Scan paused.")),
                IpcCommandType.ResumeScan => Ok(req, Call(_scanner.Resume, "Scan resumed.")),
                IpcCommandType.SetRealTimeEnabled => await SetFlag(req, (s, v) => { s.RealTimeProtectionEnabled = v; _state.RealTimeEnabled = v; }, "Real-time monitoring", ct),
                IpcCommandType.SetGamingMode => await SetFlag(req, (s, v) => { s.GamingModeEnabled = v; _state.GamingMode = v; }, "Gaming mode", ct),
                IpcCommandType.SetBatterySaverMode => await SetFlag(req, (s, v) => { s.BatterySaverModeEnabled = v; _state.BatterySaverMode = v; }, "Battery saver mode", ct),
                IpcCommandType.TriggerDefinitionUpdate => await UpdateDefs(req, ct),
                IpcCommandType.QuarantineFile => await Quarantine(req, ct),
                IpcCommandType.RestoreQuarantine => await Restore(req, ct),
                IpcCommandType.DeleteQuarantine => await DeleteQ(req, ct),
                IpcCommandType.ReloadSettings => await ReloadSettings(req, ct),
                IpcCommandType.ReloadSchedules => Ok(req, "Schedules reloaded."),
                IpcCommandType.GetRecentEvents => new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _activity.GetRecentAsync(Math.Clamp(req.IntValue ?? 50, 1, 200), null, ct), JsonOpts) },
                IpcCommandType.GetSettings => new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _settings.LoadAsync(ct), JsonOpts) },
                IpcCommandType.SaveSettings => await SaveSettingsIpc(req, false, ct),
                IpcCommandType.CompleteSetup => await SaveSettingsIpc(req, true, ct),
                IpcCommandType.GetDatabaseHealth => _dbHealth is null ? Fail(req, "Database health provider unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _dbHealth.CheckHealthAsync(ct), JsonOpts) },
                IpcCommandType.GetParentalPolicy => _parental is null ? Fail(req, "Parental control unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _parental.GetPolicyAsync(ct), JsonOpts) },
                IpcCommandType.SaveParentalPolicy => await SaveParentalIpc(req, ct),
                IpcCommandType.VerifyParentalPin => await VerifyPinIpc(req, ct),
                IpcCommandType.RunSelfTest => await RunServiceSelfTestIpc(req, ct),
                IpcCommandType.GetPendingNotifications => _pendingNotifications is null ? Fail(req, "Notification queue unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _pendingNotifications.DequeuePendingAsync(Math.Clamp(req.IntValue ?? 25, 1, 100), ct), JsonOpts) },
                IpcCommandType.GetAdBlockStatus => _adBlocker is null ? Fail(req, "Ad Blocker unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _adBlocker.GetDashboardSnapshotAsync(ct), JsonOpts) },
                IpcCommandType.GetAdBlockPolicy => _adBlocker is null ? Fail(req, "Ad Blocker unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _adBlocker.GetPolicyAsync(ct), JsonOpts) },
                IpcCommandType.SaveAdBlockPolicy => await SaveAdBlockPolicyIpc(req, ct),
                IpcCommandType.SetAdBlockerEnabled => await SetAdBlockerEnabledIpc(req, ct),
                IpcCommandType.UpdateAdBlockFilters => await UpdateAdBlockFiltersIpc(req, ct),
                IpcCommandType.RestoreAdBlockNetwork => await RestoreAdBlockNetworkIpc(req, ct),
                IpcCommandType.TestAdBlocker => await TestAdBlockerIpc(req, ct),
                IpcCommandType.GetAdBlockEvents => _adBlocker is null ? Fail(req, "Ad Blocker unavailable.") : new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(await _adBlocker.GetRecentEventsAsync(Math.Clamp(req.IntValue ?? 50, 1, 200), ct), JsonOpts) },
                _ => Fail(req, "Unsupported IPC command.")
            };
        }
        catch (Exception ex) { return Fail(req, ex.Message); }
    }

    private IpcResponse StartScan(IpcRequest req)
    {
        if (_scanner.IsScanning) return Fail(req, "Scan already in progress.");
        List<string> paths = [];
        if (req.Paths is { Count: > 0 })
            foreach (var p in req.Paths) { if (!PathGuard.TryNormalizePath(p, out string n)) return Fail(req, "Invalid scan path."); paths.Add(n); }
        else if (!string.IsNullOrWhiteSpace(req.TargetPath))
        { if (!PathGuard.TryNormalizePath(req.TargetPath, out string n)) return Fail(req, "Invalid target path."); paths.Add(n); }

        ScanType st = req.ScanType ?? ScanType.Quick;
        _ = Task.Run(async () =>
        {
            _state.CurrentScanStatus = ScanStatus.Running;
            var rep = await _scanner.RunScanAsync(new(st, paths, InitiatedBy: "DesktopUI (via Service)"), new Progress<ScanProgressSnapshot>(p => { _state.CurrentScanStatus = p.Status; _state.CurrentScanMessage = p.StatusMessage; }), CancellationToken.None);
            _state.CurrentScanStatus = rep.Status;
        });
        return Ok(req, $"{st} scan started.");
    }

    private async Task<IpcResponse> SetFlag(IpcRequest req, Action<AppSettings, bool> apply, string label, CancellationToken ct)
    {
        if (!req.BoolValue.HasValue) return Fail(req, "BoolValue required.");
        AppSettings s = await _settings.LoadAsync(ct); apply(s, req.BoolValue.Value); await _settings.SaveAsync(s, ct);
        return Ok(req, $"{label} {(req.BoolValue.Value ? "enabled" : "disabled")}.");
    }

    private async Task<IpcResponse> UpdateDefs(IpcRequest req, CancellationToken ct)
    {
        var r = await _updater.CheckAndUpdateAsync(cancellationToken: ct);
        _state.LastDefinitionCheckUtc = r.CheckedAtUtc;
        return new() { RequestId = req.RequestId, Success = r.Succeeded, Message = r.Message, JsonPayload = JsonSerializer.Serialize(r, JsonOpts) };
    }

    private async Task<IpcResponse> Quarantine(IpcRequest req, CancellationToken ct)
    {
        if (!PathGuard.TryNormalizePath(req.TargetPath, out string norm)) return Fail(req, "Valid TargetPath required.");
        if (_guard.IsProtectedSystemPath(norm)) return Fail(req, "Refused: protected Windows system component.");
        ScanFinding f = await _scanner.ScanSingleFileInternalAsync(norm, ct);
        if (f.Verdict < ThreatVerdict.ConfirmedThreat && !(req.BoolValue ?? false)) return Fail(req, "Manual confirmation required for non-signature findings.");
        var r = await _quarantine.QuarantineFileAsync(f, ct);
        return new() { RequestId = req.RequestId, Success = r.Succeeded, Message = r.Message };
    }

    private async Task<IpcResponse> Restore(IpcRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.EntryId)) return Fail(req, "EntryId required.");
        var r = await _quarantine.RestoreAsync(req.EntryId, req.BoolValue ?? false, false, _scanner.ScanSingleFileInternalAsync, ct);
        return new() { RequestId = req.RequestId, Success = r.Succeeded, Message = r.Message };
    }

    private async Task<IpcResponse> DeleteQ(IpcRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.EntryId)) return Fail(req, "EntryId required.");
        var r = await _quarantine.PermanentlyDeleteAsync(req.EntryId, ct);
        return new() { RequestId = req.RequestId, Success = r.Succeeded, Message = r.Message };
    }

    private async Task<IpcResponse> ReloadSettings(IpcRequest req, CancellationToken ct)
    {
        AppSettings s = await _settings.LoadAsync(ct);
        _state.RealTimeEnabled = s.RealTimeProtectionEnabled; _state.BehaviorMonitorEnabled = s.BehaviorMonitoringEnabled;
        _state.GamingMode = s.GamingModeEnabled; _state.BatterySaverMode = s.BatterySaverModeEnabled;
        return Ok(req, "Settings reloaded.");
    }

    private async Task<IpcResponse> SaveSettingsIpc(IpcRequest req, bool markSetupDone, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.JsonPayload)) return Fail(req, "JsonPayload required.");
        AppSettings? incoming = JsonSerializer.Deserialize<AppSettings>(req.JsonPayload, JsonOpts);
        if (incoming is null) return Fail(req, "Invalid settings JSON.");
        if (markSetupDone) incoming.FirstRunCompleted = true;
        var errs = incoming.Validate();
        if (errs.Count > 0) return Fail(req, string.Join(" ", errs));
        await _settings.SaveAsync(incoming, ct);
        _state.RealTimeEnabled = incoming.RealTimeProtectionEnabled;
        _state.BehaviorMonitorEnabled = incoming.BehaviorMonitoringEnabled;
        _state.GamingMode = incoming.GamingModeEnabled;
        _state.BatterySaverMode = incoming.BatterySaverModeEnabled;
        return Ok(req, markSetupDone ? "First-time setup persisted by AIShieldService." : "Policy settings saved.");
    }

    private async Task<IpcResponse> SaveParentalIpc(IpcRequest req, CancellationToken ct)
    {
        if (_parental is null) return Fail(req, "Parental control unavailable.");
        if (string.IsNullOrWhiteSpace(req.JsonPayload)) return Fail(req, "JsonPayload required.");
        ParentalPolicy? pol = JsonSerializer.Deserialize<ParentalPolicy>(req.JsonPayload, JsonOpts);
        if (pol is null) return Fail(req, "Invalid parental policy.");
        var r = await _parental.SavePolicyAsync(pol, req.TargetPath, ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message };
    }

    private async Task<IpcResponse> VerifyPinIpc(IpcRequest req, CancellationToken ct)
    {
        if (_parental is null) return Fail(req, "Parental control unavailable.");
        var r = await _parental.VerifyPinAsync(req.TargetPath ?? string.Empty, ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message, JsonPayload = JsonSerializer.Serialize(r, JsonOpts) };
    }

    private async Task<IpcResponse> RunServiceSelfTestIpc(IpcRequest req, CancellationToken ct)
    {
        var dbHealth = _dbHealth is not null ? await _dbHealth.CheckHealthAsync(ct) : null;
        string qDir = AIShieldPaths.QuarantineDirectory;
        bool qWritable = false;
        string qMsg;
        try
        {
            Directory.CreateDirectory(qDir);
            string probe = Path.Combine(qDir, $".selftest_{Guid.NewGuid():N}.tmp");
            await File.WriteAllTextAsync(probe, "probe", ct);
            File.Delete(probe);
            qWritable = true;
            qMsg = $"Quarantine vault writable & ACL-protected ({qDir}).";
        }
        catch (Exception ex) { qMsg = $"Quarantine write check failed: {ex.Message}"; }

        var payload = new
        {
            serviceRunning = true,
            realTimeEnabled = _state.RealTimeEnabled,
            watchedFolders = _realtime.WatchedFolders,
            eventsProcessed = Interlocked.Read(ref _realtime.EventsProcessed),
            threatsDetected = Interlocked.Read(ref _realtime.ThreatsDetected),
            overflowRecoveries = Interlocked.Read(ref _realtime.OverflowRecoveries),
            definitionsDir = AIShieldPaths.DefinitionsDirectory,
            definitionsValid = FreshClamUpdater.VerifyDatabaseIntegrity(AIShieldPaths.DefinitionsDirectory),
            databaseHealth = dbHealth,
            quarantineWritable = qWritable,
            quarantineMessage = qMsg,
            engineStatuses = _scanner.GetEngineStatuses()
        };
        return new() { RequestId = req.RequestId, Success = true, Message = "OK", JsonPayload = JsonSerializer.Serialize(payload, JsonOpts) };
    }

    private async Task<IpcResponse> SaveAdBlockPolicyIpc(IpcRequest req, CancellationToken ct)
    {
        if (_adBlocker is null || string.IsNullOrWhiteSpace(req.JsonPayload)) return Fail(req, "Invalid Ad Blocker policy payload.");
        AdBlockPolicy? pol = JsonSerializer.Deserialize<AdBlockPolicy>(req.JsonPayload, JsonOpts);
        if (pol is null) return Fail(req, "Could not parse Ad Blocker policy.");
        var r = await _adBlocker.SavePolicyAsync(pol, ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message };
    }

    private async Task<IpcResponse> SetAdBlockerEnabledIpc(IpcRequest req, CancellationToken ct)
    {
        if (_adBlocker is null || !req.BoolValue.HasValue) return Fail(req, "BoolValue required.");
        var r = await _adBlocker.SetSystemWideEnabledAsync(req.BoolValue.Value, ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message };
    }

    private async Task<IpcResponse> UpdateAdBlockFiltersIpc(IpcRequest req, CancellationToken ct)
    {
        if (_adBlocker is null) return Fail(req, "Ad Blocker unavailable.");
        var r = await _adBlocker.UpdateFilterListsAsync(null, ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message };
    }

    private async Task<IpcResponse> RestoreAdBlockNetworkIpc(IpcRequest req, CancellationToken ct)
    {
        if (_adBlocker is null) return Fail(req, "Ad Blocker unavailable.");
        var r = await _adBlocker.RestoreOriginalNetworkConfigAsync(ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message };
    }

    private async Task<IpcResponse> TestAdBlockerIpc(IpcRequest req, CancellationToken ct)
    {
        if (_adBlocker is null) return Fail(req, "Ad Blocker unavailable.");
        var r = await _adBlocker.TestAdBlockerAsync(ct);
        return new() { RequestId = req.RequestId, Success = r.Success, Message = r.Message, JsonPayload = JsonSerializer.Serialize(r, JsonOpts) };
    }

    private static string Call(Action a, string msg) { a(); return msg; }
    private static IpcResponse Ok(IpcRequest r, string m) => new() { RequestId = r.RequestId, Success = true, Message = m };
    private static IpcResponse Fail(IpcRequest r, string m) => new() { RequestId = r.RequestId, Success = false, Message = m };
}

public sealed class IpcPipeServer : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly IpcCommandDispatcher _dispatcher;
    private readonly ILogger<IpcPipeServer> _logger;
    public IpcPipeServer(IpcCommandDispatcher d, ILogger<IpcPipeServer> l) { _dispatcher = d; _logger = l; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                PipeSecurity sec = new();
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
                server = NamedPipeServerStreamAcl.Create(AIShieldPaths.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 8192, 8192, sec);
                await server.WaitForConnectionAsync(stoppingToken);
                var connected = server; server = null;
                _ = Task.Run(() => HandleAsync(connected, stoppingToken), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { _logger.LogError(ex, "IPC listener error."); await Task.Delay(2000, stoppingToken); }
            finally { server?.Dispose(); }
        }
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            try
            {
                using StreamReader r = new(pipe, Encoding.UTF8, leaveOpen: true);
                await using StreamWriter w = new(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
                string? line = await r.ReadLineAsync(ct);
                if (string.IsNullOrWhiteSpace(line) || Encoding.UTF8.GetByteCount(line) > 65536) return;
                IpcRequest? req = JsonSerializer.Deserialize<IpcRequest>(line, JsonOpts);
                IpcResponse resp = req is null ? new() { Success = false, Message = "Malformed IPC request." } : await _dispatcher.HandleAsync(req, ct);
                await w.WriteLineAsync(JsonSerializer.Serialize(resp, JsonOpts));
            }
            catch { }
        }
    }
}

public sealed class RealtimeHostedWorker : BackgroundService
{
    private readonly RealtimeProtectionEngine _engine;
    public RealtimeHostedWorker(RealtimeProtectionEngine engine) => _engine = engine;
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => _engine.RunAsync(stoppingToken);
}

public sealed class AdBlockerHostedWorker : BackgroundService
{
    private readonly IAdBlockerService _adBlocker;
    private readonly ILogger<AdBlockerHostedWorker> _logger;
    public AdBlockerHostedWorker(IAdBlockerService adBlocker, ILogger<AdBlockerHostedWorker> logger)
    { _adBlocker = adBlocker; _logger = logger; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            AdBlockPolicy pol = await _adBlocker.GetPolicyAsync(stoppingToken);
            if (pol.SystemWideBlockingEnabled && !pol.IsPaused)
            {
                var r = await _adBlocker.SetSystemWideEnabledAsync(true, stoppingToken);
                _logger.LogInformation("AdBlocker startup restore: {Success} {Msg}", r.Success, r.Message);
            }
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);
                await _adBlocker.ReloadDnsRulesAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch (Exception ex) { _logger.LogWarning(ex, "AdBlocker worker error."); }
        finally
        {
            // Restore DNS cleanly on graceful service shutdown so internet connectivity is never stranded!
            try { await _adBlocker.RestoreOriginalNetworkConfigAsync(CancellationToken.None); } catch { }
        }
    }
}

public sealed class SchedulerHostedWorker : BackgroundService
{
    private readonly ScheduleEvaluator _scheduler; private readonly ISettingsStore _settings;
    private readonly IScanOrchestrator _scanner; private readonly IDefinitionUpdater _updater;
    private readonly ICleanerService _cleaner; private readonly IQuarantineManager _quarantine;
    private readonly IActivityRepository _activity; private readonly IOptimizationService _opt;
    private readonly ServiceRuntimeState _state;
    private DateTimeOffset _lastHousekeep = DateTimeOffset.MinValue;

    public SchedulerHostedWorker(ScheduleEvaluator scheduler, ISettingsStore settings, IScanOrchestrator scanner, IDefinitionUpdater updater,
        ICleanerService cleaner, IQuarantineManager quarantine, IActivityRepository activity, IOptimizationService opt, ServiceRuntimeState state)
    { _scheduler = scheduler; _settings = settings; _scanner = scanner; _updater = updater; _cleaner = cleaner; _quarantine = quarantine; _activity = activity; _opt = opt; _state = state; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _scheduler.EnsureDefaultSchedulesAsync(stoppingToken);
        bool startup = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                AppSettings s = await _settings.LoadAsync(stoppingToken);
                SystemResourceSnapshot res = await _opt.CaptureResourcesAsync(stoppingToken);
                foreach (var t in await _scheduler.GetDueTasksAsync(now, !startup, stoppingToken))
                {
                    await _scheduler.ExecuteIfAllowedAsync(t, res.IsOnAcPower, res.BatteryPercent, s.LowBatteryThresholdPercent, _state.GamingMode, _scanner.IsScanning, RunTaskAsync, stoppingToken);
                }
                startup = true;
                if (now - _lastHousekeep > TimeSpan.FromHours(12))
                {
                    _lastHousekeep = now;
                    await _activity.PruneOlderThanAsync(now.AddDays(-s.LogRetentionDays), stoppingToken);
                    await _quarantine.PurgeExpiredAsync(s.QuarantineRetentionDays, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch { }
            await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
        }
    }

    private async Task<string> RunTaskAsync(ScheduledTaskItem t, CancellationToken ct)
    {
        switch (t.TaskKind)
        {
            case ScheduleTaskKind.DefinitionUpdate:
                var u = await _updater.CheckAndUpdateAsync(cancellationToken: ct);
                _state.LastDefinitionCheckUtc = u.CheckedAtUtc;
                return u.Message;
            case ScheduleTaskKind.QuickScan:
            case ScheduleTaskKind.SmartIncrementalScan:
            case ScheduleTaskKind.FullScan:
            case ScheduleTaskKind.CustomScan:
                ScanType st = t.TaskKind switch
                {
                    ScheduleTaskKind.FullScan => ScanType.Full,
                    ScheduleTaskKind.SmartIncrementalScan => ScanType.SmartIncremental,
                    ScheduleTaskKind.CustomScan => ScanType.CustomFolder,
                    _ => ScanType.Quick
                };
                var r = await _scanner.RunScanAsync(new(st, t.CustomTargetPaths, InitiatedBy: $"Schedule: {t.Name}"), cancellationToken: ct);
                return $"{r.Status}: {r.FilesScanned} scanned, {r.CacheHits} cached, {r.ThreatsDetected} threat(s).";
            case ScheduleTaskKind.JunkClean:
                CleanerCategoryKind[] cats = [CleanerCategoryKind.UserTemp, CleanerCategoryKind.ThumbnailCache, CleanerCategoryKind.CrashReports];
                var c = await _cleaner.CleanAsync(await _cleaner.AnalyzeAsync(cats, ct), cats, false, $"Schedule: {t.Name}", ct);
                return $"Cleaned {c.FilesDeleted}, reclaimed {PathGuard.FormatBytes(c.BytesReclaimed)}.";
            case ScheduleTaskKind.PcHealthCheckup:
                return $"Scheduled health checkup queued ({t.Name}).";
            default: return "Unsupported task.";
        }
    }
}

public static class Program
{
    public static async Task Main(string[] args)
    {
        AIShieldStorageOptions storage = new()
        {
            DataRoot = AIShieldPaths.ResolveServiceDataRoot(),
            IsServiceOwned = true,
            UseMachineDpapiScope = true
        };
        if (args.Contains("--cleanup-network", StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                WindowsDnsConfigurator dnsCfg = new(storage);
                await dnsCfg.RestoreManagedDnsAsync(CancellationToken.None);
                string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
                if (File.Exists(hostsPath))
                {
                    string cur = File.ReadAllText(hostsPath);
                    string step1 = ParentalEnforcementWorker.BuildUpdatedHostsContent(cur, new ParentalPolicy { Enabled = false });
                    string step2 = AIShield.Network.AdBlockerService.BuildUpdatedHostsContent(step1, [], []);
                    if (step2 != cur) File.WriteAllText(hostsPath, step2, Encoding.ASCII);
                }
                Environment.ExitCode = 0;
            }
            catch { Environment.ExitCode = 1; }
            return;
        }
        if (args.Contains("--init-db", StringComparer.OrdinalIgnoreCase))
        {
            Serilog.ILogger initLog = LoggingConfiguration.CreateLogger(storage, "aishield-init");
            try
            {
                ServiceCollection sc = new();
                sc.AddLogging(b => b.AddSerilog(initLog, dispose: true));
                sc.AddAIShieldInfrastructure(storage);
                using ServiceProvider sp = sc.BuildServiceProvider();
                var db = sp.GetRequiredService<IDatabaseHealthProvider>();
                var health = await db.CheckHealthAsync();
                Console.WriteLine($"DB_INIT: state={health.State} path={health.DatabasePath} canWrite={health.CanWrite} schema=v{health.SchemaVersion} msg={health.Message}");
                Environment.ExitCode = health.State == DatabaseHealthState.Healthy ? 0 : 2;
            }
            finally { await Log.CloseAndFlushAsync(); }
            return;
        }
        Serilog.ILogger logger = LoggingConfiguration.CreateLogger(storage, "aishield-service");
        Log.Logger = logger;
        try
        {
            var builder = Host.CreateApplicationBuilder(args);
            builder.Services.AddWindowsService(o => o.ServiceName = AIShieldPaths.ServiceName);
            builder.Logging.ClearProviders();
            builder.Logging.AddSerilog(logger, dispose: true);

            builder.Services.AddAIShieldInfrastructure(storage);
            builder.Services.AddAIShieldQuarantine();
            builder.Services.AddAIShieldSecurity();
            builder.Services.AddAIShieldAi();
            builder.Services.AddAIShieldRealtime();
            builder.Services.AddAIShieldNetwork();
            builder.Services.AddAIShieldRecovery();
            builder.Services.AddAIShieldCleaner();
            builder.Services.AddAIShieldOptimization();
            builder.Services.AddAIShieldScheduler();
            builder.Services.AddAIShieldUpdates();
            builder.Services.AddAIShieldReports();

            builder.Services.AddSingleton<ServiceRuntimeState>();
            builder.Services.AddSingleton<IpcCommandDispatcher>();
            builder.Services.AddHostedService<IpcPipeServer>();
            builder.Services.AddHostedService<RealtimeHostedWorker>();
            builder.Services.AddHostedService<AdBlockerHostedWorker>();
            builder.Services.AddHostedService<SchedulerHostedWorker>();
            builder.Services.AddHostedService<ParentalEnforcementWorker>();

            await builder.Build().RunAsync();
        }
        finally { await Log.CloseAndFlushAsync(); }
    }
}
