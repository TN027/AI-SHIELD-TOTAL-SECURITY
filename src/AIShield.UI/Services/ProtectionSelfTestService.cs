using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using AIShield.Security;
using AIShield.Updates;

namespace AIShield.UI.Services;

/// <summary>
/// Live, honest Protection Self-Test verifying service IPC, ClamAV, CVD integrity,
/// isolated harmless EICAR test signature, YARA UTF-16LE --scan-list, Local AI model,
/// real-time user-folder monitoring, quarantine permissions, event logging,
/// notifications, firewall, and SQLite split-database health.
/// Never simulates PASS results or disables Microsoft Defender.
/// </summary>
public sealed class ProtectionSelfTestService : IProtectionSelfTestService
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private readonly AIShieldStorageOptions _storage;
    private readonly ClamAvEngine _clam;
    private readonly YaraEngine _yara;
    private readonly StaticSignatureEngine _staticSig;
    private readonly IAiThreatAnalyzer _ai;
    private readonly IDefinitionUpdater _updater;
    private readonly ISettingsStore _settings;
    private readonly IFirewallService _firewall;
    private readonly IDatabaseHealthProvider _dbHealth;
    private readonly IActivityRepository _activity;
    private readonly IIpcClient _ipc;

    public ProtectionSelfTestService(
        AIShieldStorageOptions storage,
        ClamAvEngine clam,
        YaraEngine yara,
        StaticSignatureEngine staticSig,
        IAiThreatAnalyzer ai,
        IDefinitionUpdater updater,
        ISettingsStore settings,
        IFirewallService firewall,
        IDatabaseHealthProvider dbHealth,
        IActivityRepository activity,
        IIpcClient ipc)
    {
        _storage = storage; _clam = clam; _yara = yara; _staticSig = staticSig; _ai = ai;
        _updater = updater; _settings = settings; _firewall = firewall; _dbHealth = dbHealth;
        _activity = activity; _ipc = ipc;
    }

    public async Task<ProtectionSelfTestReport> RunSelfTestAsync(bool serviceConnected, bool trayAvailable, bool notificationsEnabled, CancellationToken cancellationToken = default)
    {
        List<SelfTestItem> items = [];
        JsonElement? svcSelfTest = null;

        // 1. Background service health
        items.Add(await MeasureAsync("Background Service Health", async () =>
        {
            var resp = await _ipc.SendAsync(new() { Command = IpcCommandType.RunSelfTest }, cancellationToken);
            if (!resp.Success || string.IsNullOrWhiteSpace(resp.JsonPayload))
                return (SelfTestStatus.Fail, $"AIShieldService unreachable: {resp.Message}");
            using var doc = JsonDocument.Parse(resp.JsonPayload);
            svcSelfTest = doc.RootElement.Clone();
            return (SelfTestStatus.Pass, "AIShieldService responded cleanly to authenticated local IPC.");
        }));

        // 2. Antivirus engine initialization
        items.Add(await MeasureAsync("ClamAV Engine Initialization", () =>
        {
            var h = _clam.GetHealthStatus();
            if (h.ExecutablePath is null) return Task.FromResult((SelfTestStatus.Fail, h.Details));
            return Task.FromResult((h.IsAvailable ? SelfTestStatus.Pass : SelfTestStatus.Fail, $"{h.Name} v{h.Version} — {h.Details}"));
        }));

        // 3. Definition database integrity
        items.Add(await MeasureAsync("Definition Database Integrity", () =>
        {
            string readDir = _storage.EffectiveDefinitionsReadDirectory;
            bool ok = FreshClamUpdater.VerifyDatabaseIntegrity(readDir);
            var st = _updater.GetCurrentStatus();
            bool svcDefsOk = svcSelfTest.HasValue && svcSelfTest.Value.TryGetProperty("definitionsValid", out var dv) && dv.GetBoolean();
            if (!ok)
                return Task.FromResult((SelfTestStatus.Fail, $"No valid ClamAV .cvd/.cld database files found at {readDir}. Run Update."));
            if (svcSelfTest.HasValue && !svcDefsOk)
                return Task.FromResult((SelfTestStatus.Fail, $"UI sees valid DB at {readDir} ({st.Version}), but AIShieldService ProgramData Definitions is EMPTY. Click Update Database while service is running."));
            return Task.FromResult((SelfTestStatus.Pass, $"Verified ClamAV header integrity ({st.DatabaseFileCount} file(s), {st.Version}) at {readDir}."));
        }));

        // 4. Harmless EICAR signature detection (isolated engine test; honest if Defender intercepts)
        items.Add(await MeasureAsync("Harmless EICAR Detection", async () =>
        {
            byte[] eicarBytes = Encoding.ASCII.GetBytes(PathGuard.BuildStandardEicarTestString());
            bool inMemOk = EicarDetector.IsOfficialEicarContent(eicarBytes, out _);
            if (!inMemOk) return (SelfTestStatus.Fail, "In-memory EICAR spec validator failed.");

            string probeDir = Path.Combine(Path.GetTempPath(), $"AIShieldSelfTest_{Guid.NewGuid():N}");
            string probeFile = Path.Combine(probeDir, "harmless_eicar_selftest.txt");
            try
            {
                Directory.CreateDirectory(probeDir);
                await File.WriteAllBytesAsync(probeFile, eicarBytes, cancellationToken);
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) == 225)
            {
                TryDeleteDir(probeDir);
                return (SelfTestStatus.NotVerified, "In-memory EICAR validator PASSED; disk probe blocked by Microsoft Defender Real-Time Protection (ERROR_VIRUS_INFECTED). Defender is active.");
            }
            catch (Exception ex)
            {
                TryDeleteDir(probeDir);
                return (SelfTestStatus.NotVerified, $"In-memory EICAR validator PASSED; disk probe prevented ({ex.GetType().Name}: {ex.Message}).");
            }

            try
            {
                // Verify file wasn't immediately removed by Defender before scanning
                if (!File.Exists(probeFile))
                    return (SelfTestStatus.NotVerified, "In-memory EICAR validator PASSED; temp file removed by Microsoft Defender before ClamAV opened it.");

                var s = await _settings.LoadAsync(cancellationToken);
                var staticHit = await _staticSig.ScanFileAsync(probeFile, s, cancellationToken);
                var clamProbe = await _clam.RunIsolatedFileProbeAsync(probeFile, cancellationToken);
                if (!File.Exists(probeFile) && clamProbe.ExitCode != 1)
                    return (SelfTestStatus.NotVerified, $"Static={(staticHit is not null ? "PASS" : "SKIP")}; file removed by Microsoft Defender mid-probe.");

                if (clamProbe.Executed && clamProbe.ExitCode == 1 && !string.IsNullOrEmpty(clamProbe.DetectedSignature) && staticHit is not null)
                    return (SelfTestStatus.Pass, $"ClamAV {clamProbe.Summary}; StaticSignature={staticHit.ThreatName}.");

                if (clamProbe.Executed && clamProbe.ExitCode == 2 && !File.Exists(probeFile))
                    return (SelfTestStatus.NotVerified, $"Static={(staticHit is not null ? "PASS" : "MISS")}; ClamAV hit Exit 2 because Defender removed the temp file mid-scan.");

                return (SelfTestStatus.Fail, $"Static={(staticHit is not null ? "PASS" : "MISS")}; ClamAV={clamProbe.Summary}");
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) == 225)
            {
                return (SelfTestStatus.NotVerified, "In-memory EICAR validator PASSED; Microsoft Defender intercepted disk probe (ERROR_VIRUS_INFECTED).");
            }
            finally { TryDeleteDir(probeDir); }
        }));

        // 5. YARA rule functionality (benign encoded-PS heuristic fixture — does not trigger Defender)
        items.Add(await MeasureAsync("YARA Rule Engine (UTF-16LE)", async () =>
        {
            var yh = _yara.GetHealthStatus();
            if (!yh.IsAvailable) return (SelfTestStatus.Fail, yh.Details);
            string probeDir = Path.Combine(Path.GetTempPath(), $"AIShieldYaraTest_{Guid.NewGuid():N}");
            string probeFile = Path.Combine(probeDir, "benign_yara_probe.txt");
            try
            {
                Directory.CreateDirectory(probeDir);
                // Safe benign text matching Heuristic_Encoded_PowerShell_Download rule (no real payload/URL)
                await File.WriteAllTextAsync(probeFile, "powershell -encodedcommand BENIGN_SELFTEST DownloadString Invoke-Expression", cancellationToken);
                var s = await _settings.LoadAsync(cancellationToken);
                var map = await _yara.ScanBatchAsync([probeFile], s, cancellationToken);
                if (!string.IsNullOrWhiteSpace(_yara.LastBatchError))
                    return (SelfTestStatus.Fail, _yara.LastBatchError);
                return map.TryGetValue(Path.GetFullPath(probeFile), out var f)
                    ? (SelfTestStatus.Pass, $"YARA UTF-16LE --scan-list matched {f.ThreatName} cleanly (0 errors).")
                    : (SelfTestStatus.Fail, "YARA executed without error but did not match benign baseline heuristic fixture.");
            }
            finally { TryDeleteDir(probeDir); }
        }));

        // 6. Local AI model health
        items.Add(await MeasureAsync("Local AI Model Health", () =>
        {
            var aiStatus = _ai.GetModelStatus();
            return Task.FromResult(aiStatus.IsModelLoaded
                ? (SelfTestStatus.Pass, $"{aiStatus.ModelName} v{aiStatus.ModelVersion} ({aiStatus.License}) — {aiStatus.StatusMessage}")
                : (SelfTestStatus.Unavailable, aiStatus.StatusMessage));
        }));

        // 7. Real-time monitoring (verify real user folders are watched, not systemprofile!)
        items.Add(await MeasureAsync("Real-Time Monitoring", () =>
        {
            if (!svcSelfTest.HasValue)
                return Task.FromResult((SelfTestStatus.Fail, "Service disconnected — real-time folder monitoring inactive."));
            bool rtOn = svcSelfTest.Value.TryGetProperty("realTimeEnabled", out var re) && re.GetBoolean();
            List<string> dirs = [];
            if (svcSelfTest.Value.TryGetProperty("watchedFolders", out var wf) && wf.ValueKind == JsonValueKind.Array)
                dirs.AddRange(wf.EnumerateArray().Select(e => e.GetString() ?? "").Where(s => s.Length > 0));
            bool watchesRealUser = dirs.Any(d => d.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase));
            if (!rtOn) return Task.FromResult((SelfTestStatus.Fail, "Real-time monitoring is disabled in service settings."));
            if (dirs.Count == 0 || !watchesRealUser)
                return Task.FromResult((SelfTestStatus.Fail, $"Watching {dirs.Count} folder(s), none under C:\\Users\\: {string.Join("; ", dirs)}"));
            return Task.FromResult((SelfTestStatus.Pass, $"Active — watching {dirs.Count} folder(s) incl. {string.Join(", ", dirs.Take(4).Select(Path.GetFileName))}."));
        }));

        // 8. Quarantine directory permissions
        items.Add(await MeasureAsync("Quarantine Permissions", () =>
        {
            if (svcSelfTest.HasValue && svcSelfTest.Value.TryGetProperty("quarantineWritable", out var qw))
            {
                bool ok = qw.GetBoolean();
                string msg = svcSelfTest.Value.TryGetProperty("quarantineMessage", out var qm) ? qm.GetString() ?? "" : "";
                return Task.FromResult((ok ? SelfTestStatus.Pass : SelfTestStatus.Fail, msg));
            }
            return Task.FromResult((SelfTestStatus.NotVerified, "Service offline — privileged ProgramData\\AIShield\\Quarantine ACL probe not run."));
        }));

        // 9. Security event recording
        items.Add(await MeasureAsync("Security Event Recording", async () =>
        {
            string id = $"selftest_{Guid.NewGuid():N}";
            await _activity.AddAsync(new(id, DateTimeOffset.UtcNow, ActivityCategory.System, ActivitySeverity.Info,
                "Protection Self-Test executed", "Verified local SQLite activity logging round-trip."), cancellationToken);
            var recent = await _activity.GetRecentAsync(15, ActivityCategory.System, cancellationToken);
            return recent.Any(e => e.Id == id)
                ? (SelfTestStatus.Pass, "Activity event written and verified in user.db.")
                : (SelfTestStatus.Fail, "Written activity event was not returned by query.");
        }));

        // 10. Notification delivery
        items.Add(await MeasureAsync("Notification Delivery", () =>
        {
            if (!notificationsEnabled) return Task.FromResult((SelfTestStatus.NotVerified, "Windows tray notifications are disabled in Settings."));
            if (!trayAvailable) return Task.FromResult((SelfTestStatus.Fail, "System tray icon service is unavailable."));
            return Task.FromResult((SelfTestStatus.Pass, "Tray balloon notifications enabled and host icon ready (visual delivery not asserted)."));
        }));

        // 11. Firewall status
        items.Add(await MeasureAsync("Windows Firewall Status", async () =>
        {
            var fw = await _firewall.GetStatusAsync(cancellationToken);
            if (!fw.IsAvailable) return (SelfTestStatus.Unavailable, fw.Details);
            bool allOn = fw.Profiles.Count > 0 && fw.Profiles.All(p => p.Enabled);
            return (allOn ? SelfTestStatus.Pass : SelfTestStatus.Fail,
                string.Join(" | ", fw.Profiles.Select(p => $"{p.ProfileName}={(p.Enabled ? "ON" : "OFF")}")));
        }));

        // 12. Database read/write health
        items.Add(await MeasureAsync("Database Read/Write Health", async () =>
        {
            var uh = await _dbHealth.CheckHealthAsync(cancellationToken);
            bool svcOk = true;
            string svcDesc = "Service offline";
            if (svcSelfTest.HasValue && svcSelfTest.Value.TryGetProperty("databaseHealth", out var dh) && dh.ValueKind == JsonValueKind.Object)
            {
                svcOk = dh.TryGetProperty("canWrite", out var cw) && cw.GetBoolean();
                svcDesc = dh.TryGetProperty("message", out var dm) ? dm.GetString() ?? "" : "";
            }
            if (!uh.CanWrite) return (SelfTestStatus.Fail, $"User DB: {uh.Message}");
            if (svcSelfTest.HasValue && !svcOk) return (SelfTestStatus.Fail, $"User DB OK; Service DB: {svcDesc}");
            return (SelfTestStatus.Pass, $"User DB v{uh.SchemaVersion} RW OK | Service DB: {svcDesc}");
        }));

        int pass = items.Count(i => i.Status == SelfTestStatus.Pass);
        int fail = items.Count(i => i.Status == SelfTestStatus.Fail);
        int unavail = items.Count(i => i.Status == SelfTestStatus.Unavailable);
        int notVer = items.Count(i => i.Status == SelfTestStatus.NotVerified);
        string summary = $"PASS: {pass}  •  FAIL: {fail}  •  UNAVAILABLE: {unavail}  •  NOT VERIFIED: {notVer}";
        return new(DateTimeOffset.UtcNow, items, pass, fail, unavail, notVer, summary);
    }

    private static async Task<SelfTestItem> MeasureAsync(string component, Func<Task<(SelfTestStatus Status, string Details)>> action)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var (status, details) = await action();
            sw.Stop();
            return new(component, status, details, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new(component, SelfTestStatus.Fail, $"{ex.GetType().Name}: {ex.Message}", sw.ElapsedMilliseconds);
        }
    }

    private static void TryDeleteDir(string dir) { try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { } }
}
