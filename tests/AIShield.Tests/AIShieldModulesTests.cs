using System.Reflection;
using AIShield.AI;
using AIShield.Cleaner;
using AIShield.Core;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using AIShield.Network;
using AIShield.Quarantine;
using AIShield.Realtime;
using AIShield.Recovery;
using AIShield.Reports;
using AIShield.Scheduler;
using AIShield.Security;
using AIShield.Service;
using AIShield.UI.Services;
using AIShield.Updates;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AIShield.Tests;

public sealed class AIShieldModulesTests : IDisposable
{
    private readonly string _root;
    private readonly AIShieldStorageOptions _storage;

    public AIShieldModulesTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"AIShieldMod_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        _storage = new() { DataRoot = _root, UseMachineDpapiScope = false };
    }

    [Fact]
    public void FirewallParser_AndOfflineWebProtection_WorkAccurately()
    {
        string sample = """
            Domain Profile Settings:
            State                                 ON
            Firewall Policy                       BlockInbound,AllowOutbound
            Public Profile Settings:
            State                                 OFF
            Firewall Policy                       BlockInbound,AllowOutbound
            """;
        var profiles = WindowsFirewallService.ParseProfiles(sample);
        Assert.Equal(2, profiles.Count);
        Assert.True(profiles[0].Enabled);
        Assert.False(profiles[1].Enabled);

        var flags = OfflineWebProtectionService.EvaluateLocalPhishingHeuristics(new Uri("http://198.51.100.10/login.php"));
        Assert.True(flags.Count >= 2);
    }

    [Fact]
    public async Task OfflineWebProtection_UsesLocalBlocklist_ZeroExternalApis()
    {
        Directory.CreateDirectory(_storage.DefinitionsDirectory);
        await File.WriteAllTextAsync(Path.Combine(_storage.DefinitionsDirectory, "blocked_domains.txt"), "# local test list\nbad-phish.example\n");
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteActivityRepository act = new(db);
        OfflineWebProtectionService web = new(_storage, act);

        var status = web.GetProtectionStatus();
        Assert.False(status.BrowserExtensionInstalled);
        Assert.False(status.UrlReputationConfigured);
        Assert.Contains("Limited Web Protection", status.Summary);

        var subHit = await web.CheckUrlAsync("https://login.bad-phish.example/verify");
        Assert.True(subHit.IsSuspicious);
        Assert.Equal("High", subHit.RiskLevel);
        Assert.False(subHit.UsedOnlineLookup);

        var clean = await web.CheckUrlAsync("https://docs.microsoft.com/en-us/dotnet");
        Assert.False(clean.IsSuspicious);
        Assert.False(clean.UsedOnlineLookup);
    }

    [Fact]
    public async Task FirewallService_PreventsDuplicateManagedRules_AndSafeRollback()
    {
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteFirewallLedgerRepository ledger = new(db);
        SqliteActivityRepository act = new(db);
        WindowsFirewallService fw = new(ledger, act, NullLogger<WindowsFirewallService>.Instance);

        var emptyRollback = await fw.RestoreAllManagedRulesAsync();
        Assert.True(emptyRollback.Success);

        string dummyExe = Path.Combine(_root, "sample_app.exe");
        await File.WriteAllBytesAsync(dummyExe, [0x4D, 0x5A]);
        await ledger.RecordAsync(new("r1", "AIShield_Block_test01", "Sample", "Outbound", "Block", dummyExe, DateTimeOffset.UtcNow, true));

        var dup = await fw.AddBlockProgramRuleAsync("Sample Duplicate", dummyExe);
        Assert.False(dup.Success);
        Assert.Contains("already exists", dup.Message);
    }

    [Theory]
    [InlineData(1024, 768, 870, 600)]
    [InlineData(1280, 720, 960, 600)]
    [InlineData(1366, 768, 960, 600)]
    [InlineData(1920, 1080, 960, 600)]
    [InlineData(2560, 1440, 960, 600)]
    [InlineData(3840, 2160, 960, 600)]
    public void WindowBoundsCalculator_EnforcesCompactCenteredSizing(double workW, double workH, double expectedW, double expectedH)
    {
        WindowRect startup = WindowBoundsCalculator.ComputeStartupBounds(0, 0, workW, workH, 960, 600);
        Assert.Equal(expectedW, startup.Width);
        Assert.Equal(expectedH, startup.Height);
        Assert.True(startup.Left >= 0 && startup.Top >= 0);
        Assert.True(startup.Left + startup.Width <= workW);
        Assert.True(startup.Top + startup.Height <= workH);
        Assert.Equal(Math.Round((workW - startup.Width) / 2.0), startup.Left);
        Assert.Equal(Math.Round((workH - startup.Height) / 2.0), startup.Top);

        WindowRect max = WindowBoundsCalculator.ComputeCompactMaximizeBounds(0, 0, workW, workH);
        Assert.True(max.Width <= Math.Floor(workW * 0.85));
        Assert.True(max.Height <= Math.Floor(workH * 0.85));
        Assert.True(max.Width < workW && max.Height < workH);
    }

    [Fact]
    public void AppSettings_ContainsZeroExternalApiOrCloudProperties()
    {
        string[] forbidden = ["ApiKey", "VirusTotal", "MalwareBazaar", "Ollama", "OpenAI", "Gemini", "Claude", "HuggingFace", "Firebase", "UploadConsent", "WebUrl"];
        var propNames = typeof(AppSettings).GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name).ToList();
        foreach (string token in forbidden)
            Assert.DoesNotContain(propNames, name => name.Contains(token, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RecoveryParser_OnlyCountsConfirmedWindowsRepairs()
    {
        Assert.Equal(0, SystemRecoveryService.ParseConfirmedRepairs("found corrupt files but was unable to fix", RecoveryOperationKind.SfcScanNow, 0));
        Assert.Equal(1, SystemRecoveryService.ParseConfirmedRepairs("Windows Resource Protection found corrupt files and successfully repaired them.", RecoveryOperationKind.SfcScanNow, 0));
        Assert.Equal(1, SystemRecoveryService.ParseConfirmedRepairs("The restore operation completed successfully.", RecoveryOperationKind.DismRestoreHealth, 0));
        Assert.Equal(0, SystemRecoveryService.ParseConfirmedRepairs("The restore operation completed successfully.", RecoveryOperationKind.DismRestoreHealth, 5));
    }

    [Fact]
    public void ReportExportService_CreatesValidCsvAndPdf14WithRedaction()
    {
        ReportExportService exp = new();
        ActivityLogEntry[] rows = [new("1", DateTimeOffset.UtcNow, ActivityCategory.Update, ActivitySeverity.Warning, "Check x-apikey=supersecret99", "Details ok")];
        string csv = Path.Combine(_root, "rep.csv");
        string pdf = Path.Combine(_root, "rep.pdf");

        exp.ExportActivityCsv(csv, rows);
        exp.ExportSecurityPdf(pdf, new(3, 1, 1, 0), [], rows);

        string csvText = File.ReadAllText(csv);
        Assert.DoesNotContain("supersecret99", csvText);
        Assert.Contains("[REDACTED]", csvText);

        byte[] pdfBytes = File.ReadAllBytes(pdf);
        Assert.StartsWith("%PDF-1.4", System.Text.Encoding.ASCII.GetString(pdfBytes));
        Assert.Contains("%%EOF", System.Text.Encoding.ASCII.GetString(pdfBytes));
    }

    [Fact]
    public void CleanerAndSystemGuard_EnforceSafetyBoundaries()
    {
        Assert.True(SafeCleanupValidator.IsForbiddenPersonalOrSystemPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "doc.pdf")));
        Assert.True(SafeCleanupValidator.IsForbiddenPersonalOrSystemPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "a.exe")));
        Assert.True(SafeCleanupValidator.IsForbiddenPersonalOrSystemPath(Path.Combine(Path.GetTempPath(), "Login Data")));
        ProtectedSystemGuard g = new();
        Assert.True(g.IsCriticalWindowsProcess("lsass.exe"));
        Assert.True(g.IsCriticalWindowsProcess("MsMpEng.exe"));
    }

    [Fact]
    public void OnnxAnalyzer_RejectsTamperedModel_AndReportsUnavailable()
    {
        using OnnxThreatAnalyzer a = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        Assert.False(a.GetModelStatus().IsModelLoaded);

        Directory.CreateDirectory(_storage.ModelsDirectory);
        File.WriteAllText(Path.Combine(_storage.ModelsDirectory, "bad.onnx"), "corrupt");
        File.WriteAllText(Path.Combine(_storage.ModelsDirectory, "model.manifest.json"), """{"modelName":"M","version":"1","modelFileName":"bad.onnx","expectedSha256":"0000000000000000000000000000000000000000000000000000000000000000","license":"MIT","featureCount":21}""");
        Assert.False(a.ReloadModel().IsModelLoaded);
        Assert.Contains("FAILED", a.GetModelStatus().StatusMessage);
    }

    [Theory]
    [InlineData(ScheduleFrequency.Every30Minutes, 30)]
    [InlineData(ScheduleFrequency.Every6Hours, 360)]
    [InlineData(ScheduleFrequency.EveryDay, 1440)]
    [InlineData(ScheduleFrequency.Weekly, 10080)]
    public void Scheduler_IntervalsMatch(ScheduleFrequency freq, int mins)
        => Assert.Equal(TimeSpan.FromMinutes(mins), ScheduleCalculator.GetInterval(new() { Frequency = freq }));

    [Fact]
    public void Scheduler_MonthlyIsCalendarAware()
    {
        DateTimeOffset jan31 = new(2026, 1, 31, 9, 0, 0, TimeSpan.Zero);
        ScheduledTaskItem t = new() { Frequency = ScheduleFrequency.Monthly, IsEnabled = true, LastRunUtc = jan31 };
        Assert.Equal(new DateTimeOffset(2026, 2, 28, 9, 0, 0, TimeSpan.Zero), ScheduleCalculator.CalculateNextRunUtc(t, jan31));

        DateTimeOffset leapJan31 = new(2024, 1, 31, 9, 0, 0, TimeSpan.Zero);
        t.LastRunUtc = leapJan31;
        Assert.Equal(new DateTimeOffset(2024, 2, 29, 9, 0, 0, TimeSpan.Zero), ScheduleCalculator.CalculateNextRunUtc(t, leapJan31));
    }

    [Fact]
    public async Task Settings_Dpapi_UpdaterIntegrity_AndIpcValidation_AllWork()
    {
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        DpapiCredentialVault vault = new(_storage);
        vault.SetSecret("k", "v-secret");
        Assert.Equal("v-secret", vault.GetSecret("k"));

        var badSettings = AppSettings.CreateDefaults();
        badSettings.WindowWidth = 200;
        badSettings.DefinitionUpdateIntervalHours = 0;
        await Assert.ThrowsAsync<ArgumentException>(() => settings.SaveAsync(badSettings));

        string badDb = Path.Combine(_root, "bad_db");
        Directory.CreateDirectory(badDb);
        File.WriteAllBytes(Path.Combine(badDb, "main.cvd"), new byte[600]);
        Assert.False(FreshClamUpdater.VerifyDatabaseIntegrity(badDb));

        SqliteActivityRepository act = new(db);
        SqliteScanHistoryRepository scans = new(db);
        SqliteScanCacheRepository cache = new(db);
        SqliteQuarantineRepository qRepo = new(db);
        ProtectedSystemGuard guard = new();
        FreshClamUpdater upd = new(_storage, act, NullLogger<FreshClamUpdater>.Instance);
        using OnnxThreatAnalyzer ai = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        ScanOrchestrator orch = new([new StaticSignatureEngine(_storage)], ai, settings, scans, cache, act, guard, upd, NullLogger<ScanOrchestrator>.Instance);
        QuarantineManager qm = new(_storage, qRepo, scans, act, vault, guard, NullLogger<QuarantineManager>.Instance);
        using RealtimeProtectionEngine rt = new(settings, orch, qm, new BehaviorMonitor(), act, guard, NullLogger<RealtimeProtectionEngine>.Instance);
        IpcCommandDispatcher disp = new(new ServiceRuntimeState(), rt, settings, orch, qm, upd, act, guard);

        Assert.True((await disp.HandleAsync(new() { Command = IpcCommandType.GetStatus }, CancellationToken.None)).Success);
        Assert.False((await disp.HandleAsync(new() { Command = IpcCommandType.QuarantineFile, TargetPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe"), BoolValue = true }, CancellationToken.None)).Success);
        Assert.False((await disp.HandleAsync(new() { Command = (IpcCommandType)999 }, CancellationToken.None)).Success);
    }

    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "AIShieldTotalSecurity.sln"))) return dir.FullName;
            dir = dir.Parent;
        }
        return Directory.GetCurrentDirectory();
    }

    [Fact]
    public async Task AntiHangChecks_QuickTargets_Optimization_Cleaner_AndBatchedYara()
    {
        var quickTargets = ScanTargetResolver.ResolveStagedTargets(ScanType.Quick);
        Assert.NotEmpty(quickTargets);
        Assert.All(quickTargets, t => Assert.True(t.Stage.Length > 0));
        var progTarget = quickTargets.FirstOrDefault(t => t.Stage == "User programs");
        if (progTarget is not null) { Assert.True(progTarget.MaxDepth <= 3); Assert.True(progTarget.MaxFiles <= 5000); }

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteStartupLedgerRepository startupLedger = new(db);
        SqliteActivityRepository act = new(db);
        AIShield.Optimization.WindowsOptimizationService opt = new(startupLedger, act);
        var swOpt = System.Diagnostics.Stopwatch.StartNew();
        var snap = await opt.CaptureResourcesAsync();
        swOpt.Stop();
        Assert.True(snap.TotalMemoryBytes > 0);
        Assert.True(swOpt.Elapsed.TotalSeconds < 5, $"CaptureResourcesAsync took too long: {swOpt.Elapsed}");

        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        SqliteCleanerHistoryRepository cleanHist = new(db);
        WindowsCleanerService cleaner = new(settings, cleanHist, act, NullLogger<WindowsCleanerService>.Instance);
        var analysis = await cleaner.AnalyzeAsync([CleanerCategoryKind.ThumbnailCache]);
        Assert.NotNull(analysis);

        // Verify batched YARA UTF-16LE (no BOM) --scan-list executes cleanly AND detects benign heuristic fixture
        string repoRoot = FindRepoRoot();
        string stagedYara = Path.Combine(repoRoot, "installer", "staged", "engines", "yara", "yara64.exe");
        string ruleFile = Path.Combine(repoRoot, "tools", "rules", "aishield_baseline.yar");
        if (File.Exists(stagedYara) && File.Exists(ruleFile))
        {
            string yRoot = Path.Combine(_root, "yara_batch");
            Directory.CreateDirectory(yRoot);
            List<string> files = [];
            for (int i = 0; i < 10; i++)
            {
                string f = Path.Combine(yRoot, $"c_{i}.txt");
                await File.WriteAllTextAsync(f, $"Clean note #{i}");
                files.Add(f);
            }
            string psProbe = Path.Combine(yRoot, "benign_ps_probe.txt");
            await File.WriteAllTextAsync(psProbe, "powershell -encodedcommand TEST_HARMLESS DownloadString Invoke-Expression");
            files.Add(psProbe);
            string listFile = Path.Combine(yRoot, "list.txt");
            await YaraEngine.WriteYaraScanListAsync(listFile, files);
            var yRes = await ProcessRunner.RunAsync(stagedYara, ["-f", "-N", "-w", "-p", "2", "-a", "20", "-k", "16384", "--scan-list", ruleFile, listFile], TimeSpan.FromSeconds(25));
            Assert.Equal(0, yRes.ExitCode);
            Assert.DoesNotContain("could not open", yRes.StandardError, StringComparison.OrdinalIgnoreCase);
            var parsed = YaraEngine.ParseYaraOutput(yRes.StandardOutput);
            Assert.Single(parsed);
            Assert.Equal("Heuristic_Encoded_PowerShell_Download", parsed[0].RuleName);
        }
    }

    [Fact]
    public async Task SqliteDatabase_Health_ReadOnlyDetection_Backup_AndConcurrency()
    {
        Assert.EndsWith(Path.Combine("AIShield", "Database", "security.db"), AIShield.Core.Security.AIShieldPaths.DatabasePath);
        Assert.EndsWith(Path.Combine("AIShield", "Database", "user.db"), AIShield.Core.Security.AIShieldPaths.UserDatabasePath);
        Assert.Equal(AIShield.Core.Security.AIShieldPaths.UserDataRoot, AIShield.Core.Security.AIShieldPaths.ResolveWritableDataRoot());

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        DatabaseHealthResult health = await db.CheckHealthAsync();
        Assert.Equal(DatabaseHealthState.Healthy, health.State);
        Assert.True(health.CanWrite);
        Assert.Equal(SqliteDatabase.CurrentSchemaVersion, health.SchemaVersion);

        // Concurrent transactional writes across 10 parallel tasks must all succeed cleanly
        SqliteActivityRepository act = new(db);
        await Task.WhenAll(Enumerable.Range(0, 10).Select(i =>
            act.AddAsync(new($"c_{i}", DateTimeOffset.UtcNow, ActivityCategory.System, ActivitySeverity.Info, $"Concurrent {i}", "ok"))));
        Assert.True((await act.GetRecentAsync(50)).Count >= 10);

        // Backup via VACUUM INTO produces a valid standalone SQLite DB
        string backup = Path.Combine(_root, "backup_security.db");
        var bRes = await db.BackupDatabaseAsync(backup);
        Assert.True(bRes.Success, bRes.Message);
        Assert.True(File.Exists(backup));

        // Read-only attribute test: must report ReadOnlyOrPermissionDenied, NEVER Corrupt, and never delete the file!
        string roRoot = Path.Combine(_root, "ro_case");
        AIShieldStorageOptions roOpts = new() { DataRoot = roRoot, IsServiceOwned = false };
        SqliteDatabase roDb = new(roOpts, NullLogger<SqliteDatabase>.Instance);
        Assert.Equal(DatabaseHealthState.Healthy, (await roDb.CheckHealthAsync()).State);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        File.SetAttributes(roOpts.DatabasePath, FileAttributes.ReadOnly);
        try
        {
            DatabaseHealthResult roHealth = await roDb.CheckHealthAsync();
            Assert.Equal(DatabaseHealthState.ReadOnlyOrPermissionDenied, roHealth.State);
            Assert.False(roHealth.CanWrite);
            Assert.True(File.Exists(roOpts.DatabasePath));
        }
        finally
        {
            if (File.Exists(roOpts.DatabasePath)) File.SetAttributes(roOpts.DatabasePath, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task ParentalControl_Pbkdf2Hashing_Lockout_AndPolicyProtection_Work()
    {
        var (h1, s1) = AIShield.Core.Security.ParentalPinHasher.HashPin("2468");
        var (h2, s2) = AIShield.Core.Security.ParentalPinHasher.HashPin("2468");
        Assert.NotEqual(s1, s2);
        Assert.True(AIShield.Core.Security.ParentalPinHasher.VerifyPin("2468", h1, s1));
        Assert.False(AIShield.Core.Security.ParentalPinHasher.VerifyPin("9999", h1, s1));

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        ParentalControlService pc = new(db, new SqliteActivityRepository(db));
        Assert.True((await pc.SetPinAsync("1357")).Success);

        // Saving policy without valid PIN must be refused
        var blockedSave = await pc.SavePolicyAsync(new ParentalPolicy { Enabled = true, BlockedDomains = ["bad.example"] }, "0000");
        Assert.False(blockedSave.Success);

        // Valid PIN saves policy cleanly
        var okSave = await pc.SavePolicyAsync(new ParentalPolicy { Enabled = true, BlockedDomains = ["bad.example"], DailyLimitMinutes = 90 }, "1357");
        Assert.True(okSave.Success);
        Assert.Equal(90, (await pc.GetPolicyAsync()).DailyLimitMinutes);

        // 5 consecutive bad attempts lock out PIN
        ParentalPinResult last = new(true, false, 5, "");
        for (int i = 0; i < 5; i++) last = await pc.VerifyPinAsync("wrong");
        Assert.False(last.Success);
        Assert.True(last.IsLockedOut);
        Assert.True((await pc.VerifyPinAsync("1357")).IsLockedOut);
    }

    [Fact]
    public async Task IpcSetupCommands_AndHealthCheckService_WorkAccurately()
    {
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        SqliteActivityRepository act = new(db);
        SqliteScanHistoryRepository scans = new(db);
        SqliteScanCacheRepository cache = new(db);
        SqliteQuarantineRepository qRepo = new(db);
        DpapiCredentialVault vault = new(_storage);
        ProtectedSystemGuard guard = new();
        FreshClamUpdater upd = new(_storage, act, NullLogger<FreshClamUpdater>.Instance);
        using OnnxThreatAnalyzer ai = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        ScanOrchestrator orch = new([new StaticSignatureEngine(_storage)], ai, settings, scans, cache, act, guard, upd, NullLogger<ScanOrchestrator>.Instance);
        QuarantineManager qm = new(_storage, qRepo, scans, act, vault, guard, NullLogger<QuarantineManager>.Instance);
        using RealtimeProtectionEngine rt = new(settings, orch, qm, new BehaviorMonitor(), act, guard, NullLogger<RealtimeProtectionEngine>.Instance);
        ParentalControlService pc = new(db, act);
        IpcCommandDispatcher disp = new(new ServiceRuntimeState(), rt, settings, orch, qm, upd, act, guard, db, pc);

        var dbResp = await disp.HandleAsync(new() { Command = IpcCommandType.GetDatabaseHealth }, CancellationToken.None);
        Assert.True(dbResp.Success);
        Assert.Contains("Healthy", dbResp.JsonPayload);

        AppSettings draft = AppSettings.CreateDefaults();
        draft.UsbProtectionMode = UsbProtectionMode.AskBeforeScanning;
        var setupResp = await disp.HandleAsync(new()
        {
            Command = IpcCommandType.CompleteSetup,
            JsonPayload = System.Text.Json.JsonSerializer.Serialize(draft, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))
        }, CancellationToken.None);
        Assert.True(setupResp.Success, setupResp.Message);
        AppSettings verified = await settings.LoadAsync();
        Assert.True(verified.FirstRunCompleted);
        Assert.Equal(UsbProtectionMode.AskBeforeScanning, verified.UsbProtectionMode);

        WindowsAdvancedSecurityService adv = new(act);
        var priv = await adv.CheckWindowsPrivacyAsync();
        Assert.Contains(priv, p => p.Status.Contains("Disabled (0 APIs)"));
    }

    [Fact]
    public void ParentalEnforcement_HostsBlocklist_ScheduleHours_AndExtensionManifest_Work()
    {
        string baseHosts = "127.0.0.1 localhost\r\n# unrelated entry\r\n";
        ParentalPolicy pol = new()
        {
            Enabled = true,
            BlockedDomains = ["bad.example", "allowed.example"],
            AllowedDomains = ["allowed.example"],
            WeekdayAllowedStart = "15:00",
            WeekdayAllowedEnd = "20:00",
            WeekendAllowedStart = "09:00",
            WeekendAllowedEnd = "21:00"
        };

        string updated = ParentalEnforcementWorker.BuildUpdatedHostsContent(baseHosts, pol);
        Assert.Contains("127.0.0.1 localhost", updated);
        Assert.Contains("# unrelated entry", updated);
        Assert.Contains("0.0.0.0 bad.example", updated);
        Assert.Contains("0.0.0.0 www.bad.example", updated);
        Assert.DoesNotContain("allowed.example", updated);

        pol.Enabled = false;
        string cleaned = ParentalEnforcementWorker.BuildUpdatedHostsContent(updated, pol);
        Assert.DoesNotContain("AISHIELD PARENTAL BLOCKLIST", cleaned);
        Assert.Contains("127.0.0.1 localhost", cleaned);

        // Monday 16:00 allowed, Monday 22:00 blocked, Saturday 10:00 allowed
        Assert.True(ParentalEnforcementWorker.IsWithinAllowedHours(pol, new DateTime(2026, 12, 28, 16, 0, 0)));
        Assert.False(ParentalEnforcementWorker.IsWithinAllowedHours(pol, new DateTime(2026, 12, 28, 22, 0, 0)));
        Assert.True(ParentalEnforcementWorker.IsWithinAllowedHours(pol, new DateTime(2026, 12, 26, 10, 0, 0)));

        string extManifest = Path.Combine(FindRepoRoot(), "browser-extension", "manifest.json");
        Assert.True(File.Exists(extManifest));
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(extManifest));
        Assert.Equal(3, doc.RootElement.GetProperty("manifest_version").GetInt32());
    }

    [Fact]
    public async Task AdBlocker_FilterParser_HostsRestore_Counters_AndAntiPhishing_Work()
    {
        string sampleList = """
            ! EasyList comment
            # hosts comment
            @@||trusted.example^
            example.com##.ad-slot
            ||ads.example.com^$third-party
            0.0.0.0 tracker.example.org
            127.0.0.1 localhost
            127.0.0.1 banner.example.net
            """;
        var parsed = AdBlockerService.ParseFilterDomains(sampleList);
        Assert.Contains("ads.example.com", parsed);
        Assert.Contains("tracker.example.org", parsed);
        Assert.Contains("banner.example.net", parsed);
        Assert.DoesNotContain("localhost", parsed);
        Assert.DoesNotContain("trusted.example", parsed);

        string origHosts = "127.0.0.1 localhost\r\n# keep me\r\n";
        string applied = AdBlockerService.BuildUpdatedHostsContent(origHosts, ["ads.example.com", "allow.example.com"], ["allow.example.com"]);
        Assert.Contains(AdBlockerService.HostsBeginMarker, applied);
        Assert.Contains("0.0.0.0 ads.example.com", applied);
        Assert.DoesNotContain("allow.example.com", applied);
        string restored = AdBlockerService.BuildUpdatedHostsContent(applied, [], []);
        Assert.DoesNotContain("AISHIELD ADBLOCK", restored);
        Assert.Contains("# keep me", restored);

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        AdBlockerService ab = new(db, _storage, new SqliteActivityRepository(db), NullLogger<AdBlockerService>.Instance);
        Assert.True((await ab.SavePolicyAsync(new AdBlockPolicy { AdBlockingEnabled = true, TrackerBlockingEnabled = true, CustomBlockedDomains = ["custom-ad.example"] })).Success);
        await ab.RecordBlockEventAsync("ads.example.com", "Advertisement", "Extension", "Blocked");
        await ab.RecordBlockEventAsync("trk.example.com", "Advertising Tracker", "Extension", "Blocked");
        await ab.RecordBlockEventAsync("phish.example.com", "Phishing", "Extension", "Redirected");
        var snap = await ab.GetDashboardSnapshotAsync();
        Assert.Equal(1, snap.AdsBlockedCount);
        Assert.Equal(1, snap.TrackersBlockedCount);
        Assert.Equal(1, snap.MaliciousBlockedCount);
        Assert.Equal(SqliteDatabase.CurrentSchemaVersion, 4);

        // Anti-phishing heuristics distinguish lures from clean URLs
        var lureFlags = OfflineWebProtectionService.EvaluateLocalPhishingHeuristics(new Uri("http://fake-bank.xyz/upi-kyc-techsupport"));
        Assert.True(lureFlags.Count >= 2);
        Assert.Empty(OfflineWebProtectionService.EvaluateLocalPhishingHeuristics(new Uri("https://docs.microsoft.com/en-us/")));
    }

    [Fact]
    public async Task Cleaner_ActualDeleteReclaimedBytes_StorageDuplicates_AndAboutBranding_Work()
    {
        // Controlled real deletion test inside %TEMP% (safe, aged >48h)
        string probeDir = Path.Combine(Path.GetTempPath(), $"AIShieldCleanProbe_{Guid.NewGuid():N}");
        Directory.CreateDirectory(probeDir);
        long expectedBytes = 0;
        try
        {
            for (int i = 0; i < 3; i++)
            {
                string f = Path.Combine(probeDir, $"tmp_{i}.tmp");
                byte[] payload = new byte[4096];
                Array.Fill(payload, (byte)(0x41 + i));
                await File.WriteAllBytesAsync(f, payload);
                File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddDays(-3));
                expectedBytes += payload.Length;
            }

            SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
            WindowsCleanerService cleaner = new(new SqliteSettingsStore(db, NullLogger<SqliteSettingsStore>.Instance), new SqliteCleanerHistoryRepository(db), new SqliteActivityRepository(db), NullLogger<WindowsCleanerService>.Instance);
            var analysis = await cleaner.AnalyzeAsync([CleanerCategoryKind.UserTemp]);
            var ours = analysis.Candidates.Where(c => c.FullPath.StartsWith(probeDir, StringComparison.OrdinalIgnoreCase)).ToList();
            Assert.Equal(3, ours.Count);
            CleanerAnalysisResult scoped = new() { Categories = analysis.Categories, Candidates = ours };
            var cleanRes = await cleaner.CleanAsync(scoped, [CleanerCategoryKind.UserTemp], recycleBinConfirmed: false, initiatedBy: "UnitTest");
            Assert.Equal(3, cleanRes.FilesDeleted);
            Assert.Equal(expectedBytes, cleanRes.BytesReclaimed);
            Assert.Empty(Directory.GetFiles(probeDir));
        }
        finally { try { if (Directory.Exists(probeDir)) Directory.Delete(probeDir, true); } catch { } }

        // Storage duplicate finder must detect identical SHA-256 files and NEVER auto-delete them
        string dupDir = Path.Combine(_root, "dups");
        Directory.CreateDirectory(dupDir);
        byte[] same = new byte[4096];
        Array.Fill(same, (byte)0x55);
        byte[] diff = new byte[4096];
        Array.Fill(diff, (byte)0x66);
        await File.WriteAllBytesAsync(Path.Combine(dupDir, "a.bin"), same);
        await File.WriteAllBytesAsync(Path.Combine(dupDir, "b.bin"), same);
        await File.WriteAllBytesAsync(Path.Combine(dupDir, "c.bin"), diff);

        AIShield.Optimization.StorageAnalyzerService sa = new();
        var rep = await sa.AnalyzeDriveAsync(dupDir, findDuplicates: true);
        Assert.Single(rep.Duplicates);
        Assert.Equal(4096, rep.Duplicates[0].ReclaimableBytes);
        Assert.Equal(3, Directory.GetFiles(dupDir).Length); // zero auto-deletion

        // Version & About branding verification (and ensure zero admin URL leakage)
        Assert.Equal("1.4.1", AIShield.Core.Security.AIShieldPaths.CurrentVersion);
        string settingsXaml = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "AIShield.UI", "Views", "SettingsView.xaml"));
        string mainXaml = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "AIShield.UI", "MainWindow.xaml"));
        Assert.Contains("Ravi Patidar", settingsXaml);
        Assert.Contains("Made in India", settingsXaml);
        Assert.Contains("Made For India", settingsXaml);
        Assert.Contains("Run Protection Self-Test", settingsXaml);
        Assert.Contains("+91 6353017537", settingsXaml);
        Assert.DoesNotContain("/admin", settingsXaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/admin", mainXaml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CriticalDetectionFixes_EicarSpec_StorageFallback_ShellFolders_AndClaMpModel_Work()
    {
        // 1. EICAR spec detector (exact 68 B, CRLF 70 B, space-padded 128 B; rejects 129 B & non-whitespace trailing data)
        byte[] eicar68 = System.Text.Encoding.ASCII.GetBytes(AIShield.Core.Security.PathGuard.BuildStandardEicarTestString());
        Assert.True(AIShield.Core.Security.EicarDetector.IsOfficialEicarContent(eicar68, out bool ws68));
        Assert.False(ws68);
        byte[] eicar70 = [.. eicar68, (byte)'\r', (byte)'\n'];
        Assert.True(AIShield.Core.Security.EicarDetector.IsOfficialEicarContent(eicar70, out bool ws70));
        Assert.True(ws70);
        byte[] eicar128 = [.. eicar68, .. Enumerable.Repeat((byte)' ', 60)];
        Assert.True(AIShield.Core.Security.EicarDetector.IsOfficialEicarContent(eicar128, out _));
        byte[] eicar129 = [.. eicar68, .. Enumerable.Repeat((byte)' ', 61)];
        Assert.False(AIShield.Core.Security.EicarDetector.IsOfficialEicarContent(eicar129, out _));
        byte[] eicarGarbage = [.. eicar68, (byte)'X'];
        Assert.False(AIShield.Core.Security.EicarDetector.IsOfficialEicarContent(eicarGarbage, out _));

        // 2. EffectiveDefinitionsReadDirectory falls back to local .cvd folder when SharedReadRoot\Definitions has no CVDs
        string sharedRoot = Path.Combine(_root, "shared_empty");
        Directory.CreateDirectory(Path.Combine(sharedRoot, "Definitions"));
        File.WriteAllText(Path.Combine(sharedRoot, "Definitions", "parental_browser_rules.json"), "{}");
        Directory.CreateDirectory(_storage.DefinitionsDirectory);
        File.WriteAllBytes(Path.Combine(_storage.DefinitionsDirectory, "main.cvd"), new byte[600]);
        AIShieldStorageOptions splitOpts = new() { DataRoot = _root, SharedReadRoot = sharedRoot };
        Assert.Equal(_storage.DefinitionsDirectory, splitOpts.EffectiveDefinitionsReadDirectory);
        File.WriteAllBytes(Path.Combine(sharedRoot, "Definitions", "main.cvd"), new byte[600]);
        Assert.Equal(Path.Combine(sharedRoot, "Definitions"), splitOpts.EffectiveDefinitionsReadDirectory);

        // 3. UserShellFoldersResolver resolves real folders (never empty for Temp)
        Assert.NotEmpty(AIShield.Core.Security.UserShellFoldersResolver.ResolveTempFolders());
        Assert.NotEmpty(AIShield.Core.Security.UserShellFoldersResolver.ResolveStartupFolders());

        // 4. Bundled ClaMP ML.NET model loads with SHA-256 verification and classifies benign System32 cmd.exe cleanly
        string repoModels = Path.Combine(FindRepoRoot(), "models");
        string modelCopyDir = Path.Combine(_root, "Models");
        Directory.CreateDirectory(modelCopyDir);
        foreach (string mf in Directory.GetFiles(repoModels))
            File.Copy(mf, Path.Combine(modelCopyDir, Path.GetFileName(mf)), true);
        using OnnxThreatAnalyzer ai = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        var aiStatus = ai.GetModelStatus();
        Assert.True(aiStatus.IsModelLoaded, aiStatus.StatusMessage);
        Assert.Contains("ClaMP", aiStatus.ModelName);
        string cmdExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
        if (File.Exists(cmdExe))
        {
            var res = await ai.AnalyzeFileAsync(cmdExe);
            Assert.Equal(DetectionEngine.AiOnnxModel, res.EngineUsed);
            Assert.Equal(ThreatVerdict.NoThreatDetected, res.Verdict);
        }

        // 5. Missing single-file target must report ScanStatus.Failed (never fake clean!)
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        SqliteScanHistoryRepository scans = new(db);
        SqliteScanCacheRepository cache = new(db);
        SqliteActivityRepository acts = new(db);
        ProtectedSystemGuard guard = new();
        FreshClamUpdater upd = new(_storage, acts, NullLogger<FreshClamUpdater>.Instance);
        ScanOrchestrator orch = new([new StaticSignatureEngine(_storage)], ai, settings, scans, cache, acts, guard, upd, NullLogger<ScanOrchestrator>.Instance);
        string missing = Path.Combine(_root, "removed_by_defender.com");
        var missingReport = await orch.RunScanAsync(new(ScanType.SingleFile, [missing]));
        Assert.Equal(ScanStatus.Failed, missingReport.Status);
    }

    public void Dispose() { try { if (Directory.Exists(_root)) Directory.Delete(_root, true); } catch { } }
}
