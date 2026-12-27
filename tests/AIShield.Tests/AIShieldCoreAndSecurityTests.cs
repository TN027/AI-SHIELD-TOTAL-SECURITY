using System.Security.Cryptography;
using System.Text;
using AIShield.AI;
using AIShield.Core;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using AIShield.Quarantine;
using AIShield.Security;
using AIShield.Updates;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AIShield.Tests;

public sealed class AIShieldCoreAndSecurityTests : IDisposable
{
    private const string SyntheticPayload = "AISHIELD-BENIGN-SYNTHETIC-TEST-SIGNATURE-PAYLOAD-v1";
    private readonly string _root;
    private readonly AIShieldStorageOptions _storage;

    public AIShieldCoreAndSecurityTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"AIShieldTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        _storage = new() { DataRoot = _root, UseMachineDpapiScope = false };
    }

    [Fact]
    public void PathGuard_BlocksTraversalAndMatchesExactEicarHashInMemory()
    {
        string b = Path.Combine(Path.GetTempPath(), "AIShieldBase");
        Assert.False(PathGuard.IsSubPathOf(Path.Combine(b, "..", "AIShieldBase2", "x.txt"), b));
        Assert.True(PathGuard.IsSubPathOf(Path.Combine(b, "sub", "x.txt"), b));

        byte[] eicar = Encoding.ASCII.GetBytes(PathGuard.BuildStandardEicarTestString());
        Assert.Equal(68, eicar.Length);
        Assert.Equal(StaticSignatureEngine.EicarSha256, Convert.ToHexStringLower(SHA256.HashData(eicar)));
    }

    [Fact]
    public void RedactSensitiveText_ScrubsTokensAndHeaders()
    {
        string raw = "Failed calling endpoint with x-apikey=abcd123456 and Bearer secretToken99";
        string clean = PathGuard.RedactSensitiveText(raw);
        Assert.DoesNotContain("abcd123456", clean);
        Assert.DoesNotContain("secretToken99", clean);
        Assert.Contains("[REDACTED]", clean);
    }

    [Fact]
    public void Parsers_HandleClamAvAndYaraOutputs()
    {
        var clam = ClamAvEngine.ParseClamScanOutput("C:\\a.txt: OK\nC:\\bad.exe: Win.Trojan.Test-1 FOUND");
        Assert.Single(clam);
        Assert.Equal("Win.Trojan.Test-1", clam[0].Signature);

        var yara = YaraEngine.ParseYaraOutput("AIShield_EICAR_Test_File C:\\eicar.txt");
        Assert.Single(yara);
        Assert.Equal("AIShield_EICAR_Test_File", yara[0].RuleName);
    }

    [Fact]
    public async Task ScanAndQuarantine_EncryptsAsq_RefusesOverwrite_AndProtectsSystemFiles()
    {
        string sha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(SyntheticPayload)));
        Directory.CreateDirectory(_storage.DefinitionsDirectory);
        await File.WriteAllTextAsync(Path.Combine(_storage.DefinitionsDirectory, "local_hashes.sha256"), $"{sha} AIShield.Synthetic.Test\n");

        string dir = Path.Combine(_root, "targets");
        Directory.CreateDirectory(dir);
        string flagged = Path.Combine(dir, "sample.txt");
        string clean = Path.Combine(dir, "clean.txt");
        await File.WriteAllTextAsync(flagged, SyntheticPayload);
        await File.WriteAllTextAsync(clean, "Completely clean user note.");

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        SqliteScanHistoryRepository scans = new(db);
        SqliteScanCacheRepository cache = new(db);
        SqliteActivityRepository acts = new(db);
        SqliteQuarantineRepository qRepo = new(db);
        DpapiCredentialVault vault = new(_storage);
        ProtectedSystemGuard guard = new();
        FreshClamUpdater updater = new(_storage, acts, NullLogger<FreshClamUpdater>.Instance);
        using OnnxThreatAnalyzer ai = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        ScanOrchestrator orch = new([new StaticSignatureEngine(_storage)], ai, settings, scans, cache, acts, guard, updater, NullLogger<ScanOrchestrator>.Instance);
        QuarantineManager qm = new(_storage, qRepo, scans, acts, vault, guard, NullLogger<QuarantineManager>.Instance);

        ScanReport rep = await orch.RunScanAsync(new(ScanType.CustomFolder, [dir]));
        Assert.Equal(ScanStatus.CompletedWithThreats, rep.Status);
        Assert.Equal(2, rep.FilesScanned);
        Assert.Equal(1, rep.ThreatsDetected);

        var sysRefusal = await qm.QuarantineFileAsync(new() { FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "notepad.exe") });
        Assert.False(sysRefusal.Succeeded);

        var qr = await qm.QuarantineFileAsync(rep.Findings[0]);
        Assert.True(qr.Succeeded, qr.Message);
        Assert.EndsWith(".asq", qr.Entry!.VaultFileName);
        Assert.Equal(SyntheticPayload.Length, qr.Entry.FileSizeBytes);
        byte[] encrypted = await File.ReadAllBytesAsync(Path.Combine(_storage.QuarantineDirectory, qr.Entry.VaultFileName));
        Assert.DoesNotContain("SYNTHETIC-TEST-SIGNATURE", Encoding.UTF8.GetString(encrypted));

        await File.WriteAllTextAsync(flagged, "do not overwrite");
        Assert.False((await qm.RestoreAsync(qr.Entry.Id, true, false, orch.ScanSingleFileInternalAsync)).Succeeded);
        File.Delete(flagged);
        Assert.True((await qm.RestoreAsync(qr.Entry.Id, true, false, orch.ScanSingleFileInternalAsync)).Succeeded);
        Assert.Equal(SyntheticPayload, await File.ReadAllTextAsync(flagged));
    }

    [Fact]
    public async Task SmartIncrementalScan_UsesPersistentCache_AndInvalidatesOnChange()
    {
        string dir = Path.Combine(_root, "inc_targets");
        Directory.CreateDirectory(dir);
        for (int i = 0; i < 5; i++)
            await File.WriteAllTextAsync(Path.Combine(dir, $"clean_{i}.txt"), $"Benign content #{i}");

        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        SqliteSettingsStore settings = new(db, NullLogger<SqliteSettingsStore>.Instance);
        SqliteScanHistoryRepository scans = new(db);
        SqliteScanCacheRepository cache = new(db);
        SqliteActivityRepository acts = new(db);
        ProtectedSystemGuard guard = new();
        FreshClamUpdater updater = new(_storage, acts, NullLogger<FreshClamUpdater>.Instance);
        using OnnxThreatAnalyzer ai = new(_storage, NullLogger<OnnxThreatAnalyzer>.Instance);
        ScanOrchestrator orch = new([new StaticSignatureEngine(_storage)], ai, settings, scans, cache, acts, guard, updater, NullLogger<ScanOrchestrator>.Instance);

        ScanReport run1 = await orch.RunScanAsync(new(ScanType.SmartIncremental, [dir]));
        Assert.Equal(ScanStatus.Completed, run1.Status);
        Assert.Equal(5, run1.FilesScanned);
        Assert.Equal(0, run1.CacheHits);

        ScanReport run2 = await orch.RunScanAsync(new(ScanType.SmartIncremental, [dir]));
        Assert.Equal(ScanStatus.Completed, run2.Status);
        Assert.Equal(0, run2.FilesScanned);
        Assert.Equal(5, run2.CacheHits);

        // Modifying a file invalidates only that entry
        string modified = Path.Combine(dir, "clean_2.txt");
        await Task.Delay(25);
        await File.WriteAllTextAsync(modified, "Updated clean content #2 with new length");
        ScanReport run3 = await orch.RunScanAsync(new(ScanType.SmartIncremental, [dir]));
        Assert.Equal(1, run3.FilesScanned);
        Assert.Equal(4, run3.CacheHits);

        // Clearing cache forces full rescan
        await cache.ClearAsync();
        ScanReport run4 = await orch.RunScanAsync(new(ScanType.SmartIncremental, [dir]));
        Assert.Equal(5, run4.FilesScanned);
        Assert.Equal(0, run4.CacheHits);
    }

    public void Dispose() { try { if (Directory.Exists(_root)) Directory.Delete(_root, true); } catch { } }
}
