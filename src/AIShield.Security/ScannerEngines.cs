using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.Logging;

namespace AIShield.Security;

public sealed partial class ClamAvEngine : IBatchScannerEngine
{
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<ClamAvEngine> _logger;
    public ClamAvEngine(AIShieldStorageOptions storage, ILogger<ClamAvEngine> logger) { _storage = storage; _logger = logger; }

    public DetectionEngine Engine => DetectionEngine.ClamAV;
    public string Name => "ClamAV";

    public string? FindExecutablePath()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string candidate = AIShieldPaths.GetExecutableCandidate(
            Path.Combine(AIShieldPaths.BundledClamAvDirectory, "clamscan.exe"),
            Path.Combine(pf, "ClamAV", "clamscan.exe"),
            Path.Combine(_storage.DataRoot, "engines", "clamav", "clamscan.exe"));
        return string.IsNullOrEmpty(candidate) ? null : candidate;
    }

    public bool HasDatabaseFiles() => Directory.Exists(_storage.EffectiveDefinitionsReadDirectory) &&
        (Directory.EnumerateFiles(_storage.EffectiveDefinitionsReadDirectory, "*.cvd").Any() ||
         Directory.EnumerateFiles(_storage.EffectiveDefinitionsReadDirectory, "*.cld").Any());

    public EngineHealthStatus GetHealthStatus()
    {
        string? exe = FindExecutablePath();
        if (exe is null) return new(Engine, Name, false, "Not installed", "clamscan.exe not found.");
        string ver = TryVersion(exe);
        return HasDatabaseFiles()
            ? new(Engine, Name, true, ver, $"Ready with signatures at {_storage.EffectiveDefinitionsReadDirectory}.", exe)
            : new(Engine, Name, false, ver, "clamscan.exe found, awaiting .cvd/.cld database download via Update.", exe);
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        var map = await ScanBatchAsync([filePath], settings, cancellationToken);
        return map.TryGetValue(filePath, out ScanFinding? f) ? f : null;
    }

    /// <summary>
    /// Scans a batch of files in ONE clamscan invocation via --file-list so the virus
    /// database is loaded once per batch instead of once per file.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, ScanFinding>> ScanBatchAsync(IReadOnlyList<string> filePaths, AppSettings settings, CancellationToken cancellationToken = default)
    {
        Dictionary<string, ScanFinding> results = new(StringComparer.OrdinalIgnoreCase);
        string? exe = FindExecutablePath();
        if (exe is null || !HasDatabaseFiles() || filePaths.Count == 0) return results;

        long maxFileMb = Math.Max(1, settings.MaxFileSizeBytes / (1024 * 1024));
        long maxScanMb = Math.Max(maxFileMb, settings.MaxScanSizeBytes / (1024 * 1024));
        string listFile = Path.Combine(Path.GetTempPath(), $"aishield_clam_{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(listFile, filePaths, cancellationToken);
            List<string> args = [
                "--no-summary", "--infected", $"--database={_storage.EffectiveDefinitionsReadDirectory}",
                $"--max-filesize={maxFileMb}M", $"--max-scansize={maxScanMb}M",
                $"--max-recursion={Math.Clamp(settings.MaxArchiveDepth, 1, 16)}",
                settings.ScanArchives ? "--scan-archive=yes" : "--scan-archive=no",
                $"--file-list={listFile}"
            ];
            TimeSpan timeout = TimeSpan.FromSeconds(Math.Clamp(filePaths.Count + 45, 45, 300));
            ProcessExecutionResult res = await ProcessRunner.RunAsync(exe, args, timeout, cancellationToken: cancellationToken);
            if (!res.TimedOut && res.ExitCode == 1)
            {
                foreach (var (path, sig) in ParseClamScanOutput(res.StandardOutput))
                {
                    results[path] = new ScanFinding
                    {
                        FilePath = path, FileName = Path.GetFileName(path), Verdict = ThreatVerdict.ConfirmedThreat,
                        PrimaryEngine = DetectionEngine.ClamAV, ReportingEngines = [DetectionEngine.ClamAV],
                        ThreatName = sig, Confidence = 0.97,
                        RecommendedAction = "Quarantine this file or verify with Microsoft Defender.",
                        Reasons = [$"ClamAV signature match: {sig}"]
                    };
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { _logger.LogWarning(ex, "ClamAV batch scan failed."); }
        finally { if (File.Exists(listFile)) try { File.Delete(listFile); } catch { } }
        return results;
    }

    public static IReadOnlyList<(string Path, string Signature)> ParseClamScanOutput(string output)
    {
        List<(string, string)> list = [];
        if (string.IsNullOrWhiteSpace(output)) return list;
        foreach (string line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            Match m = ClamFoundRegex().Match(line.Trim());
            if (m.Success) list.Add((m.Groups["path"].Value.Trim(), m.Groups["sig"].Value.Trim()));
        }
        return list;
    }

    private static string TryVersion(string path)
    {
        try { return System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileVersion ?? "Installed"; }
        catch { return "Installed"; }
    }

    [GeneratedRegex(@"^(?<path>.+):\s+(?<sig>\S.+?)\s+FOUND$")]
    private static partial Regex ClamFoundRegex();
}

/// <summary>
/// Batched YARA rule engine using --scan-list so hundreds of files are scanned
/// in a single yara64.exe process instead of spawning one process per file.
/// </summary>
public sealed partial class YaraEngine : IBatchScannerEngine
{
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<YaraEngine> _logger;
    public YaraEngine(AIShieldStorageOptions storage, ILogger<YaraEngine> logger) { _storage = storage; _logger = logger; }

    public DetectionEngine Engine => DetectionEngine.Yara;
    public string Name => "YARA Rules";

    public string? FindExecutablePath()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string candidate = AIShieldPaths.GetExecutableCandidate(
            Path.Combine(AIShieldPaths.BundledYaraDirectory, "yara64.exe"),
            Path.Combine(pf, "YARA", "yara64.exe"),
            Path.Combine(_storage.DataRoot, "engines", "yara", "yara64.exe"));
        return string.IsNullOrEmpty(candidate) ? null : candidate;
    }

    public IReadOnlyList<string> GetRuleFiles()
    {
        List<string> files = [];
        foreach (string d in new[] { _storage.EffectiveRulesReadDirectory, _storage.RulesDirectory, AIShieldPaths.BundledRulesDirectory })
        {
            if (!Directory.Exists(d)) continue;
            try
            {
                files.AddRange(Directory.EnumerateFiles(d, "*.yar"));
                files.AddRange(Directory.EnumerateFiles(d, "*.yara"));
            }
            catch { }
        }
        return files.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public EngineHealthStatus GetHealthStatus()
    {
        string? exe = FindExecutablePath();
        if (exe is null) return new(Engine, Name, false, "Not installed", "yara64.exe not found.");
        int count = GetRuleFiles().Count;
        return count > 0
            ? new(Engine, Name, true, $"{count} rule file(s)", $"YARA active with {count} validated rule file(s).", exe)
            : new(Engine, Name, false, "No rules", "yara64.exe installed; no .yar/.yara rule files found.", exe);
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        var map = await ScanBatchAsync([filePath], settings, cancellationToken);
        return map.TryGetValue(filePath, out ScanFinding? f) ? f : null;
    }

    public async Task<IReadOnlyDictionary<string, ScanFinding>> ScanBatchAsync(IReadOnlyList<string> filePaths, AppSettings settings, CancellationToken cancellationToken = default)
    {
        Dictionary<string, ScanFinding> results = new(StringComparer.OrdinalIgnoreCase);
        string? exe = FindExecutablePath();
        var rules = GetRuleFiles();
        if (exe is null || rules.Count == 0 || filePaths.Count == 0) return results;

        int perBatchTimeout = Math.Clamp(settings.PerFileTimeoutSeconds * 2 + 15, 25, 180);
        int threads = settings.GamingModeEnabled || settings.BatterySaverModeEnabled ? 1 : Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
        long maxSkip = Math.Clamp(settings.MaxFileSizeBytes, 1024L * 1024, 512L * 1024 * 1024);
        string listFile = Path.Combine(Path.GetTempPath(), $"aishield_yara_{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(listFile, filePaths, cancellationToken);
            foreach (string rule in rules)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    List<string> args = [
                        "-f", "-N", "-w",
                        "-p", threads.ToString(),
                        "-z", maxSkip.ToString(),
                        "-a", perBatchTimeout.ToString(),
                        "-k", "16384",
                        "--scan-list",
                        rule, listFile
                    ];
                    var res = await ProcessRunner.RunAsync(exe, args, TimeSpan.FromSeconds(perBatchTimeout + 10), cancellationToken: cancellationToken);
                    var matches = ParseYaraOutput(res.StandardOutput);
                    foreach (var grp in matches.GroupBy(m => m.MatchedPath, StringComparer.OrdinalIgnoreCase))
                    {
                        string names = string.Join(", ", grp.Select(m => m.RuleName).Distinct());
                        bool confirmed = grp.Any(m => m.RuleName.Contains("EICAR", StringComparison.OrdinalIgnoreCase) || m.RuleName.StartsWith("Malware_", StringComparison.OrdinalIgnoreCase));
                        results[grp.Key] = new ScanFinding
                        {
                            FilePath = grp.Key, FileName = Path.GetFileName(grp.Key),
                            Verdict = confirmed ? ThreatVerdict.ConfirmedThreat : ThreatVerdict.Suspicious,
                            PrimaryEngine = DetectionEngine.Yara, ReportingEngines = [DetectionEngine.Yara],
                            ThreatName = $"YARA: {names}", Confidence = confirmed ? 0.92 : 0.65,
                            RequiresAdditionalVerification = !confirmed,
                            RecommendedAction = confirmed ? "Quarantine this file or verify with Microsoft Defender." : "Heuristic YARA match — verify before removing.",
                            Reasons = [$"Matched YARA rule(s): {names}"]
                        };
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) { _logger.LogWarning(ex, "YARA batch failed for rule {Rule}", rule); }
            }
        }
        finally { if (File.Exists(listFile)) try { File.Delete(listFile); } catch { } }
        return results;
    }

    public static IReadOnlyList<(string RuleName, string MatchedPath)> ParseYaraOutput(string output)
    {
        List<(string, string)> list = [];
        if (string.IsNullOrWhiteSpace(output)) return list;
        foreach (string line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            Match m = YaraMatchRegex().Match(line.Trim());
            if (m.Success) list.Add((m.Groups["rule"].Value, m.Groups["path"].Value.Trim()));
        }
        return list;
    }

    [GeneratedRegex(@"^(?<rule>[A-Za-z_][A-Za-z0-9_]*)\s+(?<path>.+)$")]
    private static partial Regex YaraMatchRegex();
}

public sealed class StaticSignatureEngine : IScannerEngine
{
    public const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    private readonly AIShieldStorageOptions _storage;
    private readonly object _sync = new();
    private Dictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _loadedAt = DateTime.MinValue;

    public StaticSignatureEngine(AIShieldStorageOptions storage) { _storage = storage; Reload(); }
    public DetectionEngine Engine => DetectionEngine.StaticSignature;
    public string Name => "AI Shield Local Hash Signatures";

    public EngineHealthStatus GetHealthStatus()
    {
        Reload();
        int count; lock (_sync) count = _map.Count + 1;
        return new(Engine, Name, true, $"{count} signature(s)", "Offline SHA-256 signature engine active (includes harmless EICAR verification).");
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath)) return null;
        string sha; try { sha = await PathGuard.ComputeSha256Async(filePath, cancellationToken); } catch { return null; }
        return ScanWithPrecomputedHash(filePath, sha);
    }

    /// <summary>Evaluates an already-computed SHA-256 hash so callers avoid double disk reads.</summary>
    public ScanFinding? ScanWithPrecomputedHash(string filePath, string sha)
    {
        if (string.IsNullOrEmpty(sha)) return null;
        Reload();

        if (string.Equals(sha, EicarSha256, StringComparison.OrdinalIgnoreCase))
            return new ScanFinding
            {
                FilePath = filePath, FileName = Path.GetFileName(filePath), Sha256 = sha,
                Verdict = ThreatVerdict.ConfirmedThreat, PrimaryEngine = Engine, ReportingEngines = [Engine],
                ThreatName = "EICAR-Test-File (harmless standard test signature)", Confidence = 1.0,
                RecommendedAction = "Harmless EICAR test file detected. Safe to quarantine or delete.",
                Reasons = [$"SHA-256 matched documented EICAR digest ({EicarSha256})."]
            };

        string? label; lock (_sync) _map.TryGetValue(sha, out label);
        if (label is null) return null;
        return new ScanFinding
        {
            FilePath = filePath, FileName = Path.GetFileName(filePath), Sha256 = sha,
            Verdict = ThreatVerdict.ConfirmedThreat, PrimaryEngine = Engine, ReportingEngines = [Engine],
            ThreatName = label, Confidence = 0.98,
            RecommendedAction = "Quarantine this file and consider a Full PC Scan.",
            Reasons = [$"Matched local SHA-256 database entry: {label}."]
        };
    }

    private void Reload()
    {
        string path = Path.Combine(_storage.EffectiveDefinitionsReadDirectory, "local_hashes.sha256");
        if (!File.Exists(path)) return;
        try
        {
            DateTime wt = File.GetLastWriteTimeUtc(path);
            lock (_sync)
            {
                if (wt <= _loadedAt) return;
                Dictionary<string, string> loaded = new(StringComparer.OrdinalIgnoreCase);
                foreach (string raw in File.ReadLines(path))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    string[] parts = line.Split([' ', '\t', ','], 2, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 1 && PathGuard.IsValidSha256Hex(parts[0]))
                        loaded[parts[0]] = parts.Length == 2 ? parts[1].Trim() : "LocalSignature.Match";
                }
                _map = loaded; _loadedAt = wt;
            }
        }
        catch { }
    }
}
