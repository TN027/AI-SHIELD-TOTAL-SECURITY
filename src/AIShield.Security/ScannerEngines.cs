using System.Text;
using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.Logging;

namespace AIShield.Security;

public sealed record EngineSelfTestProbe(
    bool Executed,
    int ExitCode,
    bool TimedOut,
    string ExecutablePath,
    string DatabaseOrRulesPath,
    string? DetectedSignature,
    string StandardOutput,
    string StandardError,
    string Summary);

public sealed partial class ClamAvEngine : IBatchScannerEngine
{
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<ClamAvEngine> _logger;
    private readonly ClamAvDaemonClient? _daemon;
    private volatile string? _lastBatchError;

    public ClamAvEngine(AIShieldStorageOptions storage, ILogger<ClamAvEngine> logger, ClamAvDaemonClient? daemon = null)
    { _storage = storage; _logger = logger; _daemon = daemon; }

    public DetectionEngine Engine => DetectionEngine.ClamAV;
    public string Name => "ClamAV";
    public string? LastBatchError => _lastBatchError;
    public bool IsDaemonRunning => _daemon?.IsRunning == true;

    public string? FindExecutablePath()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string candidate = AIShieldPaths.GetExecutableCandidate(
            Path.Combine(AIShieldPaths.BundledClamAvDirectory, "clamscan.exe"),
            Path.Combine(pf, "ClamAV", "clamscan.exe"),
            Path.Combine(_storage.DataRoot, "engines", "clamav", "clamscan.exe"));
        return string.IsNullOrEmpty(candidate) ? null : candidate;
    }

    public bool HasDatabaseFiles()
    {
        string dir = _storage.EffectiveDefinitionsReadDirectory;
        if (!Directory.Exists(dir)) return false;
        try
        {
            return Directory.EnumerateFiles(dir, "*.cvd").Any() ||
                   Directory.EnumerateFiles(dir, "*.cld").Any();
        }
        catch { return false; }
    }

    public EngineHealthStatus GetHealthStatus()
    {
        string? exe = FindExecutablePath();
        if (exe is null) return new(Engine, Name, false, "Not installed", "clamscan.exe not found.");
        string ver = TryVersion(exe);
        string dbDir = _storage.EffectiveDefinitionsReadDirectory;
        return HasDatabaseFiles()
            ? new(Engine, Name, true, ver, $"Ready with signatures at {dbDir}.", exe)
            : new(Engine, Name, false, ver, $"clamscan.exe found, no .cvd/.cld database files found in {dbDir} (run Update).", exe);
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        // Fast path: persistent loopback clamd daemon (milliseconds vs reloading 112 MB CVDs!)
        if (_daemon is not null && HasDatabaseFiles())
        {
            var (handled, finding, err) = await _daemon.ScanFileViaInstreamAsync(filePath, cancellationToken);
            if (handled)
            {
                _lastBatchError = err;
                return finding;
            }
        }
        var map = await ScanBatchAsync([filePath], settings, cancellationToken);
        return map.TryGetValue(filePath, out ScanFinding? f) ? f : null;
    }

    /// <summary>
    /// Scans a batch of files in ONE clamscan invocation via --file-list so the virus
    /// database is loaded once per batch instead of once per file.
    /// Correctly interprets ClamAV exit codes: 0=clean, 1=threat detected, 2=error occurred.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, ScanFinding>> ScanBatchAsync(IReadOnlyList<string> filePaths, AppSettings settings, CancellationToken cancellationToken = default)
    {
        _lastBatchError = null;
        Dictionary<string, ScanFinding> results = new(StringComparer.OrdinalIgnoreCase);
        string? exe = FindExecutablePath();
        if (exe is null) { _lastBatchError = "ClamAV executable (clamscan.exe) not found."; return results; }
        string dbDir = _storage.EffectiveDefinitionsReadDirectory;
        if (!HasDatabaseFiles()) { _lastBatchError = $"ClamAV database (.cvd/.cld) missing at {dbDir}."; return results; }
        if (filePaths.Count == 0) return results;

        long maxFileMb = Math.Max(1, settings.MaxFileSizeBytes / (1024 * 1024));
        long maxScanMb = Math.Max(maxFileMb, settings.MaxScanSizeBytes / (1024 * 1024));
        string listFile = Path.Combine(Path.GetTempPath(), $"aishield_clam_{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(listFile, filePaths, new UTF8Encoding(false), cancellationToken);
            List<string> args = [
                "--no-summary", "--infected", $"--database={dbDir}",
                $"--max-filesize={maxFileMb}M", $"--max-scansize={maxScanMb}M",
                $"--max-recursion={Math.Clamp(settings.MaxArchiveDepth, 1, 16)}",
                settings.ScanArchives ? "--scan-archive=yes" : "--scan-archive=no",
                $"--file-list={listFile}"
            ];
            TimeSpan timeout = TimeSpan.FromSeconds(Math.Clamp(filePaths.Count + 90, 90, 360));
            ProcessExecutionResult res = await ProcessRunner.RunAsync(exe, args, timeout, cancellationToken: cancellationToken);

            // Always parse any FOUND matches from stdout (even on exit code 2 when one file is locked while another matched!)
            foreach (var (path, sig) in ParseClamScanOutput(res.StandardOutput))
            {
                string key = SafeFullPath(path);
                results[key] = new ScanFinding
                {
                    FilePath = key, FileName = Path.GetFileName(key), Verdict = ThreatVerdict.ConfirmedThreat,
                    PrimaryEngine = DetectionEngine.ClamAV, ReportingEngines = [DetectionEngine.ClamAV],
                    ThreatName = sig, Confidence = 0.97,
                    RecommendedAction = "Quarantine this file or verify with Microsoft Defender.",
                    Reasons = [$"ClamAV signature match: {sig}"]
                };
            }

            if (res.TimedOut)
            {
                _lastBatchError = $"ClamAV timed out after {timeout.TotalSeconds:0}s.";
                _logger.LogWarning("{Err}", _lastBatchError);
            }
            else if (res.ExitCode == 2)
            {
                string detail = FirstNonEmpty(res.StandardError, res.StandardOutput);
                _lastBatchError = $"ClamAV reported an error (exit code 2): {Truncate(detail, 260)}";
                _logger.LogWarning("{Err}", _lastBatchError);
            }
            else if (res.ExitCode is not (0 or 1))
            {
                _lastBatchError = $"ClamAV exited unexpectedly with code {res.ExitCode}: {Truncate(FirstNonEmpty(res.StandardError, res.StandardOutput), 260)}";
                _logger.LogWarning("{Err}", _lastBatchError);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _lastBatchError = $"ClamAV invocation failed: {ex.Message}";
            _logger.LogWarning(ex, "ClamAV batch scan failed.");
        }
        finally { if (File.Exists(listFile)) try { File.Delete(listFile); } catch { } }
        return results;
    }

    public async Task<EngineSelfTestProbe> RunIsolatedFileProbeAsync(string targetFilePath, CancellationToken cancellationToken = default)
    {
        string? exe = FindExecutablePath();
        string dbDir = _storage.EffectiveDefinitionsReadDirectory;
        if (exe is null) return new(false, -1, false, "", dbDir, null, "", "", "clamscan.exe not found.");
        if (!HasDatabaseFiles()) return new(false, -1, false, exe, dbDir, null, "", "", $"No .cvd/.cld database files found at {dbDir}.");

        List<string> args = ["--no-summary", "--infected", $"--database={dbDir}", targetFilePath];
        var res = await ProcessRunner.RunAsync(exe, args, TimeSpan.FromSeconds(120), cancellationToken: cancellationToken);
        var matches = ParseClamScanOutput(res.StandardOutput);
        string? sig = matches.FirstOrDefault().Signature;
        string summary = res.TimedOut
            ? "ClamAV timed out during self-test."
            : res.ExitCode switch
            {
                1 when sig is not null => $"Exit 1 (Threat detected): {sig}",
                0 => "Exit 0 (No threat detected)",
                2 => $"Exit 2 (Engine error): {Truncate(FirstNonEmpty(res.StandardError, res.StandardOutput), 200)}",
                _ => $"Exit {res.ExitCode}: {Truncate(FirstNonEmpty(res.StandardError, res.StandardOutput), 200)}"
            };
        return new(true, res.ExitCode, res.TimedOut, exe, dbDir, sig, res.StandardOutput.Trim(), res.StandardError.Trim(), summary);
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

    private static string SafeFullPath(string p) { try { return Path.GetFullPath(p); } catch { return p; } }
    private static string FirstNonEmpty(string a, string b) => !string.IsNullOrWhiteSpace(a) ? a.Trim() : b.Trim();
    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "...";

    private static string TryVersion(string path)
    {
        try { return System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileVersion ?? "Installed"; }
        catch { return "Installed"; }
    }

    [GeneratedRegex(@"^(?<path>.+):\s+(?<sig>\S.+?)\s+FOUND$")]
    private static partial Regex ClamFoundRegex();
}

/// <summary>
/// Batched YARA rule engine using --scan-list with UTF-16LE (NO BOM) + LF line endings,
/// which is REQUIRED by YARA 4.6.0 Win64 (UTF-8 lists cause garbled wchar_t paths and
/// silent 'could not open file' errors with exit code 0).
/// </summary>
public sealed partial class YaraEngine : IBatchScannerEngine
{
    private static readonly Encoding YaraScanListEncoding = new UnicodeEncoding(bigEndian: false, byteOrderMark: false);
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<YaraEngine> _logger;
    private volatile string? _lastBatchError;

    public YaraEngine(AIShieldStorageOptions storage, ILogger<YaraEngine> logger) { _storage = storage; _logger = logger; }

    public DetectionEngine Engine => DetectionEngine.Yara;
    public string Name => "YARA Rules";
    public string? LastBatchError => _lastBatchError;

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
            ? new(Engine, Name, true, $"{count} rule file(s)", $"YARA active with {count} validated rule file(s) (UTF-16LE --scan-list).", exe)
            : new(Engine, Name, false, "No rules", "yara64.exe installed; no .yar/.yara rule files found.", exe);
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        var map = await ScanBatchAsync([filePath], settings, cancellationToken);
        return map.TryGetValue(filePath, out ScanFinding? f) ? f : null;
    }

    public async Task<IReadOnlyDictionary<string, ScanFinding>> ScanBatchAsync(IReadOnlyList<string> filePaths, AppSettings settings, CancellationToken cancellationToken = default)
    {
        _lastBatchError = null;
        Dictionary<string, ScanFinding> results = new(StringComparer.OrdinalIgnoreCase);
        string? exe = FindExecutablePath();
        var rules = GetRuleFiles();
        if (exe is null) { _lastBatchError = "YARA executable (yara64.exe) not found."; return results; }
        if (rules.Count == 0) { _lastBatchError = "No YARA rule files (.yar/.yara) found."; return results; }
        if (filePaths.Count == 0) return results;

        int perBatchTimeout = Math.Clamp(settings.PerFileTimeoutSeconds * 2 + 15, 25, 180);
        int threads = settings.GamingModeEnabled || settings.BatterySaverModeEnabled ? 1 : Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
        long maxSkip = Math.Clamp(settings.MaxFileSizeBytes, 1024L * 1024, 512L * 1024 * 1024);
        string listFile = Path.Combine(Path.GetTempPath(), $"aishield_yara_{Guid.NewGuid():N}.txt");
        try
        {
            await WriteYaraScanListAsync(listFile, filePaths, cancellationToken);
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
                    if (res.TimedOut)
                    {
                        _lastBatchError = $"YARA timed out on rule {Path.GetFileName(rule)}.";
                        continue;
                    }
                    if (res.ExitCode != 0 || (!string.IsNullOrWhiteSpace(res.StandardError) &&
                        (res.StandardError.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                         res.StandardError.Contains("could not open", StringComparison.OrdinalIgnoreCase))))
                    {
                        string sampleErr = res.StandardError.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? $"exit {res.ExitCode}";
                        _lastBatchError = $"YARA ({Path.GetFileName(rule)}): {sampleErr}";
                        _logger.LogWarning("{Err}", _lastBatchError);
                    }
                    var matches = ParseYaraOutput(res.StandardOutput);
                    foreach (var grp in matches.GroupBy(m => m.MatchedPath, StringComparer.OrdinalIgnoreCase))
                    {
                        string names = string.Join(", ", grp.Select(m => m.RuleName).Distinct());
                        bool confirmed = grp.Any(m => m.RuleName.Contains("EICAR", StringComparison.OrdinalIgnoreCase) || m.RuleName.StartsWith("Malware_", StringComparison.OrdinalIgnoreCase));
                        string key = SafeFullPath(grp.Key);
                        results[key] = new ScanFinding
                        {
                            FilePath = key, FileName = Path.GetFileName(key),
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
                catch (Exception ex)
                {
                    _lastBatchError = $"YARA failed for rule {Path.GetFileName(rule)}: {ex.Message}";
                    _logger.LogWarning(ex, "YARA batch failed for rule {Rule}", rule);
                }
            }
        }
        finally { if (File.Exists(listFile)) try { File.Delete(listFile); } catch { } }
        return results;
    }

    public static Task WriteYaraScanListAsync(string listFilePath, IReadOnlyList<string> filePaths, CancellationToken cancellationToken = default)
    {
        string content = string.Join("\n", filePaths) + "\n";
        return File.WriteAllTextAsync(listFilePath, content, YaraScanListEncoding, cancellationToken);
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

    private static string SafeFullPath(string p) { try { return Path.GetFullPath(p); } catch { return p; } }

    [GeneratedRegex(@"^(?<rule>[A-Za-z_][A-Za-z0-9_]*)\s+(?<path>.+)$")]
    private static partial Regex YaraMatchRegex();
}

public sealed class StaticSignatureEngine : IScannerEngine
{
    public const string EicarSha256 = EicarDetector.StandardSha256;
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
        return new(Engine, Name, true, $"{count} signature(s)", "Offline SHA-256 + content EICAR spec engine active (accepts 68-byte standard and 69..128-byte trailing-whitespace EICAR).");
    }

    public async Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath)) return null;
        if (EicarDetector.IsOfficialEicarFile(filePath, out bool padded))
        {
            string fSha; try { fSha = await PathGuard.ComputeSha256Async(filePath, cancellationToken); } catch { fSha = EicarSha256; }
            return BuildEicarFinding(filePath, fSha, padded);
        }
        string sha; try { sha = await PathGuard.ComputeSha256Async(filePath, cancellationToken); } catch { return null; }
        return ScanWithPrecomputedHash(filePath, sha);
    }

    /// <summary>Evaluates an already-computed SHA-256 hash (plus EICAR spec trailing-whitespace check for small files).</summary>
    public ScanFinding? ScanWithPrecomputedHash(string filePath, string sha)
    {
        if (string.IsNullOrEmpty(sha)) return null;
        Reload();

        if (string.Equals(sha, EicarSha256, StringComparison.OrdinalIgnoreCase))
            return BuildEicarFinding(filePath, sha, false);

        if (File.Exists(filePath) && EicarDetector.IsOfficialEicarFile(filePath, out bool padded))
            return BuildEicarFinding(filePath, sha, padded);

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

    private ScanFinding BuildEicarFinding(string filePath, string sha, bool hadTrailingWhitespace) => new()
    {
        FilePath = filePath, FileName = Path.GetFileName(filePath), Sha256 = sha,
        Verdict = ThreatVerdict.ConfirmedThreat, PrimaryEngine = Engine, ReportingEngines = [Engine],
        ThreatName = "EICAR-Test-File (harmless standard test signature)", Confidence = 1.0,
        RecommendedAction = "Harmless EICAR test file detected. Safe to quarantine or delete.",
        Reasons = [hadTrailingWhitespace
            ? $"Official EICAR 68-byte prefix SHA-256 matched ({EicarSha256}) with valid trailing ASCII whitespace per EICAR spec."
            : $"SHA-256 matched documented EICAR digest ({EicarSha256})."]
    };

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
