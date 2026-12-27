using System.Collections.Concurrent;
using System.Diagnostics;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Security;

public sealed record ScanTargetSpec(string Stage, string Path, int MaxDepth, int MaxFiles);

public static class ScanTargetResolver
{
    public static IReadOnlyList<ScanTargetSpec> ResolveStagedTargets(ScanType scanType, IReadOnlyList<string>? explicitPaths = null)
    {
        if (explicitPaths is { Count: > 0 })
            return explicitPaths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(p => new ScanTargetSpec("Selected locations", p, int.MaxValue, int.MaxValue)).ToList();

        string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        List<ScanTargetSpec> list = [];
        void Add(string stage, string? p, int depth = int.MaxValue, int maxFiles = int.MaxValue)
        {
            if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                list.Add(new(stage, p, depth, maxFiles));
        }

        switch (scanType)
        {
            case ScanType.Quick:
            case ScanType.SmartIncremental:
                // Fast, non-hanging scoping targeting real interactive user high-risk locations
                // (works correctly even when running as LocalSystem inside AIShieldService!)
                foreach (string st in UserShellFoldersResolver.ResolveStartupFolders())
                    Add("Startup locations", st);
                foreach (string dl in UserShellFoldersResolver.ResolveDownloadsFolders())
                    Add("Downloads & Desktop", dl, depth: 6, maxFiles: 10000);
                foreach (string dk in UserShellFoldersResolver.ResolveDesktopFolders())
                    Add("Downloads & Desktop", dk, depth: 6, maxFiles: 10000);
                foreach (string tp in UserShellFoldersResolver.ResolveTempFolders())
                    Add("Temporary folders", tp, depth: 4, maxFiles: 8000);
                if (!UserShellFoldersResolver.IsRunningAsSystemProfile())
                    Add("User programs", Path.Combine(localAppData, "Programs"), depth: 3, maxFiles: 5000);
                break;
            case ScanType.Downloads:
                foreach (string dl in UserShellFoldersResolver.ResolveDownloadsFolders())
                    Add("Downloads folder", dl);
                break;
            case ScanType.StartupLocations:
                foreach (string st in UserShellFoldersResolver.ResolveStartupFolders())
                    Add("Startup locations", st);
                break;
            case ScanType.UsbDrive:
            case ScanType.ExternalDrive:
                foreach (DriveInfo d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable))
                    try { if (d.IsReady) list.Add(new("External / USB drives", d.RootDirectory.FullName, int.MaxValue, int.MaxValue)); } catch { }
                break;
            case ScanType.Full:
                Add("Startup locations", Environment.GetFolderPath(Environment.SpecialFolder.Startup));
                Add("User documents", Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
                Add("Installed applications", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                foreach (DriveInfo d in DriveInfo.GetDrives().Where(d => d.DriveType is DriveType.Fixed or DriveType.Removable))
                    try { if (d.IsReady) list.Add(new("All drives", d.RootDirectory.FullName, int.MaxValue, int.MaxValue)); } catch { }
                break;
            default:
                Add("Downloads & Desktop", Path.Combine(user, "Downloads"), depth: 6, maxFiles: 10000);
                break;
        }
        return list.DistinctBy(x => x.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }
}

/// <summary>
/// Fast, non-hanging, cache-aware, batched multi-engine scan orchestrator.
/// 100% local — zero external APIs. Streams discovery progress, batches BOTH ClamAV
/// and YARA per 250 files, computes SHA-256 once per file, and adapts concurrency to PC resources.
/// </summary>
public sealed class ScanOrchestrator : IScanOrchestrator
{
    private const int BatchChunkSize = 250;
    private static readonly EnumerationOptions FastEnumOpts = new()
    {
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false
    };

    private readonly IReadOnlyList<IScannerEngine> _engines;
    private readonly IAiThreatAnalyzer _ai;
    private readonly ISettingsStore _settingsStore;
    private readonly IScanHistoryRepository _history;
    private readonly IScanCacheRepository _cache;
    private readonly IActivityRepository _activity;
    private readonly IProtectedSystemGuard _guard;
    private readonly IDefinitionUpdater _updater;
    private readonly ILogger<ScanOrchestrator> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly ManualResetEventSlim _pauseGate = new(true);
    private CancellationTokenSource? _cts;
    private volatile bool _scanning;
    private volatile bool _paused;

    public ScanOrchestrator(
        IEnumerable<IScannerEngine> engines, IAiThreatAnalyzer ai, ISettingsStore settingsStore,
        IScanHistoryRepository history, IScanCacheRepository cache, IActivityRepository activity,
        IProtectedSystemGuard guard, IDefinitionUpdater updater, ILogger<ScanOrchestrator> logger)
    {
        _engines = engines.ToList(); _ai = ai; _settingsStore = settingsStore; _history = history;
        _cache = cache; _activity = activity; _guard = guard; _updater = updater; _logger = logger;
    }

    public bool IsScanning => _scanning;
    public bool IsPaused => _paused;
    public event EventHandler<ScanProgressSnapshot>? ProgressChanged;
    public void Pause() { if (_scanning) { _paused = true; _pauseGate.Reset(); } }
    public void Resume() { _paused = false; _pauseGate.Set(); }
    public void Cancel() { _pauseGate.Set(); try { _cts?.Cancel(); } catch { } }
    public IReadOnlyList<EngineHealthStatus> GetEngineStatuses() => _engines.Select(e => e.GetHealthStatus()).ToList();

    public Task<ScanFinding> ScanSingleFileInternalAsync(string filePath, CancellationToken cancellationToken = default)
        => Task.Run(async () => await ScanSingleStagedAsync("single", filePath, await _settingsStore.LoadAsync(cancellationToken), true, null, cancellationToken), cancellationToken);

    public Task<ScanReport> RunScanAsync(ScanRequest request, IProgress<ScanProgressSnapshot>? progress = null, CancellationToken cancellationToken = default)
        => Task.Run(() => RunScanCoreAsync(request, progress, cancellationToken), CancellationToken.None);

    private async Task<ScanReport> RunScanCoreAsync(ScanRequest request, IProgress<ScanProgressSnapshot>? progress, CancellationToken cancellationToken)
    {
        if (!await _lock.WaitAsync(0, cancellationToken))
            return new ScanReport { ScanType = request.ScanType, Status = ScanStatus.Failed, ErrorMessage = "Another scan is already running.", InitiatedBy = request.InitiatedBy };

        Stopwatch sw = Stopwatch.StartNew();
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _cts = linked; _scanning = true; _paused = false; _pauseGate.Set();

        var stagedTargets = ScanTargetResolver.ResolveStagedTargets(request.ScanType, request.TargetPaths);
        string defVersion = _updater.GetCurrentStatus().Version;
        string aiVersion = _ai.GetModelStatus().ModelVersion;
        string engineFingerprint = string.Join("|", _engines.Select(e => e.GetHealthStatus()).Where(h => h.IsAvailable).Select(h => $"{h.Name}:{h.Version}"));
        List<string> engineNames = _engines.Select(e => e.GetHealthStatus()).Where(h => h.IsAvailable).Select(h => h.Name).ToList();
        if (request.RunAiAnalysis) engineNames.Add(_ai.GetModelStatus().IsModelLoaded ? $"Local ONNX ({_ai.GetModelStatus().ModelName})" : "Local Static PE Heuristic");

        ScanReport report = new()
        {
            ScanType = request.ScanType, Status = ScanStatus.Running, StartedAtUtc = DateTimeOffset.UtcNow,
            TargetPaths = stagedTargets.Select(t => t.Path).ToList(), EnginesUsed = engineNames, InitiatedBy = request.InitiatedBy
        };

        long scanned = 0, cacheHits = 0, skipped = 0, bytes = 0, threats = 0;
        ConcurrentQueue<string> skipSamples = new();
        ConcurrentBag<ScanFinding> findings = [];
        ConcurrentBag<ScanCacheEntry> cacheUpdates = [];

        try
        {
            AppSettings settings = await _settingsStore.LoadAsync(linked.Token);
            bool useCache = request.ScanType == ScanType.SmartIncremental || (settings.UseIncrementalScanCache && request.ScanType == ScanType.Quick);
            Dictionary<string, ScanCacheEntry> existingCache = useCache ? await _cache.LoadAllAsync(linked.Token) : new(StringComparer.OrdinalIgnoreCase);
            string[] normalizedExclusions = PreNormalizeExclusions(settings.ScanExclusions);

            Emit(progress, new(report.ScanId, request.ScanType, ScanStatus.Running, "Discovering files", "", 0, 0, 0, true, 0, 0, 0, sw.Elapsed, null, "Enumerating scan locations..."));

            List<(string Stage, string File, long Size, long MtimeTicks)> toScan = [];
            long totalDiscovered = 0;
            long lastEmit = 0;

            // Stage 1: Fast, non-blocking, depth-aware discovery + immediate cache filter
            foreach (ScanTargetSpec target in stagedTargets)
            {
                linked.Token.ThrowIfCancellationRequested();
                _pauseGate.Wait(linked.Token);
                EnumerateAndFilter(target, settings, normalizedExclusions, useCache, existingCache, engineFingerprint, defVersion, aiVersion,
                    toScan, ref totalDiscovered, ref cacheHits, ref skipped, skipSamples, report.ScanId, request.ScanType, sw, ref lastEmit, progress, linked.Token);
            }

            long total = Math.Max(totalDiscovered, toScan.Count + cacheHits);

            // Stage 2: Chunked batched ClamAV + YARA scanning with live progress per 250-file batch
            var batchEngines = _engines.OfType<IBatchScannerEngine>().Where(e => e.GetHealthStatus().IsAvailable).ToList();
            Dictionary<string, List<ScanFinding>> batchHits = new(StringComparer.OrdinalIgnoreCase);
            ConcurrentBag<string> engineErrors = [];
            if (batchEngines.Count > 0 && toScan.Count > 0)
            {
                int batchDone = 0;
                foreach (var chunk in toScan.Select(t => t.File).Chunk(BatchChunkSize))
                {
                    linked.Token.ThrowIfCancellationRequested();
                    _pauseGate.Wait(linked.Token);
                    foreach (IBatchScannerEngine be in batchEngines)
                    {
                        var chunkRes = await be.ScanBatchAsync(chunk, settings, linked.Token);
                        string? batchErr = be switch
                        {
                            ClamAvEngine ca => ca.LastBatchError,
                            YaraEngine ya => ya.LastBatchError,
                            _ => null
                        };
                        if (!string.IsNullOrWhiteSpace(batchErr) && !engineErrors.Contains(batchErr))
                            engineErrors.Add(batchErr);
                        foreach (var kv in chunkRes)
                        {
                            if (!batchHits.TryGetValue(kv.Key, out var list)) { list = []; batchHits[kv.Key] = list; }
                            list.Add(kv.Value);
                        }
                    }
                    batchDone += chunk.Length;
                    double pctProcessed = sw.Elapsed.TotalSeconds > 0.1 ? Math.Round((batchDone + cacheHits) / sw.Elapsed.TotalSeconds, 1) : 0;
                    Emit(progress, new(report.ScanId, request.ScanType, _paused ? ScanStatus.Paused : ScanStatus.Running,
                        "Signature & YARA scan", Path.GetFileName(chunk[^1]), 0, cacheHits, total, false, skipped, batchHits.Count,
                        pctProcessed, sw.Elapsed, null, $"Batch engine checked {batchDone}/{toScan.Count} file(s)..."));
                }
            }

            // Stage 3: Adaptive CPU/RAM/Battery-aware single-pass SHA-256 + Static signatures + selective AI
            int maxWorkers = ComputeAdaptiveWorkers(settings);
            lastEmit = 0;

            await Parallel.ForEachAsync(toScan, new ParallelOptions { MaxDegreeOfParallelism = maxWorkers, CancellationToken = linked.Token }, async (item, ct) =>
            {
                _pauseGate.Wait(ct);
                try
                {
                    batchHits.TryGetValue(item.File, out var preHits);
                    ScanFinding f = await ScanSingleStagedAsync(report.ScanId, item.File, settings, request.RunAiAnalysis && settings.AiAnalysisEnabled, preHits, ct);
                    if (f.Verdict == ThreatVerdict.Unknown && f.RemediationStatus.StartsWith("Skipped", StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref skipped);
                        Sample(skipSamples, $"{f.RemediationStatus}: {item.File}");
                        return;
                    }
                    long cur = Interlocked.Increment(ref scanned);
                    Interlocked.Add(ref bytes, item.Size);
                    if (f.Verdict >= ThreatVerdict.Suspicious) { findings.Add(f); Interlocked.Increment(ref threats); }
                    else if (!string.IsNullOrEmpty(f.Sha256))
                    {
                        cacheUpdates.Add(new(item.File, item.Size, item.MtimeTicks, f.Sha256, engineFingerprint, defVersion, aiVersion, f.Verdict, DateTimeOffset.UtcNow));
                    }

                    long nowMs = sw.ElapsedMilliseconds;
                    if (nowMs - Interlocked.Read(ref lastEmit) >= 120 || cur == toScan.Count)
                    {
                        Interlocked.Exchange(ref lastEmit, nowMs);
                        long processed = cur + cacheHits;
                        double fps = sw.Elapsed.TotalSeconds > 0.05 ? Math.Round(processed / sw.Elapsed.TotalSeconds, 1) : 0;
                        TimeSpan? eta = fps > 0 && total > processed ? TimeSpan.FromSeconds((total - processed) / fps) : null;
                        Emit(progress, new(report.ScanId, request.ScanType, _paused ? ScanStatus.Paused : ScanStatus.Running,
                            item.Stage, item.File, cur, cacheHits, total, false, Interlocked.Read(ref skipped), Interlocked.Read(ref threats),
                            fps, sw.Elapsed, eta, _paused ? "Paused" : $"Scanning {Path.GetFileName(item.File)}"));
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Interlocked.Increment(ref skipped); Sample(skipSamples, $"Skipped ({ex.GetType().Name}): {item.File}");
                }
            });

            if (cacheUpdates.Count > 0) await _cache.UpsertBatchAsync(cacheUpdates.ToList(), CancellationToken.None);

            report.Findings.AddRange(findings.OrderByDescending(f => f.Verdict).ThenByDescending(f => f.Confidence));
            report.FilesScanned = scanned; report.CacheHits = cacheHits; report.FilesSkipped = skipped;
            report.BytesScanned = bytes; report.ThreatsDetected = report.Findings.Count;
            report.SkippedReasonsSample.AddRange(skipSamples.Take(50));
            report.EngineErrors.AddRange(engineErrors.Distinct());

            if (report.ThreatsDetected > 0)
            {
                report.Status = ScanStatus.CompletedWithThreats;
            }
            else if (request.ScanType == ScanType.SingleFile && scanned == 0 && cacheHits == 0 && skipped > 0)
            {
                report.Status = ScanStatus.Failed;
                report.ErrorMessage = skipSamples.FirstOrDefault() ?? "Target file could not be accessed or was removed before scanning (check Microsoft Defender Protection History).";
            }
            else if (report.EngineErrors.Count > 0 && scanned == 0 && cacheHits == 0)
            {
                report.Status = ScanStatus.Failed;
                report.ErrorMessage = string.Join(" | ", report.EngineErrors.Take(3));
            }
            else
            {
                report.Status = ScanStatus.Completed;
                if (report.EngineErrors.Count > 0)
                    report.ErrorMessage = $"Completed with engine warning(s): {string.Join(" | ", report.EngineErrors.Take(2))}";
            }
        }
        catch (OperationCanceledException)
        {
            report.Findings.AddRange(findings); report.FilesScanned = scanned; report.CacheHits = cacheHits;
            report.FilesSkipped = skipped; report.BytesScanned = bytes; report.ThreatsDetected = report.Findings.Count;
            report.Status = ScanStatus.Cancelled; report.ErrorMessage = "Scan stopped by user.";
        }
        catch (Exception ex) { _logger.LogError(ex, "Scan failed."); report.Status = ScanStatus.Failed; report.ErrorMessage = ex.Message; }
        finally { sw.Stop(); report.Duration = sw.Elapsed; report.CompletedAtUtc = DateTimeOffset.UtcNow; _scanning = false; _paused = false; _pauseGate.Set(); _cts = null; _lock.Release(); }

        await _history.SaveReportAsync(report, CancellationToken.None);
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Scan,
            report.Status == ScanStatus.CompletedWithThreats ? ActivitySeverity.Critical : (report.Status == ScanStatus.Completed ? ActivitySeverity.Success : ActivitySeverity.Warning),
            $"{request.ScanType} scan {report.Status}",
            $"Scanned {report.FilesScanned} ({report.CacheHits} cached), skipped {report.FilesSkipped}, threats {report.ThreatsDetected} in {report.Duration.TotalSeconds:0.2}s ({report.FilesPerSecond:0.#} files/s)."), CancellationToken.None);

        Emit(progress, new(report.ScanId, request.ScanType, report.Status, report.Status == ScanStatus.Failed ? "Failed" : "Completed", "", report.FilesScanned, report.CacheHits, report.FilesScanned + report.CacheHits, false, report.FilesSkipped, report.ThreatsDetected, report.FilesPerSecond, report.Duration, TimeSpan.Zero,
            report.Status == ScanStatus.CompletedWithThreats
                ? $"{report.ThreatsDetected} threat(s) detected."
                : report.Status == ScanStatus.Failed
                    ? (report.ErrorMessage ?? "Scan failed.")
                    : (report.EngineErrors.Count > 0 ? report.ErrorMessage ?? "Scan completed with warnings." : "Scan Completed Successfully.")));
        return report;
    }

    private async Task<ScanFinding> ScanSingleStagedAsync(string scanId, string filePath, AppSettings settings, bool includeAi, IReadOnlyList<ScanFinding>? preHits, CancellationToken ct)
    {
        long size = 0;
        string sha = string.Empty;
        string? accessIssue = null;
        try
        {
            FileInfo fi = new(filePath);
            if (!fi.Exists)
                return new() { ScanId = scanId, FilePath = filePath, FileName = Path.GetFileName(filePath), Verdict = ThreatVerdict.Unknown, RemediationStatus = "Skipped (file disappeared — may have been removed by Microsoft Defender)" };
            size = fi.Length;
            if (size <= settings.MaxFileSizeBytes) sha = await PathGuard.ComputeSha256Async(filePath, ct);
        }
        catch (IOException ex)
        {
            bool defenderBlock = (ex.HResult & 0xFFFF) == 225;
            accessIssue = defenderBlock
                ? "Skipped (blocked by Windows / Microsoft Defender — ERROR_VIRUS_INFECTED)"
                : $"Skipped (IO error: {ex.Message})";
        }
        catch (UnauthorizedAccessException)
        {
            accessIssue = "Skipped (access denied — locked or protected by another security product)";
        }

        if (accessIssue is not null && (preHits is null || preHits.Count == 0))
            return new() { ScanId = scanId, FilePath = filePath, FileName = Path.GetFileName(filePath), Verdict = ThreatVerdict.Unknown, RemediationStatus = accessIssue };

        List<ScanFinding> hits = [];
        if (preHits is { Count: > 0 }) hits.AddRange(preHits);

        foreach (IScannerEngine eng in _engines)
        {
            if (eng is IBatchScannerEngine && scanId != "single") continue;
            ScanFinding? h = eng is StaticSignatureEngine sse
                ? sse.ScanWithPrecomputedHash(filePath, sha)
                : await eng.ScanFileAsync(filePath, settings, ct);
            if (h is not null && h.Verdict >= ThreatVerdict.Suspicious) hits.Add(h);
        }

        // Selective local AI PE analysis only for executables/scripts
        if (includeAi && size > 0 && size <= 50L * 1024 * 1024 && IsAnalyzableExt(Path.GetExtension(filePath)))
        {
            AiAssessmentResult ai = await _ai.AnalyzeFileAsync(filePath, ct);
            if (ai.Verdict >= ThreatVerdict.Suspicious)
            {
                hits.Add(new ScanFinding
                {
                    ScanId = scanId, FilePath = filePath, FileName = Path.GetFileName(filePath),
                    Sha256 = string.IsNullOrEmpty(sha) ? ai.Sha256 : sha, FileSizeBytes = size,
                    Verdict = ai.Verdict == ThreatVerdict.ConfirmedThreat ? ThreatVerdict.LikelyMalicious : ai.Verdict,
                    PrimaryEngine = ai.EngineUsed, ReportingEngines = [ai.EngineUsed],
                    ThreatName = ai.EngineUsed == DetectionEngine.AiOnnxModel ? "AI Suspicious Executable" : "Heuristic Suspicious File",
                    Confidence = ai.RiskScore, RequiresAdditionalVerification = true,
                    RecommendedAction = ai.RecommendedAction, Reasons = ai.Reasons
                });
            }
        }

        bool prot = _guard.IsProtectedSystemPath(filePath);
        if (hits.Count == 0)
            return new() { ScanId = scanId, FilePath = filePath, FileName = Path.GetFileName(filePath), Sha256 = sha, FileSizeBytes = size, Verdict = ThreatVerdict.NoThreatDetected, IsProtectedSystemFile = prot, RemediationStatus = "Clean" };

        ScanFinding top = hits.OrderByDescending(h => h.Verdict).ThenByDescending(h => h.Confidence).First();
        return new()
        {
            ScanId = scanId, FilePath = filePath, FileName = Path.GetFileName(filePath),
            Sha256 = string.IsNullOrEmpty(sha) ? top.Sha256 : sha, FileSizeBytes = size,
            Verdict = top.Verdict, PrimaryEngine = top.PrimaryEngine,
            ReportingEngines = hits.SelectMany(h => h.ReportingEngines).Distinct().ToList(),
            ThreatName = top.ThreatName, Confidence = top.Confidence, IsProtectedSystemFile = prot,
            RequiresAdditionalVerification = top.Verdict < ThreatVerdict.ConfirmedThreat || top.RequiresAdditionalVerification,
            RecommendedAction = prot ? "Protected Windows component: DO NOT delete manually. Run Microsoft Defender Offline Scan." : top.RecommendedAction,
            Reasons = hits.SelectMany(h => h.Reasons).Distinct().ToList(), RemediationStatus = "Pending"
        };
    }

    private void EnumerateAndFilter(
        ScanTargetSpec target, AppSettings settings, string[] normExcl, bool useCache,
        Dictionary<string, ScanCacheEntry> existingCache, string engineFp, string defVer, string aiVer,
        List<(string Stage, string File, long Size, long MtimeTicks)> toScan,
        ref long totalDiscovered, ref long cacheHits, ref long skipped, ConcurrentQueue<string> samples,
        string scanId, ScanType scanType, Stopwatch sw, ref long lastEmit, IProgress<ScanProgressSnapshot>? progress, CancellationToken ct)
    {
        if (IsFastExcluded(target.Path, normExcl)) { skipped++; return; }
        if (File.Exists(target.Path))
        {
            TryAcceptFile(target.Stage, target.Path, settings, useCache, existingCache, engineFp, defVer, aiVer, toScan, ref totalDiscovered, ref cacheHits, ref skipped, samples);
            return;
        }
        if (!Directory.Exists(target.Path)) { skipped++; return; }

        int addedForTarget = 0;
        Stack<(string Dir, int Depth)> stack = new();
        stack.Push((target.Path, 0));

        while (stack.Count > 0 && addedForTarget < target.MaxFiles)
        {
            ct.ThrowIfCancellationRequested();
            _pauseGate.Wait(ct);
            var (cur, depth) = stack.Pop();
            if (IsFastExcluded(cur, normExcl)) { skipped++; continue; }

            try
            {
                DirectoryInfo di = new(cur);
                foreach (FileInfo fi in di.EnumerateFiles("*", FastEnumOpts))
                {
                    ct.ThrowIfCancellationRequested();
                    if (addedForTarget >= target.MaxFiles) break;
                    string full = fi.FullName;
                    if (IsFastExcluded(full, normExcl)) { skipped++; continue; }
                    if (AcceptFileInfo(target.Stage, fi, settings, useCache, existingCache, engineFp, defVer, aiVer, toScan, ref totalDiscovered, ref cacheHits, ref skipped, samples))
                        addedForTarget++;

                    long ms = sw.ElapsedMilliseconds;
                    if (ms - lastEmit >= 120)
                    {
                        lastEmit = ms;
                        Emit(progress, new(scanId, scanType, ScanStatus.Running, target.Stage, full, 0, cacheHits, totalDiscovered, true, skipped, 0, 0, sw.Elapsed, null, $"Discovering files ({totalDiscovered:N0} found)..."));
                    }
                }

                if (depth < target.MaxDepth)
                {
                    foreach (DirectoryInfo sub in di.EnumerateDirectories("*", FastEnumOpts))
                    {
                        if (scanType is ScanType.Quick or ScanType.SmartIncremental)
                        {
                            string name = sub.Name;
                            if (name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals(".git", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("__pycache__", StringComparison.OrdinalIgnoreCase)) continue;
                        }
                        stack.Push((sub.FullName, depth + 1));
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                skipped++; Sample(samples, $"Skipped: {cur}");
            }
        }
    }

    private static void TryAcceptFile(string stage, string path, AppSettings settings, bool useCache,
        Dictionary<string, ScanCacheEntry> existingCache, string engineFp, string defVer, string aiVer,
        List<(string Stage, string File, long Size, long MtimeTicks)> toScan, ref long totalDiscovered, ref long cacheHits, ref long skipped, ConcurrentQueue<string> samples)
    {
        try { AcceptFileInfo(stage, new FileInfo(path), settings, useCache, existingCache, engineFp, defVer, aiVer, toScan, ref totalDiscovered, ref cacheHits, ref skipped, samples); }
        catch { skipped++; }
    }

    private static bool AcceptFileInfo(string stage, FileInfo fi, AppSettings settings, bool useCache,
        Dictionary<string, ScanCacheEntry> existingCache, string engineFp, string defVer, string aiVer,
        List<(string Stage, string File, long Size, long MtimeTicks)> toScan, ref long totalDiscovered, ref long cacheHits, ref long skipped, ConcurrentQueue<string> samples)
    {
        try
        {
            long len = fi.Length;
            if (len > settings.MaxFileSizeBytes) { skipped++; Sample(samples, $"Size limit: {fi.FullName}"); return false; }
            long mtime = fi.LastWriteTimeUtc.Ticks;
            totalDiscovered++;
            if (useCache && existingCache.TryGetValue(fi.FullName, out ScanCacheEntry? ce) &&
                ce.Verdict == ThreatVerdict.NoThreatDetected &&
                ce.SizeBytes == len &&
                ce.LastWriteUtcTicks == mtime &&
                ce.EngineVersion == engineFp &&
                ce.DefinitionVersion == defVer &&
                ce.AiModelVersion == aiVer)
            {
                cacheHits++;
                return true;
            }
            toScan.Add((stage, fi.FullName, len, mtime));
            return true;
        }
        catch { skipped++; return false; }
    }

    private static int ComputeAdaptiveWorkers(AppSettings s)
    {
        if (s.GamingModeEnabled || s.BatterySaverModeEnabled) return 1;
        long totalMemMb = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / (1024 * 1024);
        int cpuCap = totalMemMb > 0 && totalMemMb < 6144 ? 2 : Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
        return Math.Clamp(s.MaxParallelScanWorkers, 1, cpuCap);
    }

    private static string[] PreNormalizeExclusions(IReadOnlyList<string> raw)
    {
        List<string> list = [];
        foreach (string e in raw)
        {
            if (string.IsNullOrWhiteSpace(e)) continue;
            if (PathGuard.TryNormalizePath(e, out string norm))
                list.Add(norm.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        }
        return list.ToArray();
    }

    private static bool IsFastExcluded(string path, string[] normExcl)
    {
        for (int i = 0; i < normExcl.Length; i++)
        {
            string ex = normExcl[i];
            if (path.Equals(ex, StringComparison.OrdinalIgnoreCase)) return true;
            if (path.Length > ex.Length && path.StartsWith(ex, StringComparison.OrdinalIgnoreCase) &&
                (path[ex.Length] == Path.DirectorySeparatorChar || path[ex.Length] == Path.AltDirectorySeparatorChar))
                return true;
        }
        return false;
    }

    private static bool IsAnalyzableExt(string ext) => ext.ToLowerInvariant() is ".exe" or ".dll" or ".sys" or ".scr" or ".com" or ".msi" or ".ps1" or ".vbs" or ".js" or ".bat" or ".cmd";
    private static void Sample(ConcurrentQueue<string> q, string m) { if (q.Count < 50) q.Enqueue(m); }
    private void Emit(IProgress<ScanProgressSnapshot>? p, ScanProgressSnapshot s) { p?.Report(s); ProgressChanged?.Invoke(this, s); }
}

public sealed class BehaviorMonitor
{
    private readonly record struct Sample(DateTimeOffset At, string Dir, bool ExtChanged);
    private readonly ConcurrentQueue<Sample> _events = new();
    private DateTimeOffset _lastAlert = DateTimeOffset.MinValue;
    public int RenameBurstThreshold { get; set; } = 25;
    public int ModifyBurstThreshold { get; set; } = 80;

    public BehaviorAlert? RecordFileEvent(string path, bool isRename, string? oldPath = null)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string dir = Path.GetDirectoryName(path) ?? path;
        bool extChanged = isRename && !string.IsNullOrEmpty(oldPath) && !string.Equals(Path.GetExtension(oldPath), Path.GetExtension(path), StringComparison.OrdinalIgnoreCase);
        _events.Enqueue(new(now, dir, extChanged));
        while (_events.TryPeek(out Sample old) && old.At < now.AddSeconds(-15)) _events.TryDequeue(out _);
        if (now - _lastAlert < TimeSpan.FromSeconds(30)) return null;

        Sample[] snap = _events.ToArray();
        int renames = snap.Count(e => e.ExtChanged);
        int dirs = snap.Select(e => e.Dir).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        bool dev = dir.Contains(@"\node_modules", StringComparison.OrdinalIgnoreCase) || dir.Contains(@"\obj\", StringComparison.OrdinalIgnoreCase) ||
                   dir.Contains(@"\bin\", StringComparison.OrdinalIgnoreCase) || dir.Contains(@"\.git\", StringComparison.OrdinalIgnoreCase) ||
                   dir.Contains(@"\OneDrive", StringComparison.OrdinalIgnoreCase);

        if (renames >= RenameBurstThreshold && dirs >= 2) { _lastAlert = now; return new(Guid.NewGuid().ToString("N"), now, "RapidExtensionRenameBurst", $"Detected {renames} extension-changing renames across {dirs} directories in 15s.", dir, renames, dev ? ThreatVerdict.Suspicious : ThreatVerdict.LikelyMalicious, dev); }
        if (snap.Length >= ModifyBurstThreshold && dirs >= 4) { _lastAlert = now; return new(Guid.NewGuid().ToString("N"), now, "HighVolumeModificationBurst", $"Observed {snap.Length} changes across {dirs} folders in 15s.", dir, snap.Length, ThreatVerdict.Suspicious, dev); }
        if (dir.Contains(@"\Start Menu\Programs\Startup", StringComparison.OrdinalIgnoreCase)) { _lastAlert = now; return new(Guid.NewGuid().ToString("N"), now, "StartupFolderModified", $"Startup folder changed: {Path.GetFileName(path)}.", dir, 1, ThreatVerdict.Suspicious, false); }
        return null;
    }
}

public static class SecurityServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldSecurity(this IServiceCollection services)
    {
        services.AddSingleton<ClamAvDaemonClient>();
        services.AddSingleton<ClamAvEngine>();
        services.AddSingleton<YaraEngine>();
        services.AddSingleton<StaticSignatureEngine>();
        services.AddSingleton<IScannerEngine>(sp => sp.GetRequiredService<StaticSignatureEngine>());
        services.AddSingleton<IScannerEngine>(sp => sp.GetRequiredService<ClamAvEngine>());
        services.AddSingleton<IScannerEngine>(sp => sp.GetRequiredService<YaraEngine>());
        services.AddSingleton<IScanOrchestrator, ScanOrchestrator>();
        services.AddSingleton<IAdvancedSecurityService, WindowsAdvancedSecurityService>();
        services.AddSingleton<BehaviorMonitor>();
        return services;
    }
}
