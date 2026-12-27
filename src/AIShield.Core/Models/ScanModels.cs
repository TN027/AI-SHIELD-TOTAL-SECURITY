namespace AIShield.Core.Models;

public sealed record ScanRequest(
    ScanType ScanType,
    IReadOnlyList<string> TargetPaths,
    bool IncludeArchives = true,
    bool RunAiAnalysis = true,
    bool UseDefenderWhenAvailable = true,
    string InitiatedBy = "User");

public sealed class ScanFinding
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string ScanId { get; init; } = string.Empty;
    public string FilePath { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long FileSizeBytes { get; init; }
    public ThreatVerdict Verdict { get; set; } = ThreatVerdict.NoThreatDetected;
    public DetectionEngine PrimaryEngine { get; init; } = DetectionEngine.None;
    public IReadOnlyList<DetectionEngine> ReportingEngines { get; init; } = [];
    public string ThreatName { get; init; } = string.Empty;
    public double Confidence { get; init; }
    public bool IsProtectedSystemFile { get; init; }
    public bool RequiresAdditionalVerification { get; init; }
    public string RecommendedAction { get; init; } = "No action required.";
    public IReadOnlyList<string> Reasons { get; init; } = [];
    public DateTimeOffset DetectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string RemediationStatus { get; set; } = "Pending";
}

public sealed record ScanProgressSnapshot(
    string ScanId,
    ScanType ScanType,
    ScanStatus Status,
    string CurrentStage,
    string CurrentFile,
    long ScannedFiles,
    long CacheHits,
    long TotalDiscoveredFiles,
    bool IsIndeterminate,
    long SkippedFiles,
    long ThreatCount,
    double FilesPerSecond,
    TimeSpan Elapsed,
    TimeSpan? EstimatedRemaining,
    string StatusMessage);

public sealed record ScanCacheEntry(
    string FilePath,
    long SizeBytes,
    long LastWriteUtcTicks,
    string Sha256,
    string EngineVersion,
    string DefinitionVersion,
    string AiModelVersion,
    ThreatVerdict Verdict,
    DateTimeOffset CachedAtUtc);

public sealed class ScanReport
{
    public string ScanId { get; init; } = Guid.NewGuid().ToString("N");
    public ScanType ScanType { get; init; }
    public ScanStatus Status { get; set; } = ScanStatus.Idle;
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public TimeSpan Duration { get; set; }
    public IReadOnlyList<string> TargetPaths { get; init; } = [];
    public long FilesScanned { get; set; }
    public long FilesSkipped { get; set; }
    public long CacheHits { get; set; }
    public long ThreatsDetected { get; set; }
    public long BytesScanned { get; set; }
    public double FilesPerSecond => Duration.TotalSeconds > 0 ? Math.Round((FilesScanned + CacheHits) / Duration.TotalSeconds, 1) : 0;
    public IReadOnlyList<string> EnginesUsed { get; set; } = [];
    public List<ScanFinding> Findings { get; init; } = [];
    public List<string> SkippedReasonsSample { get; init; } = [];
    public List<string> EngineErrors { get; init; } = [];
    public string? ErrorMessage { get; set; }
    public string InitiatedBy { get; init; } = "User";
}

public sealed record SelfTestItem(
    string Component,
    SelfTestStatus Status,
    string Details,
    long DurationMs);

public sealed record ProtectionSelfTestReport(
    DateTimeOffset ExecutedAtUtc,
    IReadOnlyList<SelfTestItem> Items,
    int PassCount,
    int FailCount,
    int UnavailableCount,
    int NotVerifiedCount,
    string Summary);

public sealed record EngineHealthStatus(DetectionEngine Engine, string Name, bool IsAvailable, string Version, string Details, string? ExecutablePath = null);
public sealed record DefinitionStatus(bool IsAvailable, bool IsOutdated, string Version, DateTimeOffset? LastUpdatedUtc, long DatabaseFileCount, string Source, string Details);
public sealed record DefenderStatus(bool IsAvailable, bool AntivirusEnabled, bool RealTimeProtectionEnabled, bool BehaviorMonitorEnabled, string AntivirusSignatureVersion, DateTimeOffset? SignatureLastUpdatedUtc, string EngineVersion, string Details);
public sealed record SecuritySummaryStats(int TotalScans, int TotalThreatsDetected, int QuarantinedOrBlocked, int SuccessfullyRepairedFiles);

public sealed class QuarantineEntry
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string OriginalPath { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string VaultFileName { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long FileSizeBytes { get; init; }
    public string ThreatName { get; init; } = string.Empty;
    public string DetectionReason { get; init; } = string.Empty;
    public DetectionEngine DetectionEngine { get; init; }
    public DateTimeOffset QuarantinedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public QuarantineStatus Status { get; set; } = QuarantineStatus.Quarantined;
    public DateTimeOffset? StatusChangedAtUtc { get; set; }
    public string? Notes { get; set; }
}

public sealed record QuarantineOperationResult(bool Succeeded, QuarantineEntry? Entry, string Message, bool RequiresDefenderRemediation = false);
