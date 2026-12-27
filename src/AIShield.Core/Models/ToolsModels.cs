namespace AIShield.Core.Models;

public sealed class CleanerCategoryItem
{
    public CleanerCategoryKind Kind { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public bool IsSelected { get; set; }
    public bool RequiresSeparateConfirmation { get; init; }
    public bool RequiresAdmin { get; init; }
    public long SizeBytes { get; set; }
    public int FileCount { get; set; }
    public int SkippedCount { get; set; }
}

public sealed record CleanerFileCandidate(
    CleanerCategoryKind Category,
    string FullPath,
    long SizeBytes,
    DateTimeOffset LastWriteUtc);

public sealed class CleanerAnalysisResult
{
    public List<CleanerCategoryItem> Categories { get; init; } = [];
    public List<CleanerFileCandidate> Candidates { get; init; } = [];
    public long TotalReclaimableBytes => Categories.Sum(c => c.SizeBytes);
    public int TotalFileCount => Categories.Sum(c => c.FileCount);
    public List<string> Notes { get; init; } = [];
    public DateTimeOffset AnalyzedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record CleanerRunResult(
    bool Succeeded,
    long BytesReclaimed,
    int FilesDeleted,
    int FilesSkipped,
    int Errors,
    TimeSpan Duration,
    IReadOnlyList<string> SampleNotes);

public sealed record CleanerHistoryEntry(
    string Id,
    DateTimeOffset RunAtUtc,
    IReadOnlyList<CleanerCategoryKind> Categories,
    long BytesReclaimed,
    int FilesDeleted,
    int FilesSkipped,
    string InitiatedBy);

public sealed class StartupItem
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Command { get; init; } = string.Empty;
    public string Location { get; init; } = string.Empty;
    public string Scope { get; init; } = "CurrentUser";
    public bool IsEnabled { get; set; }
    public bool IsEssentialWindowsComponent { get; init; }
    public string ImpactEstimate { get; init; } = "Standard";
    public string Publisher { get; init; } = "Unknown";
}

public sealed record StartupChangeRecord(
    string Id,
    string StartupItemId,
    string Name,
    string Location,
    string PreviousValue,
    bool WasEnabled,
    DateTimeOffset ChangedAtUtc,
    bool CanUndo);

public sealed record StorageVolumeInfo(string Name, string Label, string DriveType, long TotalBytes, long FreeBytes)
{
    public double UsedPercent => TotalBytes > 0 ? Math.Round((TotalBytes - FreeBytes) * 100.0 / TotalBytes, 1) : 0;
}

public sealed record ProcessUsageInfo(int ProcessId, string Name, double WorkingSetMb, double CpuSeconds, bool IsHighResource);

public sealed record SystemResourceSnapshot(
    double CpuUsagePercent,
    long TotalMemoryBytes,
    long AvailableMemoryBytes,
    double DiskActivePercent,
    bool HasBattery,
    int BatteryPercent,
    bool IsOnAcPower,
    IReadOnlyList<StorageVolumeInfo> Volumes,
    IReadOnlyList<ProcessUsageInfo> TopProcesses,
    DateTimeOffset CapturedAtUtc)
{
    public double MemoryUsedPercent => TotalMemoryBytes > 0
        ? Math.Round((TotalMemoryBytes - AvailableMemoryBytes) * 100.0 / TotalMemoryBytes, 1)
        : 0;
}

public sealed record PowerPlanInfo(string Guid, string Name, bool IsActive);
public sealed record OptimizationRecommendation(string Title, string Category, string Description, string Impact, bool IsSafeAction);
