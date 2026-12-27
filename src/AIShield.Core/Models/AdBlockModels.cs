namespace AIShield.Core.Models;

public sealed class AdBlockPolicy
{
    public bool AdBlockingEnabled { get; set; } = true;
    public bool TrackerBlockingEnabled { get; set; } = true;
    public bool PhishingDomainBlockingEnabled { get; set; } = true;
    public bool SystemWideBlockingEnabled { get; set; }
    public bool UseLocalDnsProxy { get; set; } = true;
    public bool RegionalFiltersEnabled { get; set; }
    public bool AnnoyanceCookieFilteringEnabled { get; set; }
    public bool IsPaused { get; set; }
    public DateTimeOffset? PausedUntilUtc { get; set; }
    public List<string> AllowedDomains { get; set; } = [];
    public List<string> CustomBlockedDomains { get; set; } = [];
    public DateTimeOffset? LastFilterUpdateUtc { get; set; }
    public string FilterVersion { get; set; } = "Baseline v1.3";
    public bool DetailedBrowsingLogsEnabled { get; set; } = false;
}

public sealed record AdBlockFilterListInfo(
    string Id,
    string Name,
    string Category,
    string License,
    string Url,
    bool IsEnabled,
    int DomainCount,
    DateTimeOffset? LastUpdatedUtc,
    string Status);

public sealed record BrowserProtectionStatus(
    string BrowserName,
    bool IsInstalled,
    bool ExtensionInstalled,
    bool ExtensionEnabled,
    string AdProtectionStatus,
    string PhishingProtectionStatus,
    string LastSyncText,
    string Notes);

public sealed record AdBlockEventRecord(
    string Id,
    DateTimeOffset TimestampUtc,
    string Domain,
    string Category,
    string Source,
    string ActionTaken);

public sealed record AdBlockDashboardSnapshot(
    bool BrowserExtensionActive,
    bool SystemWideActive,
    int AdsBlockedCount,
    int TrackersBlockedCount,
    int MaliciousBlockedCount,
    int TotalRuleDomains,
    string FilterVersion,
    DateTimeOffset? LastFilterUpdateUtc,
    bool VpnOrSpecialNetworkDetected,
    string NetworkNotice,
    IReadOnlyList<AdBlockFilterListInfo> FilterLists,
    IReadOnlyList<BrowserProtectionStatus> Browsers,
    bool DnsFilteringActive = false,
    string FilteringMode = "Off",
    string DnsCompatibilityStatus = "Not Active",
    int UniqueBlockedDomainsCount = 0,
    string UpstreamDnsSummary = "System default");

public sealed record AdBlockTestResult(
    bool Success,
    string ProbeDomain,
    bool WasBlocked,
    string ResolvedAddress,
    string AllowedProbeDomain,
    bool AllowedResolvedCleanly,
    long LatencyMs,
    string Message);

public sealed record FolderSizeSummary(string Name, string Path, long SizeBytes, long FileCount);

public sealed record LargeFileEntry(string FileName, string FullPath, long SizeBytes, string Extension);

public sealed record DuplicateFileEntry(string FullPath, string FileName, long SizeBytes, string Sha256, bool IsSelectedForDelete = false);

public sealed record DuplicateFileGroup(string Sha256, long FileSizeBytes, IReadOnlyList<DuplicateFileEntry> Files)
{
    public long ReclaimableBytes => Files.Count > 1 ? FileSizeBytes * (Files.Count - 1) : 0;
}

public sealed record StorageAnalysisReport(
    DateTimeOffset AnalyzedAtUtc,
    string DriveName,
    long TotalBytes,
    long UsedBytes,
    long FreeBytes,
    IReadOnlyList<FolderSizeSummary> Folders,
    IReadOnlyList<LargeFileEntry> LargeFiles,
    IReadOnlyList<DuplicateFileGroup> Duplicates,
    string Summary);
