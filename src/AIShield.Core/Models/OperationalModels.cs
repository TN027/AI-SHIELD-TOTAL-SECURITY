namespace AIShield.Core.Models;

public sealed class ScheduledTaskItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public ScheduleTaskKind TaskKind { get; set; } = ScheduleTaskKind.QuickScan;
    public ScheduleFrequency Frequency { get; set; } = ScheduleFrequency.EveryDay;
    public int CustomIntervalMinutes { get; set; } = 1440;
    public TimeOnly? TimeOfDay { get; set; }
    public List<DayOfWeek> DaysOfWeek { get; set; } = [];
    public List<string> CustomTargetPaths { get; set; } = [];
    public bool IsEnabled { get; set; } = true;
    public bool IsSuspended { get; set; }
    public DateTimeOffset? SuspendedUntilUtc { get; set; }
    public bool RunWhenIdleOnly { get; set; }
    public bool RunOnlyOnAcPower { get; set; }
    public bool PauseDuringHeavyLoadOrGaming { get; set; } = true;
    public bool SkipWhenBatteryLow { get; set; } = true;
    public bool RunMissedTaskAfterStartup { get; set; } = true;
    public DateTimeOffset? LastRunUtc { get; set; }
    public string LastResult { get; set; } = "Never run";
    public DateTimeOffset? NextRunUtc { get; set; }
}

public sealed record ScheduledTaskExecutionResult(string TaskId, bool Executed, bool Deferred, string Summary, DateTimeOffset TimestampUtc);

public sealed record ActivityLogEntry(
    string Id,
    DateTimeOffset TimestampUtc,
    ActivityCategory Category,
    ActivitySeverity Severity,
    string Title,
    string Details,
    string? RelatedPath = null);

public sealed record DefinitionUpdateResult(
    bool Succeeded,
    bool Updated,
    string Version,
    long DatabaseFileCount,
    long BytesDownloaded,
    int Attempts,
    string Message,
    DateTimeOffset CheckedAtUtc);

public sealed record AppUpdateInfo(
    bool CheckSucceeded,
    bool UpdateAvailable,
    string CurrentVersion,
    string LatestVersion,
    string ReleaseUrl,
    string ReleaseNotesSummary,
    string? ExpectedSha256,
    bool IsSignedRelease,
    bool UnattendedInstallAllowed,
    string Message);

public sealed record FirewallProfileStatus(string ProfileName, bool Enabled, string DefaultInboundAction, string DefaultOutboundAction);
public sealed record FirewallRuleInfo(string Name, string DisplayName, string Direction, string Action, bool Enabled, string Profile, bool IsManagedByAIShield);
public sealed record ManagedFirewallRuleRecord(string Id, string RuleName, string DisplayName, string Direction, string Action, string ProgramPath, DateTimeOffset CreatedAtUtc, bool IsActive);
public sealed record FirewallStatusSnapshot(bool IsAvailable, IReadOnlyList<FirewallProfileStatus> Profiles, IReadOnlyList<FirewallRuleInfo> Rules, string Details);

public sealed record WebReputationResult(string TargetUrl, bool IsSuspicious, string RiskLevel, bool UsedOnlineLookup, string Summary, IReadOnlyList<string> Indicators, string? ReferenceUrl = null);
public sealed record NetworkProtectionStatus(bool BrowserExtensionInstalled, bool UrlReputationConfigured, bool HasActiveInternet, string Summary);

public sealed record RecoveryOperationResult(RecoveryOperationKind Kind, bool Succeeded, bool RequiresAdmin, int ExitCode, int RepairedItemsDetected, string Summary, string OutputExcerpt, DateTimeOffset CompletedAtUtc);

public sealed record BehaviorAlert(string Id, DateTimeOffset DetectedAtUtc, string RuleName, string Summary, string AffectedDirectory, int EventCount, ThreatVerdict Severity, bool IsLikelyBenignDevActivity);

public sealed record IpcRequest
{
    public string RequestId { get; init; } = Guid.NewGuid().ToString("N");
    public IpcCommandType Command { get; init; }
    public string? TargetPath { get; init; }
    public string? EntryId { get; init; }
    public ScanType? ScanType { get; init; }
    public bool? BoolValue { get; init; }
    public int? IntValue { get; init; }
    public IReadOnlyList<string>? Paths { get; init; }
    public string? JsonPayload { get; init; }
}

public sealed record IpcResponse
{
    public string RequestId { get; init; } = string.Empty;
    public bool Success { get; init; }
    public bool Unauthorized { get; init; }
    public string Message { get; init; } = string.Empty;
    public string? JsonPayload { get; init; }
}

public sealed record ServiceStatusSnapshot(
    bool IsRunning,
    bool RealTimeEnabled,
    bool BehaviorMonitorEnabled,
    bool GamingMode,
    bool BatterySaverMode,
    int WatchedFolderCount,
    long RealTimeEventsProcessed,
    long RealTimeThreatsDetected,
    long WatcherOverflowRecoveries,
    ScanStatus CurrentScanStatus,
    string CurrentScanMessage,
    DateTimeOffset? LastDefinitionCheckUtc,
    DateTimeOffset StartedAtUtc);
