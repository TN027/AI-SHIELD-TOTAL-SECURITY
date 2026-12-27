namespace AIShield.Core.Models;

public sealed record DatabaseHealthResult(
    DatabaseHealthState State,
    string DatabasePath,
    bool CanWrite,
    int SchemaVersion,
    string Message);

public sealed record HealthCheckItem(
    string Id,
    string Area,
    string Title,
    HealthCheckStatus Status,
    string Summary,
    string RecommendedAction,
    bool CanAutoFix,
    bool IsSelectedForFix = false);

public sealed record HealthCheckReport(
    DateTimeOffset CheckedAtUtc,
    IReadOnlyList<HealthCheckItem> Items,
    int HealthyCount,
    int AttentionCount,
    int CriticalCount,
    int UnavailableCount,
    int ScorePercent,
    string ScoreFormula,
    string Summary);

public sealed record ExploitProtectionStatus(
    bool IsAvailable,
    string DepPolicy,
    string AslrBottomUp,
    string SehopPolicy,
    string CfgPolicy,
    string Summary,
    DateTimeOffset CheckedAtUtc);

public sealed record RansomwareProtectionStatus(
    bool IsAvailable,
    string ControlledFolderAccessMode,
    IReadOnlyList<string> ProtectedFolders,
    string Summary,
    DateTimeOffset CheckedAtUtc);

public sealed record OfflineScanReadiness(
    bool IsSupported,
    bool WinReEnabled,
    bool DefenderAvailable,
    bool BitLockerDetected,
    string Summary);

public sealed class ParentalPolicy
{
    public bool Enabled { get; set; }
    public bool HasPinConfigured { get; set; }
    public string PinHashBase64 { get; set; } = string.Empty;
    public string PinSaltBase64 { get; set; } = string.Empty;
    public int FailedPinAttempts { get; set; }
    public DateTimeOffset? LockoutUntilUtc { get; set; }
    public List<string> SelectedChildAccounts { get; set; } = [];
    public List<string> BlockedDomains { get; set; } = [];
    public List<string> AllowedDomains { get; set; } = [];
    public List<string> RestrictedApplications { get; set; } = [];
    public int DailyLimitMinutes { get; set; } = 120;
    public string WeekdayAllowedStart { get; set; } = "15:00";
    public string WeekdayAllowedEnd { get; set; } = "20:00";
    public string WeekendAllowedStart { get; set; } = "09:00";
    public string WeekendAllowedEnd { get; set; } = "21:00";
    public DateTimeOffset? TempExceptionUntilUtc { get; set; }
    public string Notes { get; set; } = "Standard Windows child accounts are recommended for enforceable restrictions. DNS/hosts filtering does not block every encrypted HTTPS URL path; browser extensions are not bundled.";
}

public sealed record ParentalPinResult(bool Success, bool IsLockedOut, int RemainingAttempts, string Message);

public sealed record WindowsPrivacyCheckResult(
    string SettingName,
    string Status,
    string Recommendation);
