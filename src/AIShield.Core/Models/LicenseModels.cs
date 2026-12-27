namespace AIShield.Core.Models;

public enum LicenseStatusKind
{
    Checking,
    Unactivated,
    PendingApproval,
    Active,
    OfflineCachedValid,
    Expired,
    Suspended,
    Revoked,
    DeviceMismatch,
    Error
}

public sealed class LocalLicenseRecord
{
    public string LicenseKey { get; set; } = string.Empty;
    public string CustomerName { get; set; } = string.Empty;
    public string PlanType { get; set; } = string.Empty;
    public string Status { get; set; } = "unactivated";
    public string DeviceId { get; set; } = string.Empty;
    public string DeviceLabel { get; set; } = string.Empty;
    public DateTimeOffset? ExpiresAtUtc { get; set; }
    public DateTimeOffset? LastVerifiedAtUtc { get; set; }
    public string SignedToken { get; set; } = string.Empty;
    public string SupportWhatsApp { get; set; } = "+91 6353017537";
}

public sealed record LicenseActionResult(
    bool Ok,
    LicenseStatusKind Status,
    string Code,
    string Message,
    LocalLicenseRecord? Record = null,
    string? RequestId = null);
