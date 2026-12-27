using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace AIShield.Infrastructure;

public sealed class LicenseService : ILicenseService
{
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("AIShieldTotalSecurity.License.v1");
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _cachePath;
    private readonly DataProtectionScope _scope;
    private readonly string _serverBaseUrl;
    private readonly HttpClient _http;
    private readonly ILogger<LicenseService> _logger;
    private readonly object _fileLock = new();
    private string? _cachedDeviceId;

    public LicenseService(AIShieldStorageOptions options, ILogger<LicenseService> logger)
        : this(options, logger, new HttpClient { Timeout = TimeSpan.FromSeconds(10) }, AIShieldPaths.LicenseServerUrl)
    {
    }

    public LicenseService(AIShieldStorageOptions options, ILogger<LicenseService> logger, HttpClient httpClient, string serverBaseUrl)
    {
        _logger = logger;
        _http = httpClient;
        _serverBaseUrl = serverBaseUrl.TrimEnd('/');
        string configDir = Path.Combine(options.DataRoot, "Config");
        Directory.CreateDirectory(configDir);
        _cachePath = Path.Combine(configDir, "license.dat");
        _scope = options.UseMachineDpapiScope ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser;
    }

    public string GetDeviceId()
    {
        if (_cachedDeviceId is not null) return _cachedDeviceId;
        string raw = ReadWindowsMachineGuid() + "|" + Environment.MachineName.Trim().ToUpperInvariant() + "|AIShield.v1";
        _cachedDeviceId = ComputeDeviceHash(raw);
        return _cachedDeviceId;
    }

    public string GetDeviceLabel()
    {
        string name = string.IsNullOrWhiteSpace(Environment.MachineName) ? "Windows-PC" : Environment.MachineName;
        return $"{name} (Win {Environment.OSVersion.Version.Major}.{Environment.OSVersion.Version.Minor})";
    }

    public static string ComputeDeviceHash(string seed)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    public static string NormalizeLicenseKey(string? raw)
    {
        return (raw ?? string.Empty).Trim().ToUpperInvariant();
    }

    public static LicenseActionResult ValidateCachedRecord(LocalLicenseRecord? record, string currentDeviceId, DateTimeOffset nowUtc)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.LicenseKey))
        {
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "UNACTIVATED",
                $"Enter an approved license key or submit an activation request. WhatsApp support: {AIShieldPaths.WhatsAppSupportDisplay}");
        }

        if (!string.Equals(record.DeviceId, currentDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new LicenseActionResult(false, LicenseStatusKind.DeviceMismatch, "DEVICE_MISMATCH",
                $"This license is bound to a different PC (1 license per PC). Request a PC transfer or contact {AIShieldPaths.WhatsAppSupportDisplay}.", record);
        }

        string status = (record.Status ?? string.Empty).Trim().ToLowerInvariant();
        if (status == "revoked")
            return new LicenseActionResult(false, LicenseStatusKind.Revoked, "REVOKED", "This license has been revoked by the administrator.", record);
        if (status == "suspended")
            return new LicenseActionResult(false, LicenseStatusKind.Suspended, "SUSPENDED", $"This license is suspended. Contact {AIShieldPaths.WhatsAppSupportDisplay}.", record);
        if (status == "pending")
            return new LicenseActionResult(false, LicenseStatusKind.PendingApproval, "PENDING_APPROVAL", $"Your license is awaiting manual administrator approval. WhatsApp: {AIShieldPaths.WhatsAppSupportDisplay}", record);
        if (status == "expired")
            return new LicenseActionResult(false, LicenseStatusKind.Expired, "EXPIRED", $"Your license has expired. Contact {AIShieldPaths.WhatsAppSupportDisplay} to renew.", record);
        if (status != "active")
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "UNACTIVATED", "License activation is required to use AI Shield Total Security.", record);

        bool isLifetime = string.Equals(record.PlanType, "lifetime", StringComparison.OrdinalIgnoreCase);
        if (!isLifetime && record.ExpiresAtUtc.HasValue && record.ExpiresAtUtc.Value <= nowUtc)
        {
            return new LicenseActionResult(false, LicenseStatusKind.Expired, "EXPIRED",
                $"License expired on {record.ExpiresAtUtc.Value:yyyy-MM-dd}. Contact {AIShieldPaths.WhatsAppSupportDisplay} to renew.", record);
        }

        if (string.IsNullOrWhiteSpace(record.SignedToken))
        {
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "NO_TOKEN",
                "Local license cache is missing its signed verification token. Please reactivate online.", record);
        }

        return new LicenseActionResult(true, LicenseStatusKind.OfflineCachedValid, "OFFLINE_VALID",
            isLifetime
                ? "Verified offline (Lifetime license bound to this PC)."
                : $"Verified offline (valid until {record.ExpiresAtUtc:yyyy-MM-dd}).",
            record);
    }

    public Task<LocalLicenseRecord?> GetCachedAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(LoadCache());

    public async Task<LicenseActionResult> VerifyStartupAsync(CancellationToken cancellationToken = default)
    {
        string deviceId = GetDeviceId();
        LocalLicenseRecord? cached = LoadCache();
        if (cached is null || string.IsNullOrWhiteSpace(cached.LicenseKey))
        {
            return ValidateCachedRecord(null, deviceId, DateTimeOffset.UtcNow);
        }

        if (!string.Equals(cached.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase))
        {
            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow);
        }

        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"{_serverBaseUrl}/api/v1/verify",
                new { licenseKey = cached.LicenseKey, deviceId },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                LocalLicenseRecord updated = ToRecord(payload, deviceId);
                SaveCache(updated);
                return new LicenseActionResult(true, LicenseStatusKind.Active, "ACTIVE",
                    updated.PlanType.Equals("lifetime", StringComparison.OrdinalIgnoreCase)
                        ? "License verified — Lifetime access active."
                        : $"License verified — valid until {updated.ExpiresAtUtc:yyyy-MM-dd}.",
                    updated);
            }

            if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Conflict)
            {
                string code = (payload?.Code ?? "INVALID").ToUpperInvariant();
                cached.Status = code switch
                {
                    "EXPIRED" => "expired",
                    "SUSPENDED" => "suspended",
                    "REVOKED" => "revoked",
                    "PENDING" or "PENDING_APPROVAL" => "pending",
                    "NOT_FOUND" => "unactivated",
                    _ => cached.Status
                };
                if (code is "NOT_FOUND" or "DEVICE_MISMATCH")
                {
                    cached.SignedToken = string.Empty;
                }
                cached.LastVerifiedAtUtc = DateTimeOffset.UtcNow;
                SaveCache(cached);

                LicenseStatusKind kind = code switch
                {
                    "EXPIRED" => LicenseStatusKind.Expired,
                    "SUSPENDED" => LicenseStatusKind.Suspended,
                    "REVOKED" => LicenseStatusKind.Revoked,
                    "DEVICE_MISMATCH" => LicenseStatusKind.DeviceMismatch,
                    "PENDING" or "PENDING_APPROVAL" => LicenseStatusKind.PendingApproval,
                    _ => LicenseStatusKind.Unactivated
                };
                return new LicenseActionResult(false, kind, code,
                    payload?.Message ?? $"License verification rejected ({code}).", cached);
            }

            // Transient 5xx — fall back to strict offline check
            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogDebug(ex, "License server unreachable during startup verify; checking offline cache.");
            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow);
        }
    }

    public async Task<LicenseActionResult> ActivateAsync(string licenseKey, CancellationToken cancellationToken = default)
    {
        string key = NormalizeLicenseKey(licenseKey);
        if (key.Length < 10)
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "INVALID_KEY", "Enter a valid license key (example: AISH-XXXX-XXXX-XXXX-XXXX).");

        string deviceId = GetDeviceId();
        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"{_serverBaseUrl}/api/v1/activate",
                new { licenseKey = key, deviceId, deviceLabel = GetDeviceLabel() },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                LocalLicenseRecord rec = ToRecord(payload, deviceId);
                SaveCache(rec);
                return new LicenseActionResult(true, LicenseStatusKind.Active, "ACTIVE",
                    $"Activated successfully for {rec.CustomerName} ({rec.PlanType}).", rec);
            }

            string code = (payload?.Code ?? "ERROR").ToUpperInvariant();
            LicenseStatusKind kind = code switch
            {
                "PENDING_APPROVAL" => LicenseStatusKind.PendingApproval,
                "EXPIRED" => LicenseStatusKind.Expired,
                "SUSPENDED" => LicenseStatusKind.Suspended,
                "REVOKED" => LicenseStatusKind.Revoked,
                "DEVICE_MISMATCH" => LicenseStatusKind.DeviceMismatch,
                _ => LicenseStatusKind.Error
            };
            return new LicenseActionResult(false, kind, code, payload?.Message ?? $"Activation failed (HTTP {(int)resp.StatusCode}).");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogWarning(ex, "License activation request failed.");
            return new LicenseActionResult(false, LicenseStatusKind.Error, "NETWORK_ERROR",
                $"Could not reach AI Shield license server. Check internet connection or contact WhatsApp {AIShieldPaths.WhatsAppSupportDisplay}.");
        }
    }

    public async Task<LicenseActionResult> RequestManualApprovalAsync(
        string customerName, string email, string phone, string? optionalLicenseKey, CancellationToken cancellationToken = default)
    {
        string name = (customerName ?? string.Empty).Trim();
        if (name.Length < 2)
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "INVALID_NAME", "Please enter your full name (at least 2 characters).");

        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"{_serverBaseUrl}/api/v1/request-activation",
                new
                {
                    customerName = name,
                    customerEmail = (email ?? string.Empty).Trim(),
                    customerPhone = (phone ?? string.Empty).Trim(),
                    licenseKey = NormalizeLicenseKey(optionalLicenseKey),
                    deviceId = GetDeviceId(),
                    deviceLabel = GetDeviceLabel(),
                    appVersion = AIShieldPaths.CurrentVersion
                },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                return new LicenseActionResult(true, LicenseStatusKind.PendingApproval, "PENDING_APPROVAL",
                    payload.Message ?? $"Request submitted. For faster approval, message WhatsApp {AIShieldPaths.WhatsAppSupportDisplay}.",
                    RequestId: payload.RequestId);
            }
            return new LicenseActionResult(false, LicenseStatusKind.Error, "REQUEST_FAILED",
                payload?.Message ?? $"Could not submit request (HTTP {(int)resp.StatusCode}).");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new LicenseActionResult(false, LicenseStatusKind.Error, "NETWORK_ERROR",
                $"Could not reach license server. Message WhatsApp {AIShieldPaths.WhatsAppSupportDisplay} with your Device ID.");
        }
    }

    public async Task<LicenseActionResult> RequestTransferAsync(string licenseKey, string reason, CancellationToken cancellationToken = default)
    {
        string key = NormalizeLicenseKey(licenseKey);
        if (key.Length < 10)
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "INVALID_KEY", "Enter your existing license key to request a PC transfer.");

        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"{_serverBaseUrl}/api/v1/request-transfer",
                new
                {
                    licenseKey = key,
                    newDeviceId = GetDeviceId(),
                    newDeviceLabel = GetDeviceLabel(),
                    reason = string.IsNullOrWhiteSpace(reason) ? "User requested PC transfer" : reason.Trim()
                },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                return new LicenseActionResult(true, LicenseStatusKind.PendingApproval, "TRANSFER_REQUESTED",
                    payload.Message ?? "PC transfer request submitted for administrator approval.");
            }
            return new LicenseActionResult(false, LicenseStatusKind.Error, "TRANSFER_FAILED",
                payload?.Message ?? $"Transfer request failed (HTTP {(int)resp.StatusCode}).");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new LicenseActionResult(false, LicenseStatusKind.Error, "NETWORK_ERROR",
                $"Could not reach license server. Contact WhatsApp {AIShieldPaths.WhatsAppSupportDisplay}.");
        }
    }

    public Task ClearLocalAsync(CancellationToken cancellationToken = default)
    {
        lock (_fileLock)
        {
            try { if (File.Exists(_cachePath)) File.Delete(_cachePath); } catch { }
        }
        return Task.CompletedTask;
    }

    private LocalLicenseRecord ToRecord(ServerLicenseResponse p, string deviceId)
    {
        DateTimeOffset? exp = null;
        if (!string.IsNullOrWhiteSpace(p.ExpiresAt) && DateTimeOffset.TryParse(p.ExpiresAt, out DateTimeOffset parsed))
            exp = parsed.ToUniversalTime();

        return new LocalLicenseRecord
        {
            LicenseKey = NormalizeLicenseKey(p.LicenseKey),
            CustomerName = p.CustomerName ?? "Licensed User",
            PlanType = p.PlanType ?? "custom",
            Status = (p.Status ?? "active").ToLowerInvariant(),
            DeviceId = string.IsNullOrWhiteSpace(p.DeviceId) ? deviceId : p.DeviceId.ToLowerInvariant(),
            DeviceLabel = GetDeviceLabel(),
            ExpiresAtUtc = exp,
            LastVerifiedAtUtc = DateTimeOffset.UtcNow,
            SignedToken = p.SignedToken ?? string.Empty,
            SupportWhatsApp = p.SupportWhatsApp ?? AIShieldPaths.WhatsAppSupportDisplay
        };
    }

    private LocalLicenseRecord? LoadCache()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_cachePath)) return null;
            try
            {
                byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(_cachePath), DpapiEntropy, _scope);
                return JsonSerializer.Deserialize<LocalLicenseRecord>(plain, JsonOpts);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Could not decrypt cached license file; requiring re-activation.");
                return null;
            }
        }
    }

    private void SaveCache(LocalLicenseRecord record)
    {
        lock (_fileLock)
        {
            string? dir = Path.GetDirectoryName(_cachePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            byte[] enc = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(record, JsonOpts), DpapiEntropy, _scope);
            string tmp = _cachePath + ".tmp";
            File.WriteAllBytes(tmp, enc);
            File.Move(tmp, _cachePath, overwrite: true);
        }
    }

    private static string ReadWindowsMachineGuid()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
            string? guid = key?.GetValue("MachineGuid")?.ToString();
            if (!string.IsNullOrWhiteSpace(guid)) return guid.Trim().ToLowerInvariant();
        }
        catch { }
        return Environment.OSVersion.VersionString;
    }

    private sealed class ServerLicenseResponse
    {
        public bool Ok { get; set; }
        public string? Code { get; set; }
        public string? Status { get; set; }
        public string? Message { get; set; }
        public string? RequestId { get; set; }
        public string? LicenseKey { get; set; }
        public string? CustomerName { get; set; }
        public string? PlanType { get; set; }
        public string? ExpiresAt { get; set; }
        public string? DeviceId { get; set; }
        public string? SignedToken { get; set; }
        [JsonPropertyName("supportWhatsApp")]
        public string? SupportWhatsApp { get; set; }
    }
}
