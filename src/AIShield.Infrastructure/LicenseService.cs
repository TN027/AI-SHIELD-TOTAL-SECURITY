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
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("AIShieldTotalSecurity.License.v2");
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _cachePath;
    private readonly DataProtectionScope _scope;
    private readonly string _serverBaseUrl;
    private readonly string _publicKeySpkiBase64;
    private readonly HttpClient _http;
    private readonly ILogger<LicenseService> _logger;
    private readonly object _fileLock = new();
    private string? _cachedDeviceId;

    public LicenseService(AIShieldStorageOptions options, ILogger<LicenseService> logger)
        : this(options, logger, new HttpClient { Timeout = TimeSpan.FromSeconds(10) }, AIShieldPaths.LicenseServerUrl, AIShieldPaths.LicensePublicKeySpkiBase64)
    {
    }

    public LicenseService(AIShieldStorageOptions options, ILogger<LicenseService> logger, HttpClient httpClient, string serverBaseUrl, string publicKeySpkiBase64)
    {
        _logger = logger;
        _http = httpClient;
        _serverBaseUrl = serverBaseUrl.TrimEnd('/');
        _publicKeySpkiBase64 = publicKeySpkiBase64.Trim();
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
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(seed))).ToLowerInvariant();

    public static string NormalizeLicenseKey(string? raw)
        => (raw ?? string.Empty).Trim().ToUpperInvariant().Replace(" ", string.Empty);

    public static bool VerifyEntitlementSignature(string signedToken, string expectedDeviceId, string spkiPublicKeyBase64, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(signedToken) || string.IsNullOrWhiteSpace(spkiPublicKeyBase64))
            return false;

        string[] parts = signedToken.Split('.');
        if (parts.Length != 2) return false;

        try
        {
            byte[] pubBytes = Convert.FromBase64String(spkiPublicKeyBase64.Trim());
            byte[] sigBytes = FromBase64Url(parts[1]);
            byte[] signedBytes = Encoding.UTF8.GetBytes(parts[0]);

            using ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(pubBytes, out _);
            if (!ecdsa.VerifyData(signedBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return false;

            using JsonDocument doc = JsonDocument.Parse(FromBase64Url(parts[0]));
            JsonElement root = doc.RootElement;
            string? status = root.TryGetProperty("status", out var sProp) ? sProp.GetString() : null;
            string? deviceId = root.TryGetProperty("deviceId", out var dProp) ? dProp.GetString() : null;
            string? plan = root.TryGetProperty("plan", out var pProp) ? pProp.GetString() : null;

            if (!string.Equals(status, "active", StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.Equals(deviceId, expectedDeviceId, StringComparison.OrdinalIgnoreCase)) return false;

            bool isLife = string.Equals(plan, "lifetime", StringComparison.OrdinalIgnoreCase);
            if (!isLife && root.TryGetProperty("expiresAt", out var eProp) && eProp.ValueKind == JsonValueKind.String)
            {
                if (DateTimeOffset.TryParse(eProp.GetString(), out DateTimeOffset exp) && exp.ToUniversalTime() <= nowUtc)
                    return false;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static LicenseActionResult ValidateCachedRecord(
        LocalLicenseRecord? record,
        string currentDeviceId,
        DateTimeOffset nowUtc,
        string publicKeySpkiBase64 = AIShieldPaths.LicensePublicKeySpkiBase64)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.LicenseKey))
        {
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "UNACTIVATED",
                $"Paste your license key to activate AI Shield Total Security. WhatsApp Support: {AIShieldPaths.WhatsAppSupportDisplay}");
        }

        if (!string.Equals(record.DeviceId, currentDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new LicenseActionResult(false, LicenseStatusKind.DeviceMismatch, "DEVICE_MISMATCH",
                $"This license is bound to another PC (1 PC per license). WhatsApp Support: {AIShieldPaths.WhatsAppSupportDisplay}", record);
        }

        string status = (record.Status ?? string.Empty).Trim().ToLowerInvariant();
        if (status == "revoked")
            return new LicenseActionResult(false, LicenseStatusKind.Revoked, "REVOKED", "This license has been revoked.", record);
        if (status == "suspended")
            return new LicenseActionResult(false, LicenseStatusKind.Suspended, "SUSPENDED", $"This license is suspended. Contact {AIShieldPaths.WhatsAppSupportDisplay}.", record);
        if (status is "pending" or "pending_approval")
            return new LicenseActionResult(false, LicenseStatusKind.PendingApproval, "PENDING_APPROVAL", $"Waiting for administrator approval. Click Check Approval Status after approval or contact {AIShieldPaths.WhatsAppSupportDisplay}.", record);
        if (status == "rejected")
            return new LicenseActionResult(false, LicenseStatusKind.Error, "REJECTED", $"Activation request for this PC was rejected. Contact {AIShieldPaths.WhatsAppSupportDisplay}.", record);
        if (status == "expired")
            return new LicenseActionResult(false, LicenseStatusKind.Expired, "EXPIRED", $"License expired. Contact {AIShieldPaths.WhatsAppSupportDisplay} to renew.", record);
        if (status != "active")
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "UNACTIVATED", "Paste your license key to activate AI Shield Total Security.", record);

        bool isLifetime = string.Equals(record.PlanType, "lifetime", StringComparison.OrdinalIgnoreCase);
        if (!isLifetime && record.ExpiresAtUtc.HasValue && record.ExpiresAtUtc.Value <= nowUtc)
        {
            return new LicenseActionResult(false, LicenseStatusKind.Expired, "EXPIRED",
                $"License expired on {record.ExpiresAtUtc.Value:yyyy-MM-dd}. Contact {AIShieldPaths.WhatsAppSupportDisplay} to renew.", record);
        }

        if (!VerifyEntitlementSignature(record.SignedToken, currentDeviceId, publicKeySpkiBase64, nowUtc))
        {
            return new LicenseActionResult(false, LicenseStatusKind.Unactivated, "INVALID_SIGNATURE",
                "Local license entitlement signature could not be verified. Please check approval status online.", record);
        }

        return new LicenseActionResult(true, LicenseStatusKind.OfflineCachedValid, "OFFLINE_VALID",
            isLifetime
                ? "Verified offline (Lifetime license bound to this PC)."
                : $"Verified offline (valid until {record.ExpiresAtUtc:yyyy-MM-dd}).",
            record);
    }

    public Task<LocalLicenseRecord?> GetCachedAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(LoadCache());

    public Task<LicenseActionResult> VerifyStartupAsync(CancellationToken cancellationToken = default)
        => CheckApprovalStatusAsync(licenseKeyOverride: null, cancellationToken);

    public async Task<LicenseActionResult> CheckApprovalStatusAsync(string? licenseKeyOverride = null, CancellationToken cancellationToken = default)
    {
        string deviceId = GetDeviceId();
        LocalLicenseRecord? cached = LoadCache();
        string key = !string.IsNullOrWhiteSpace(licenseKeyOverride)
            ? NormalizeLicenseKey(licenseKeyOverride)
            : NormalizeLicenseKey(cached?.LicenseKey);

        if (string.IsNullOrWhiteSpace(key))
            return ValidateCachedRecord(null, deviceId, DateTimeOffset.UtcNow, _publicKeySpkiBase64);

        if (cached is not null && !string.IsNullOrWhiteSpace(cached.DeviceId) &&
            !string.Equals(cached.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrWhiteSpace(licenseKeyOverride))
        {
            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow, _publicKeySpkiBase64);
        }

        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"{_serverBaseUrl}/api/v1/check-status",
                new { licenseKey = key, deviceId },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.StatusCode == HttpStatusCode.Accepted)
            {
                SavePendingCache(key, deviceId);
                return new LicenseActionResult(false, LicenseStatusKind.PendingApproval, "PENDING_APPROVAL",
                    payload?.Message ?? $"Waiting for administrator approval. WhatsApp: {AIShieldPaths.WhatsAppSupportDisplay}");
            }

            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                if (!VerifyEntitlementSignature(payload.SignedToken ?? string.Empty, deviceId, _publicKeySpkiBase64, DateTimeOffset.UtcNow))
                {
                    return new LicenseActionResult(false, LicenseStatusKind.Error, "INVALID_SIGNATURE",
                        "Server entitlement signature verification failed. Please retry or contact support.");
                }
                LocalLicenseRecord updated = ToRecord(payload, key, deviceId);
                SaveCache(updated);
                return new LicenseActionResult(true, LicenseStatusKind.Active, "ACTIVE",
                    updated.PlanType.Equals("lifetime", StringComparison.OrdinalIgnoreCase)
                        ? "License approved and verified — Lifetime access active."
                        : $"License approved and verified — valid until {updated.ExpiresAtUtc:yyyy-MM-dd}.",
                    updated);
            }

            if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Conflict)
            {
                string code = (payload?.Code ?? "INVALID").ToUpperInvariant();
                var toSave = cached ?? new LocalLicenseRecord { LicenseKey = key, DeviceId = deviceId };
                toSave.LicenseKey = key;
                toSave.DeviceId = deviceId;
                toSave.Status = code switch
                {
                    "EXPIRED" => "expired",
                    "SUSPENDED" => "suspended",
                    "REVOKED" => "revoked",
                    "REJECTED" => "rejected",
                    "PENDING_APPROVAL" => "pending_approval",
                    _ => "unactivated"
                };
                if (code is "NOT_FOUND" or "DEVICE_MISMATCH" or "REJECTED" or "REVOKED")
                    toSave.SignedToken = string.Empty;
                toSave.LastVerifiedAtUtc = DateTimeOffset.UtcNow;
                SaveCache(toSave);

                LicenseStatusKind kind = code switch
                {
                    "EXPIRED" => LicenseStatusKind.Expired,
                    "SUSPENDED" => LicenseStatusKind.Suspended,
                    "REVOKED" => LicenseStatusKind.Revoked,
                    "DEVICE_MISMATCH" => LicenseStatusKind.DeviceMismatch,
                    "PENDING_APPROVAL" => LicenseStatusKind.PendingApproval,
                    "REJECTED" => LicenseStatusKind.Error,
                    _ => LicenseStatusKind.Unactivated
                };
                return new LicenseActionResult(false, kind, code,
                    payload?.Message ?? $"License status check rejected ({code}).", toSave);
            }

            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow, _publicKeySpkiBase64);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogDebug(ex, "License server unreachable during check; verifying offline ECDSA cache.");
            return ValidateCachedRecord(cached, deviceId, DateTimeOffset.UtcNow, _publicKeySpkiBase64);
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
                new { licenseKey = key, deviceId, deviceLabel = GetDeviceLabel(), appVersion = AIShieldPaths.CurrentVersion },
                JsonOpts,
                cancellationToken);

            var payload = await resp.Content.ReadFromJsonAsync<ServerLicenseResponse>(JsonOpts, cancellationToken);
            if (resp.StatusCode == HttpStatusCode.Accepted)
            {
                SavePendingCache(key, deviceId);
                return new LicenseActionResult(false, LicenseStatusKind.PendingApproval, "PENDING_APPROVAL",
                    payload?.Message ?? $"Activation request submitted for approval. Click Check Approval Status after approval or contact {AIShieldPaths.WhatsAppSupportDisplay}.",
                    RequestId: payload?.RequestId);
            }

            if (resp.IsSuccessStatusCode && payload?.Ok == true)
            {
                if (!VerifyEntitlementSignature(payload.SignedToken ?? string.Empty, deviceId, _publicKeySpkiBase64, DateTimeOffset.UtcNow))
                {
                    return new LicenseActionResult(false, LicenseStatusKind.Error, "INVALID_SIGNATURE",
                        "Received invalid entitlement signature. Activation refused.");
                }
                LocalLicenseRecord rec = ToRecord(payload, key, deviceId);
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
                $"Could not reach license server. Check internet connection or contact WhatsApp {AIShieldPaths.WhatsAppSupportDisplay}.");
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
                    payload.Message ?? "PC transfer request submitted for approval.");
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

    private void SavePendingCache(string key, string deviceId)
    {
        SaveCache(new LocalLicenseRecord
        {
            LicenseKey = key,
            DeviceId = deviceId,
            DeviceLabel = GetDeviceLabel(),
            Status = "pending_approval",
            LastVerifiedAtUtc = DateTimeOffset.UtcNow,
            SignedToken = string.Empty
        });
    }

    private LocalLicenseRecord ToRecord(ServerLicenseResponse p, string enteredKey, string deviceId)
    {
        DateTimeOffset? exp = null;
        if (!string.IsNullOrWhiteSpace(p.ExpiresAt) && DateTimeOffset.TryParse(p.ExpiresAt, out DateTimeOffset parsed))
            exp = parsed.ToUniversalTime();

        return new LocalLicenseRecord
        {
            LicenseKey = enteredKey,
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
                _logger.LogDebug(ex, "Could not decrypt cached license file; requiring activation.");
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

    private static byte[] FromBase64Url(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod > 0) padded += new string('=', 4 - mod);
        return Convert.FromBase64String(padded);
    }

    private sealed class ServerLicenseResponse
    {
        public bool Ok { get; set; }
        public string? Code { get; set; }
        public string? Status { get; set; }
        public string? Message { get; set; }
        public string? RequestId { get; set; }
        public string? CustomerName { get; set; }
        public string? PlanType { get; set; }
        public string? ExpiresAt { get; set; }
        public string? DeviceId { get; set; }
        public string? SignedToken { get; set; }
        [JsonPropertyName("supportWhatsApp")]
        public string? SupportWhatsApp { get; set; }
    }
}
