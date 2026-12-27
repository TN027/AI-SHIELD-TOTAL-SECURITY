using System.Security.Principal;
using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Data.Sqlite;

namespace AIShield.Infrastructure;

public sealed class ParentalControlService : IParentalControlService
{
    private const string PolicyKey = "parental_policy_v1";
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private readonly SqliteDatabase _db;
    private readonly IActivityRepository _activity;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public ParentalControlService(SqliteDatabase db, IActivityRepository activity)
    {
        _db = db;
        _activity = activity;
    }

    public async Task<ParentalPolicy> GetPolicyAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try { return await LoadInternalAsync(cancellationToken); }
        finally { _lock.Release(); }
    }

    public async Task<(bool Success, string Message)> SetPinAsync(string newPin, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newPin) || newPin.Length < 4 || newPin.Length > 16)
            return (false, "Parental PIN must be 4–16 characters.");

        await _lock.WaitAsync(cancellationToken);
        try
        {
            ParentalPolicy p = await LoadInternalAsync(cancellationToken);
            if (p.HasPinConfigured) return (false, "PIN already exists. Use Change/Verify or Administrator Reset.");
            var (hash, salt) = ParentalPinHasher.HashPin(newPin);
            p.PinHashBase64 = hash;
            p.PinSaltBase64 = salt;
            p.HasPinConfigured = true;
            p.FailedPinAttempts = 0;
            p.LockoutUntilUtc = null;
            await SaveInternalAsync(p, cancellationToken);
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Success, "Parental PIN configured", "Salted PBKDF2-SHA256 PIN saved."), cancellationToken);
            return (true, "Parental PIN configured securely (PBKDF2-SHA256).");
        }
        finally { _lock.Release(); }
    }

    public async Task<ParentalPinResult> VerifyPinAsync(string pin, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            ParentalPolicy p = await LoadInternalAsync(cancellationToken);
            if (!p.HasPinConfigured) return new(true, false, MaxFailedAttempts, "No parental PIN configured yet.");
            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (p.LockoutUntilUtc.HasValue && p.LockoutUntilUtc > now)
            {
                int secs = (int)Math.Ceiling((p.LockoutUntilUtc.Value - now).TotalSeconds);
                return new(false, true, 0, $"Too many incorrect attempts. Locked for {secs}s.");
            }

            if (ParentalPinHasher.VerifyPin(pin, p.PinHashBase64, p.PinSaltBase64))
            {
                if (p.FailedPinAttempts > 0 || p.LockoutUntilUtc.HasValue)
                {
                    p.FailedPinAttempts = 0;
                    p.LockoutUntilUtc = null;
                    await SaveInternalAsync(p, cancellationToken);
                }
                return new(true, false, MaxFailedAttempts, "PIN verified.");
            }

            p.FailedPinAttempts++;
            if (p.FailedPinAttempts >= MaxFailedAttempts)
            {
                p.LockoutUntilUtc = now.Add(LockoutDuration);
                await SaveInternalAsync(p, cancellationToken);
                await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), now, ActivityCategory.ParentalControl, ActivitySeverity.Warning, "Parental PIN locked out", "5 failed PIN attempts triggered a 5-minute lockout."), cancellationToken);
                return new(false, true, 0, "Incorrect PIN. Locked out for 5 minutes.");
            }
            await SaveInternalAsync(p, cancellationToken);
            int rem = MaxFailedAttempts - p.FailedPinAttempts;
            return new(false, false, rem, $"Incorrect PIN. {rem} attempt(s) remaining before lockout.");
        }
        finally { _lock.Release(); }
    }

    public async Task<(bool Success, string Message)> SavePolicyAsync(ParentalPolicy policy, string? parentPin, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        await _lock.WaitAsync(cancellationToken);
        try
        {
            ParentalPolicy current = await LoadInternalAsync(cancellationToken);
            if (current.HasPinConfigured)
            {
                if (string.IsNullOrWhiteSpace(parentPin)) return (false, "Parent PIN is required to modify parental control policies.");
                _lock.Release();
                ParentalPinResult vr;
                try { vr = await VerifyPinAsync(parentPin, cancellationToken); }
                finally { await _lock.WaitAsync(cancellationToken); }
                if (!vr.Success) return (false, vr.Message);
            }

            policy.HasPinConfigured = current.HasPinConfigured;
            policy.PinHashBase64 = current.PinHashBase64;
            policy.PinSaltBase64 = current.PinSaltBase64;
            policy.FailedPinAttempts = 0;
            policy.LockoutUntilUtc = null;
            policy.DailyLimitMinutes = Math.Clamp(policy.DailyLimitMinutes, 15, 1440);
            await SaveInternalAsync(policy, cancellationToken);
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Info,
                $"Parental policy saved ({(policy.Enabled ? "Enabled" : "Disabled")})",
                $"Blocked domains: {policy.BlockedDomains.Count}, restricted apps: {policy.RestrictedApplications.Count}, daily limit: {policy.DailyLimitMinutes}m."), cancellationToken);
            return (true, "Parental control policy saved.");
        }
        finally { _lock.Release(); }
    }

    public async Task<(bool Success, string Message)> GrantTemporaryExceptionAsync(int minutes, string parentPin, CancellationToken cancellationToken = default)
    {
        var vr = await VerifyPinAsync(parentPin, cancellationToken);
        if (!vr.Success) return (false, vr.Message);
        await _lock.WaitAsync(cancellationToken);
        try
        {
            ParentalPolicy p = await LoadInternalAsync(cancellationToken);
            int clamped = Math.Clamp(minutes, 5, 240);
            p.TempExceptionUntilUtc = DateTimeOffset.UtcNow.AddMinutes(clamped);
            await SaveInternalAsync(p, cancellationToken);
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Info, "Temporary parental exception granted", $"Allowed for {clamped} minute(s)."), cancellationToken);
            return (true, $"Temporary exception granted until {p.TempExceptionUntilUtc.Value.LocalDateTime:t}.");
        }
        finally { _lock.Release(); }
    }

    public async Task<(bool Success, string Message)> AdminResetPinAsync(string newPin, CancellationToken cancellationToken = default)
    {
        using WindowsIdentity id = WindowsIdentity.GetCurrent();
        bool isAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        if (!isAdmin) return (false, "Administrator privileges are required to reset a forgotten parental PIN.");
        if (string.IsNullOrWhiteSpace(newPin) || newPin.Length < 4 || newPin.Length > 16)
            return (false, "New PIN must be 4–16 characters.");

        await _lock.WaitAsync(cancellationToken);
        try
        {
            ParentalPolicy p = await LoadInternalAsync(cancellationToken);
            var (hash, salt) = ParentalPinHasher.HashPin(newPin);
            p.PinHashBase64 = hash; p.PinSaltBase64 = salt; p.HasPinConfigured = true;
            p.FailedPinAttempts = 0; p.LockoutUntilUtc = null;
            await SaveInternalAsync(p, cancellationToken);
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Warning, "Parental PIN reset by administrator", "Admin recovery completed."), cancellationToken);
            return (true, "Parental PIN reset by administrator.");
        }
        finally { _lock.Release(); }
    }

    public async Task<IReadOnlyList<string>> GetLocalWindowsAccountsAsync(CancellationToken cancellationToken = default)
    {
        var res = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", "Get-LocalUser | Where-Object { $_.Enabled } | Select-Object -ExpandProperty Name"], TimeSpan.FromSeconds(5), cancellationToken: cancellationToken);
        if (res.TimedOut || res.ExitCode != 0) return [Environment.UserName];
        var names = res.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return names.Count > 0 ? names : [Environment.UserName];
    }

    private async Task<ParentalPolicy> LoadInternalAsync(CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT json_value FROM parental_policies WHERE key = $k LIMIT 1;";
        cmd.Parameters.AddWithValue("$k", PolicyKey);
        object? raw = await cmd.ExecuteScalarAsync(ct);
        if (raw is string json && !string.IsNullOrWhiteSpace(json))
            return JsonSerializer.Deserialize<ParentalPolicy>(json, JsonOpts) ?? new ParentalPolicy();
        return new ParentalPolicy();
    }

    private async Task SaveInternalAsync(ParentalPolicy policy, CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO parental_policies (key, json_value, updated_at_utc) VALUES ($k, $v, $t)
            ON CONFLICT(key) DO UPDATE SET json_value = excluded.json_value, updated_at_utc = excluded.updated_at_utc;
            """;
        cmd.Parameters.AddWithValue("$k", PolicyKey);
        cmd.Parameters.AddWithValue("$v", JsonSerializer.Serialize(policy, JsonOpts));
        cmd.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
