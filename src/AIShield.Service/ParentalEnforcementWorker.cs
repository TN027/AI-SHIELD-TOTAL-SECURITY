using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AIShield.Service;

/// <summary>
/// Service-side local parental control enforcement worker.
/// Strictly targets explicitly configured standard non-admin Windows child accounts only.
/// Never locks out Administrators/SYSTEM, never kills critical Windows processes,
/// never collects keystrokes, passwords, messages, or screenshots.
/// </summary>
public sealed class ParentalEnforcementWorker : BackgroundService
{
    public const string HostsBeginMarker = "# BEGIN AISHIELD PARENTAL BLOCKLIST";
    public const string HostsEndMarker = "# END AISHIELD PARENTAL BLOCKLIST";

    private readonly IParentalControlService _parental;
    private readonly SqliteDatabase _db;
    private readonly AIShieldStorageOptions _storage;
    private readonly IProtectedSystemGuard _guard;
    private readonly IActivityRepository _activity;
    private readonly ILogger<ParentalEnforcementWorker> _logger;

    public ParentalEnforcementWorker(
        IParentalControlService parental, SqliteDatabase db, AIShieldStorageOptions storage,
        IProtectedSystemGuard guard, IActivityRepository activity, ILogger<ParentalEnforcementWorker> logger)
    {
        _parental = parental; _db = db; _storage = storage; _guard = guard; _activity = activity; _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                ParentalPolicy policy = await _parental.GetPolicyAsync(stoppingToken);
                await SyncExtensionRulesFileAsync(policy, stoppingToken);
                TryApplyHostsBlocklist(policy);

                if (policy.Enabled && policy.SelectedChildAccounts.Count > 0)
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    bool exceptionActive = policy.TempExceptionUntilUtc.HasValue && policy.TempExceptionUntilUtc.Value > now;
                    if (!exceptionActive)
                    {
                        await EnforceSchedulesAndLimitsAsync(policy, now.ToLocalTime(), stoppingToken);
                        if (policy.RestrictedApplications.Count > 0)
                            await EnforceRestrictedAppsAsync(policy, stoppingToken);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { _logger.LogDebug(ex, "Parental enforcement tick warning."); }

            await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
        }
    }

    public static string BuildUpdatedHostsContent(string existingHosts, ParentalPolicy policy)
    {
        StringBuilder sb = new();
        bool skipping = false;
        foreach (string rawLine in existingHosts.Split(["\r\n", "\n"], StringSplitOptions.None))
        {
            if (rawLine.Trim() == HostsBeginMarker) { skipping = true; continue; }
            if (rawLine.Trim() == HostsEndMarker) { skipping = false; continue; }
            if (!skipping) sb.AppendLine(rawLine);
        }

        if (policy.Enabled && policy.BlockedDomains.Count > 0)
        {
            HashSet<string> allowed = new(policy.AllowedDomains.Select(d => d.Trim().ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);
            var blocked = policy.BlockedDomains.Select(d => d.Trim().ToLowerInvariant())
                .Where(d => d.Length > 0 && d.Contains('.') && !d.Contains(' ') && !allowed.Contains(d))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (blocked.Count > 0)
            {
                sb.AppendLine(HostsBeginMarker);
                foreach (string d in blocked)
                {
                    sb.AppendLine($"0.0.0.0 {d}");
                    if (!d.StartsWith("www.", StringComparison.OrdinalIgnoreCase)) sb.AppendLine($"0.0.0.0 www.{d}");
                }
                sb.AppendLine(HostsEndMarker);
            }
        }
        return sb.ToString();
    }

    public static bool IsWithinAllowedHours(ParentalPolicy policy, DateTime localNow)
    {
        bool weekend = localNow.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday;
        string sStr = weekend ? policy.WeekendAllowedStart : policy.WeekdayAllowedStart;
        string eStr = weekend ? policy.WeekendAllowedEnd : policy.WeekdayAllowedEnd;
        if (!TimeOnly.TryParse(sStr, out TimeOnly start) || !TimeOnly.TryParse(eStr, out TimeOnly end))
            return true; // Fail open cleanly if user entered invalid time string
        TimeOnly cur = TimeOnly.FromDateTime(localNow);
        return start <= end ? (cur >= start && cur <= end) : (cur >= start || cur <= end);
    }

    private async Task SyncExtensionRulesFileAsync(ParentalPolicy policy, CancellationToken ct)
    {
        try
        {
            Directory.CreateDirectory(_storage.DefinitionsDirectory);
            string path = Path.Combine(_storage.DefinitionsDirectory, "parental_browser_rules.json");
            var payload = new
            {
                enabled = policy.Enabled,
                blockedDomains = policy.Enabled ? policy.BlockedDomains : [],
                allowedDomains = policy.AllowedDomains,
                updatedAtUtc = DateTimeOffset.UtcNow
            };
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(payload, new JsonSerializerOptions(JsonSerializerDefaults.Web)), ct);
        }
        catch { }
    }

    private void TryApplyHostsBlocklist(ParentalPolicy policy)
    {
        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            if (!File.Exists(hostsPath)) return;
            string current = File.ReadAllText(hostsPath);
            string updated = BuildUpdatedHostsContent(current, policy);
            if (updated != current) File.WriteAllText(hostsPath, updated, Encoding.ASCII);
        }
        catch (Exception ex) { _logger.LogDebug(ex, "Could not update hosts blocklist (requires SYSTEM/Admin)."); }
    }

    private async Task EnforceSchedulesAndLimitsAsync(ParentalPolicy policy, DateTimeOffset localNow, CancellationToken ct)
    {
        string today = localNow.ToString("yyyy-MM-dd");
        HashSet<string> childSet = new(policy.SelectedChildAccounts, StringComparer.OrdinalIgnoreCase);
        bool inHours = IsWithinAllowedHours(policy, localNow.DateTime);

        foreach (var (sessionId, userName) in EnumerateActiveUserSessions())
        {
            if (!childSet.Contains(userName)) continue;
            if (IsAdminAccount(userName)) continue; // Safety: NEVER disconnect an administrator!

            int minutes = await IncrementDailyMinutesAsync(userName, today, ct);
            if (!inHours || minutes > policy.DailyLimitMinutes)
            {
                string reason = !inHours ? "outside allowed usage hours" : $"exceeded daily limit ({minutes}/{policy.DailyLimitMinutes}m)";
                WTSDisconnectSession(IntPtr.Zero, sessionId, false);
                await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Warning,
                    $"Session paused for {userName}", $"Disconnected standard child session ({reason})."), ct);
            }
        }
    }

    private async Task EnforceRestrictedAppsAsync(ParentalPolicy policy, CancellationToken ct)
    {
        HashSet<string> childSet = new(policy.SelectedChildAccounts, StringComparer.OrdinalIgnoreCase);
        HashSet<string> restricted = new(policy.RestrictedApplications.Select(a => Path.GetFileNameWithoutExtension(a.Trim())), StringComparer.OrdinalIgnoreCase);
        if (restricted.Count == 0) return;

        try
        {
            System.Management.EnumerationOptions opts = new() { Timeout = TimeSpan.FromSeconds(4), ReturnImmediately = true };
            using ManagementObjectSearcher s = new(new ManagementScope(@"\\.\root\cimv2"), new ObjectQuery("SELECT ProcessId, Name FROM Win32_Process"), opts);
            foreach (ManagementObject proc in s.Get())
            {
                using (proc)
                {
                    string name = proc["Name"]?.ToString() ?? "";
                    string baseName = Path.GetFileNameWithoutExtension(name);
                    if (!restricted.Contains(baseName) || _guard.IsCriticalWindowsProcess(name)) continue;

                    string[] ownerArgs = new string[2];
                    object res = proc.InvokeMethod("GetOwner", ownerArgs);
                    string owner = ownerArgs[0] ?? "";
                    if (res is uint code && code == 0 && childSet.Contains(owner) && !IsAdminAccount(owner))
                    {
                        int pid = Convert.ToInt32(proc["ProcessId"]);
                        try
                        {
                            using Process p = Process.GetProcessById(pid);
                            p.Kill(entireProcessTree: false);
                            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.ParentalControl, ActivitySeverity.Warning,
                                $"Blocked restricted app: {name}", $"Closed {name} for standard child account '{owner}'."), ct);
                        }
                        catch { }
                    }
                }
            }
        }
        catch { }
    }

    private async Task<int> IncrementDailyMinutesAsync(string userName, string dateKey, CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO parental_usage_daily (account_name, usage_date, minutes_used) VALUES ($u, $d, 1)
            ON CONFLICT(account_name, usage_date) DO UPDATE SET minutes_used = minutes_used + 1
            RETURNING minutes_used;
            """;
        cmd.Parameters.AddWithValue("$u", userName.ToLowerInvariant());
        cmd.Parameters.AddWithValue("$d", dateKey);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    private static bool IsAdminAccount(string userName)
    {
        if (userName.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) || userName.Equals("Administrator", StringComparison.OrdinalIgnoreCase))
            return true;
        try
        {
            using ManagementObjectSearcher s = new(new ObjectQuery("SELECT * FROM Win32_GroupUser WHERE GroupComponent LIKE '%SID=\"S-1-5-32-544\"%'"));
            foreach (ManagementObject mo in s.Get())
            {
                string part = mo["PartComponent"]?.ToString() ?? "";
                if (part.Contains($"Name=\"{userName}\"", StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        catch { }
        return false;
    }

    private static List<(int SessionId, string UserName)> EnumerateActiveUserSessions()
    {
        List<(int, string)> list = [];
        IntPtr ppSessionInfo = IntPtr.Zero;
        int count = 0;
        try
        {
            if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, ref ppSessionInfo, ref count) != 0)
            {
                int dataSize = Marshal.SizeOf<WTS_SESSION_INFO>();
                for (int i = 0; i < count; i++)
                {
                    var si = Marshal.PtrToStructure<WTS_SESSION_INFO>(IntPtr.Add(ppSessionInfo, i * dataSize));
                    if (si.State != WTS_CONNECTSTATE_CLASS.WTSActive) continue;
                    if (WTSQuerySessionInformation(IntPtr.Zero, si.SessionID, WTS_INFO_CLASS.WTSUserName, out IntPtr buf, out uint _))
                    {
                        try
                        {
                            string? user = Marshal.PtrToStringUni(buf);
                            if (!string.IsNullOrWhiteSpace(user)) list.Add((si.SessionID, user));
                        }
                        finally { WTSFreeMemory(buf); }
                    }
                }
            }
        }
        finally { if (ppSessionInfo != IntPtr.Zero) WTSFreeMemory(ppSessionInfo); }
        return list;
    }

    private enum WTS_CONNECTSTATE_CLASS { WTSActive = 0 }
    private enum WTS_INFO_CLASS { WTSUserName = 5 }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WTS_SESSION_INFO { public int SessionID; public string pWinStationName; public WTS_CONNECTSTATE_CLASS State; }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] private static extern int WTSEnumerateSessions(IntPtr hServer, int reserved, int version, ref IntPtr ppSessionInfo, ref int pCount);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, WTS_INFO_CLASS infoClass, out IntPtr ppBuffer, out uint pBytesReturned);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("wtsapi32.dll")] private static extern bool WTSDisconnectSession(IntPtr hServer, int sessionId, bool bWait);
}
