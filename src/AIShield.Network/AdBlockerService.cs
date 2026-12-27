using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace AIShield.Network;

public interface IAdBlockerService
{
    Task<AdBlockPolicy> GetPolicyAsync(CancellationToken ct = default);
    Task<(bool Success, string Message)> SavePolicyAsync(AdBlockPolicy policy, CancellationToken ct = default);
    Task<AdBlockDashboardSnapshot> GetDashboardSnapshotAsync(CancellationToken ct = default);
    Task<(bool Success, string Message)> UpdateFilterListsAsync(IProgress<string>? progress = null, CancellationToken ct = default);
    Task<(bool Success, string Message)> SetSystemWideEnabledAsync(bool enable, CancellationToken ct = default);
    Task<(bool Success, string Message)> ApplySystemWideHostsAsync(bool enable, CancellationToken ct = default);
    Task<(bool Success, string Message)> RestoreOriginalNetworkConfigAsync(CancellationToken ct = default);
    Task<AdBlockTestResult> TestAdBlockerAsync(CancellationToken ct = default);
    Task ReloadDnsRulesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<AdBlockEventRecord>> GetRecentEventsAsync(int limit = 100, CancellationToken ct = default);
    Task RecordBlockEventAsync(string domain, string category, string source, string action, CancellationToken ct = default);
    IReadOnlyList<BrowserProtectionStatus> DetectInstalledBrowsers();
}

/// <summary>
/// Extension-free system-wide AI Shield Ad Blocker & Local DNS Filtering Service.
/// Uses loopback-only RFC 1035 DNS proxy (127.0.0.1 / ::1) with reversible adapter DNS backup
/// and optional hosts-file fallback. Zero browser extension required, zero HTTPS interception,
/// zero root certificates, zero external analysis APIs, zero fake counters.
/// </summary>
public sealed partial class AdBlockerService : IAdBlockerService
{
    public const string HostsBeginMarker = "# BEGIN AISHIELD ADBLOCK";
    public const string HostsEndMarker = "# END AISHIELD ADBLOCK";
    private const string PolicyKey = "adblock_policy_v1";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private static readonly string[] BaselineAdDomains = [
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
        "adnxs.com", "adsrvr.org", "criteo.com", "taboola.com", "outbrain.com", "popads.net",
        "adsterra.com", "propellerads.com", "exoclick.com", "revcontent.com", "mgid.com"
    ];
    private static readonly string[] BaselineTrackerDomains = [
        "google-analytics.com", "googletagmanager.com", "scorecardresearch.com", "hotjar.com",
        "mixpanel.com", "segment.io", "amplitude.com", "quantserve.com", "advertising.com"
    ];

    private static readonly (string Id, string Name, string Category, string License, string Url, string FileName)[] UpstreamLists = [
        ("peterlowe", "Peter Lowe's Ad & Tracking List", "Ads", "Permissive (pgl.yoyo.org)", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext", "filter_peterlowe.txt"),
        ("easylist", "EasyList", "Ads", "GPL-3.0 / CC-BY-SA-3.0", "https://easylist.to/easylist/easylist.txt", "filter_easylist.txt"),
        ("easyprivacy", "EasyPrivacy", "Trackers", "GPL-3.0 / CC-BY-SA-3.0", "https://easylist.to/easylist/easyprivacy.txt", "filter_easyprivacy.txt"),
        ("indian", "EasyList Indian Regional (optional)", "Ads", "GPL-3.0 / CC-BY-SA-3.0", "https://easylist-downloads.adblockplus.org/indianlist.txt", "filter_indian.txt")
    ];

    private readonly SqliteDatabase _db;
    private readonly AIShieldStorageOptions _storage;
    private readonly IActivityRepository _activity;
    private readonly LocalDnsFilterServer _dnsServer;
    private readonly WindowsDnsConfigurator _dnsConfig;
    private readonly IPendingNotificationStore? _notifications;
    private readonly IParentalControlService? _parental;
    private readonly ILogger<AdBlockerService> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public AdBlockerService(
        SqliteDatabase db,
        AIShieldStorageOptions storage,
        IActivityRepository activity,
        ILogger<AdBlockerService> logger,
        LocalDnsFilterServer? dnsServer = null,
        WindowsDnsConfigurator? dnsConfig = null,
        IPendingNotificationStore? notifications = null,
        IParentalControlService? parental = null)
    {
        _db = db;
        _storage = storage;
        _activity = activity;
        _logger = logger;
        _dnsServer = dnsServer ?? new LocalDnsFilterServer();
        _dnsConfig = dnsConfig ?? new WindowsDnsConfigurator(storage);
        _notifications = notifications;
        _parental = parental;

        _dnsServer.DomainBlocked += (domain, category, source) => _ = OnDnsDomainBlockedAsync(domain, category, source);
    }

    public bool IsDnsRunning => _dnsServer.IsRunning;

    public async Task<AdBlockPolicy> GetPolicyAsync(CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try { return await LoadPolicyInternalAsync(ct); }
        finally { _lock.Release(); }
    }

    public async Task<(bool Success, string Message)> SavePolicyAsync(AdBlockPolicy policy, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        await _lock.WaitAsync(ct);
        try
        {
            await SavePolicyInternalAsync(policy, ct);
            await ReloadDnsRulesInternalAsync(policy, ct);
            await SyncExtensionBundleAsync(policy, ct);
            return (true, "Ad Blocker policy saved.");
        }
        catch (Exception ex) { return (false, $"Failed to save Ad Blocker policy: {ex.Message}"); }
        finally { _lock.Release(); }
    }

    public async Task ReloadDnsRulesAsync(CancellationToken ct = default)
    {
        AdBlockPolicy p = await GetPolicyAsync(ct);
        await ReloadDnsRulesInternalAsync(p, ct);
    }

    public async Task<(bool Success, string Message)> SetSystemWideEnabledAsync(bool enable, CancellationToken ct = default)
    {
        AdBlockPolicy policy = await GetPolicyAsync(ct);
        if (!enable)
        {
            _dnsServer.Stop();
            var dnsRestore = await _dnsConfig.RestoreManagedDnsAsync(ct);
            await ApplySystemWideHostsAsync(false, ct);
            policy.SystemWideBlockingEnabled = false;
            await SavePolicyAsync(policy, ct);
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.WebProtection,
                ActivitySeverity.Info, "System-wide Ad Blocker disabled", dnsRestore.Message), ct);
            return (dnsRestore.Success, $"Ad Blocker OFF. {dnsRestore.Message}");
        }

        await ReloadDnsRulesInternalAsync(policy, ct);
        if (policy.UseLocalDnsProxy)
        {
            var startRes = _dnsServer.Start(53, tryIpv6: true);
            if (startRes.Success)
            {
                // Verify loopback DNS resolver actually responds before redirecting adapters
                string? probe = await LocalDnsFilterServer.QueryLocalARecordAsync(_dnsServer.BoundPort, LocalDnsFilterServer.SelfTestBlockedDomain, 2000);
                if (probe != "0.0.0.0")
                {
                    _dnsServer.Stop();
                    return (false, "Local DNS filter started but failed self-health check; original network settings untouched.");
                }

                var applyRes = await _dnsConfig.ApplyLoopbackDnsAsync(_dnsServer.IsIpv6Running, ct);
                if (applyRes.Success)
                {
                    _dnsServer.SetUpstreams(applyRes.CapturedUpstreams);
                    policy.SystemWideBlockingEnabled = true;
                    policy.IsPaused = false;
                    await SavePolicyAsync(policy, ct);
                    await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.WebProtection,
                        ActivitySeverity.Success, "System-wide DNS Ad Blocker enabled", $"{startRes.Message} {applyRes.Message}"), ct);
                    return (true, $"System-Wide Ad Blocker ON (Extension-free Local DNS). {applyRes.Message} Note: DNS filtering cannot block first-party ads or all video ads.");
                }

                // Roll back cleanly if adapter DNS update denied (e.g. non-admin standalone)
                _dnsServer.Stop();
                await _dnsConfig.RestoreManagedDnsAsync(ct);
                return (false, applyRes.Message);
            }
            _logger.LogWarning("Local DNS proxy unavailable ({Msg}); falling back to hosts-file filtering.", startRes.Message);
        }

        // Hosts-file fallback if port 53 occupied or UseLocalDnsProxy == false
        var hostsRes = await ApplySystemWideHostsAsync(true, ct);
        return hostsRes;
    }

    public async Task<AdBlockTestResult> TestAdBlockerAsync(CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (!_dnsServer.IsRunning)
            return new(false, LocalDnsFilterServer.SelfTestBlockedDomain, false, "DNS engine not running", "example.com", false, 0,
                "Local DNS filtering engine is not running. Enable System-Wide Ad Blocker first.");

        try
        {
            string? blockedAns = await LocalDnsFilterServer.QueryLocalARecordAsync(_dnsServer.BoundPort, LocalDnsFilterServer.SelfTestBlockedDomain, 2500);
            string? allowedAns = await LocalDnsFilterServer.QueryLocalARecordAsync(_dnsServer.BoundPort, "example.com", 3000);
            sw.Stop();
            bool isBlocked = blockedAns == "0.0.0.0";
            bool isAllowedOk = !string.IsNullOrEmpty(allowedAns) && allowedAns != "0.0.0.0" && allowedAns != "NXDOMAIN";
            return new(isBlocked && isAllowedOk, LocalDnsFilterServer.SelfTestBlockedDomain, isBlocked, blockedAns ?? "none",
                "example.com", isAllowedOk, sw.ElapsedMilliseconds,
                isBlocked && isAllowedOk
                    ? $"PASS: {LocalDnsFilterServer.SelfTestBlockedDomain} blocked (0.0.0.0) and example.com resolved ({allowedAns}) in {sw.ElapsedMilliseconds} ms."
                    : $"Test incomplete — adtest={blockedAns ?? "null"}, example.com={allowedAns ?? "null"}.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new(false, LocalDnsFilterServer.SelfTestBlockedDomain, false, ex.Message, "example.com", false, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    public async Task<AdBlockDashboardSnapshot> GetDashboardSnapshotAsync(CancellationToken ct = default)
    {
        AdBlockPolicy policy = await GetPolicyAsync(ct);
        var lists = BuildFilterListStatus(policy);
        var browsers = DetectInstalledBrowsers();
        bool anyExt = browsers.Any(b => b.ExtensionInstalled && b.ExtensionEnabled);

        int ads = 0, trackers = 0, malicious = 0;
        HashSet<string> uniqueDomains = new(StringComparer.OrdinalIgnoreCase);
        try
        {
            await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
            await using (SqliteCommand cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT category, COUNT(*) FROM adblock_events GROUP BY category;";
                await using SqliteDataReader r = await cmd.ExecuteReaderAsync(ct);
                while (await r.ReadAsync(ct))
                {
                    string cat = r.GetString(0);
                    int cnt = r.GetInt32(1);
                    if (cat.Contains("Tracker", StringComparison.OrdinalIgnoreCase)) trackers += cnt;
                    else if (cat.Contains("Malicious", StringComparison.OrdinalIgnoreCase) || cat.Contains("Phishing", StringComparison.OrdinalIgnoreCase)) malicious += cnt;
                    else ads += cnt;
                }
            }
            await using (SqliteCommand ucmd = conn.CreateCommand())
            {
                ucmd.CommandText = "SELECT COUNT(DISTINCT domain) FROM adblock_events;";
                uniqueDomains = new(StringComparer.OrdinalIgnoreCase);
                object? u = await ucmd.ExecuteScalarAsync(ct);
                if (u is not null && int.TryParse(u.ToString(), out int uc))
                    for (int i = 0; i < uc; i++) uniqueDomains.Add($"u{i}");
            }
        }
        catch { }

        string compat = WindowsDnsConfigurator.CheckCompatibilityStatus(out bool hasNetWarn);
        bool dnsActive = _dnsServer.IsRunning && !policy.IsPaused;
        bool hostsActive = IsHostsBlockActive() && !policy.IsPaused;
        bool sysActive = dnsActive || (policy.SystemWideBlockingEnabled && hostsActive);
        string mode = dnsActive ? "Local DNS Proxy (127.0.0.1:53)" : (hostsActive ? "Hosts Fallback" : "Off");
        int totalDomains = lists.Where(l => l.IsEnabled).Sum(l => l.DomainCount) + policy.CustomBlockedDomains.Count;

        return new(anyExt, sysActive, ads, trackers, malicious, totalDomains, policy.FilterVersion, policy.LastFilterUpdateUtc,
            hasNetWarn, compat, lists, browsers, dnsActive, mode, compat,
            Math.Max(uniqueDomains.Count, _dnsServer.UniqueBlockedDomainsCount),
            string.Join(", ", _dnsServer.UpstreamSummary));
    }

    public async Task<(bool Success, string Message)> UpdateFilterListsAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        AdBlockPolicy policy = await GetPolicyAsync(ct);
        string dir = _storage.DefinitionsDirectory;
        Directory.CreateDirectory(dir);
        using HttpClient http = new() { Timeout = TimeSpan.FromSeconds(25) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"AIShieldTotalSecurity/{AIShieldPaths.CurrentVersion}");

        int updated = 0, totalDomains = 0;
        List<string> notes = [];
        foreach (var src in UpstreamLists)
        {
            if (src.Id == "indian" && !policy.RegionalFiltersEnabled) continue;
            if (src.Id == "easyprivacy" && !policy.TrackerBlockingEnabled) continue;
            progress?.Report($"Downloading {src.Name}...");
            string targetPath = Path.Combine(dir, src.FileName);
            string tmpPath = targetPath + ".tmp";
            try
            {
                string body = await http.GetStringAsync(src.Url, ct);
                var domains = ParseFilterDomains(body);
                if (domains.Count < 10)
                {
                    notes.Add($"{src.Name}: rejected (insufficient valid entries).");
                    continue;
                }
                await File.WriteAllTextAsync(tmpPath, body, Encoding.UTF8, ct);
                if (File.Exists(targetPath)) File.Copy(targetPath, targetPath + ".bak", true);
                File.Move(tmpPath, targetPath, overwrite: true);
                updated++;
                totalDomains += domains.Count;
                notes.Add($"{src.Name}: {domains.Count:N0} domains");
            }
            catch (Exception ex)
            {
                if (File.Exists(tmpPath)) try { File.Delete(tmpPath); } catch { }
                notes.Add($"{src.Name}: offline/failed ({ex.Message}) — kept previous valid list.");
            }
        }

        if (updated > 0)
        {
            policy.LastFilterUpdateUtc = DateTimeOffset.UtcNow;
            policy.FilterVersion = $"v{DateTime.UtcNow:yyyy.MM.dd} ({totalDomains:N0} domains)";
            await SavePolicyAsync(policy, ct);
            if (policy.SystemWideBlockingEnabled && !_dnsServer.IsRunning)
                await ApplySystemWideHostsAsync(true, ct);
        }
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.WebProtection,
            updated > 0 ? ActivitySeverity.Success : ActivitySeverity.Warning,
            "Ad & phishing filter update", string.Join(" | ", notes)), ct);
        return (updated > 0, updated > 0 ? $"Updated {updated} filter list(s). {string.Join("; ", notes)}" : $"No filter lists updated (offline fallback kept). {string.Join("; ", notes)}");
    }

    public async Task<(bool Success, string Message)> ApplySystemWideHostsAsync(bool enable, CancellationToken ct = default)
    {
        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            if (!File.Exists(hostsPath)) return (false, "Windows hosts file not found.");
            string backupPath = Path.Combine(_storage.VaultDirectory, "hosts.aishield.bak");

            if (enable && !File.Exists(backupPath))
            {
                Directory.CreateDirectory(_storage.VaultDirectory);
                File.Copy(hostsPath, backupPath, overwrite: false);
            }

            AdBlockPolicy policy = await GetPolicyAsync(ct);
            policy.SystemWideBlockingEnabled = enable;
            await SavePolicyAsync(policy, ct);

            HashSet<string> domains = enable && !policy.IsPaused ? GatherActiveDomains(policy) : new(StringComparer.OrdinalIgnoreCase);
            string current = await File.ReadAllTextAsync(hostsPath, ct);
            string updated = BuildUpdatedHostsContent(current, domains, policy.AllowedDomains);
            if (updated != current) await File.WriteAllTextAsync(hostsPath, updated, Encoding.ASCII, ct);
            await WindowsDnsConfigurator.FlushDnsCacheAsync(ct);

            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.WebProtection,
                ActivitySeverity.Info,
                enable ? "System-wide hosts ad filtering enabled" : "System-wide hosts ad filtering disabled",
                enable ? $"Applied {domains.Count:N0} domain(s) to delimited hosts block (backup preserved)." : "Removed AI Shield Ad Blocker hosts entries cleanly."), ct);
            return (true, enable
                ? $"System-wide hosts blocking active ({domains.Count:N0} domains). Note: domain filtering cannot block first-party ads."
                : "System-wide hosts blocking disabled and AI Shield entries removed.");
        }
        catch (UnauthorizedAccessException)
        {
            return (false, "Administrator privileges (or AIShieldService) are required to apply system-wide hosts domain filtering.");
        }
        catch (Exception ex) { return (false, $"Could not update hosts file: {ex.Message}"); }
    }

    public async Task<(bool Success, string Message)> RestoreOriginalNetworkConfigAsync(CancellationToken ct = default)
    {
        List<string> msgs = [];
        bool ok = true;
        _dnsServer.Stop();
        var dnsRes = await _dnsConfig.RestoreManagedDnsAsync(ct);
        msgs.Add(dnsRes.Message);
        if (!dnsRes.Success) ok = false;

        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            if (File.Exists(hostsPath))
            {
                string current = await File.ReadAllTextAsync(hostsPath, ct);
                string cleaned = BuildUpdatedHostsContent(current, [], []);
                if (cleaned != current) await File.WriteAllTextAsync(hostsPath, cleaned, Encoding.ASCII, ct);
            }
            msgs.Add("Removed any AI Shield hosts entries.");
        }
        catch (UnauthorizedAccessException) { ok = false; msgs.Add("Admin rights required to restore hosts file."); }
        catch (Exception ex) { ok = false; msgs.Add(ex.Message); }

        AdBlockPolicy policy = await GetPolicyAsync(ct);
        policy.SystemWideBlockingEnabled = false;
        await SavePolicyAsync(policy, ct);
        return (ok, string.Join(" ", msgs));
    }

    public async Task<IReadOnlyList<AdBlockEventRecord>> GetRecentEventsAsync(int limit = 100, CancellationToken ct = default)
    {
        List<AdBlockEventRecord> list = [];
        try
        {
            await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT id, timestamp_utc, domain, category, source, action_taken FROM adblock_events ORDER BY timestamp_utc DESC LIMIT $l;";
            cmd.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 500));
            await using SqliteDataReader r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
                list.Add(new(r.GetString(0), DateTimeOffset.Parse(r.GetString(1)), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5)));
        }
        catch { }
        return list;
    }

    public async Task RecordBlockEventAsync(string domain, string category, string source, string action, CancellationToken ct = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO adblock_events (id, timestamp_utc, domain, category, source, action_taken) VALUES ($id, $t, $d, $c, $s, $a);";
        cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
        cmd.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$d", domain);
        cmd.Parameters.AddWithValue("$c", category);
        cmd.Parameters.AddWithValue("$s", source);
        cmd.Parameters.AddWithValue("$a", action);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public IReadOnlyList<BrowserProtectionStatus> DetectInstalledBrowsers()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        bool dnsActive = _dnsServer.IsRunning;
        string state = dnsActive ? "Protected (System DNS)" : (IsHostsBlockActive() ? "Protected (Hosts)" : "Ready (Enable Ad Blocker)");

        BrowserProtectionStatus Probe(string name, string[] exePaths, string note)
        {
            bool installed = exePaths.Any(File.Exists);
            return new(name, installed, false, false, installed ? state : "Not installed", installed ? state : "—",
                installed ? (dnsActive ? "Active via 127.0.0.1:53" : "No extension needed") : "—", note);
        }

        return [
            Probe("Microsoft Edge", [Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"), Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe")], "System-wide DNS filtering (no extension needed)"),
            Probe("Google Chrome", [Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"), Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"), Path.Combine(la, @"Google\Chrome\Application\chrome.exe")], "System-wide DNS filtering (Secure DNS may bypass)"),
            Probe("Mozilla Firefox", [Path.Combine(pf, @"Mozilla Firefox\firefox.exe"), Path.Combine(pf86, @"Mozilla Firefox\firefox.exe")], "System-wide DNS filtering (DoH may bypass)"),
            Probe("Brave", [Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"), Path.Combine(la, @"BraveSoftware\Brave-Browser\Application\brave.exe")], "System-wide DNS filtering"),
            Probe("Opera", [Path.Combine(la, @"Programs\Opera\opera.exe"), Path.Combine(pf, @"Opera\opera.exe")], "System-wide DNS filtering")
        ];
    }

    private async Task OnDnsDomainBlockedAsync(string domain, string category, string source)
    {
        try
        {
            await RecordBlockEventAsync(domain, category, source, "DNS Blocked (0.0.0.0)", CancellationToken.None);
            if (_notifications is not null && category.Contains("Phishing", StringComparison.OrdinalIgnoreCase))
            {
                await _notifications.EnqueueAsync(new PendingUserNotification(
                    $"phish_{domain}_{DateTimeOffset.UtcNow:yyyyMMddHHmm}",
                    DateTimeOffset.UtcNow,
                    "PhishingBlocked",
                    "Dangerous Website Blocked",
                    $"AI Shield prevented access to a known phishing/malicious website: {domain}.",
                    category, "AI Shield Local DNS", domain, "Blocked (0.0.0.0)"), CancellationToken.None);
            }
        }
        catch { }
    }

    private async Task ReloadDnsRulesInternalAsync(AdBlockPolicy policy, CancellationToken ct)
    {
        HashSet<string> ads = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> trackers = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> malicious = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> parental = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> allowed = new(policy.AllowedDomains.Select(a => a.Trim().TrimEnd('.').ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);

        if (policy.AdBlockingEnabled) foreach (var d in BaselineAdDomains) ads.Add(d);
        if (policy.TrackerBlockingEnabled) foreach (var d in BaselineTrackerDomains) trackers.Add(d);
        foreach (var d in policy.CustomBlockedDomains) if (IsValidDomain(d)) ads.Add(d.ToLowerInvariant());

        foreach (string readDir in new[] { _storage.EffectiveDefinitionsReadDirectory, _storage.DefinitionsDirectory }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(readDir)) continue;
            foreach (var src in UpstreamLists)
            {
                if (src.Id == "indian" && !policy.RegionalFiltersEnabled) continue;
                if (src.Id == "easyprivacy" && !policy.TrackerBlockingEnabled) continue;
                if (src.Id is "easylist" or "peterlowe" && !policy.AdBlockingEnabled) continue;
                string f = Path.Combine(readDir, src.FileName);
                if (!File.Exists(f)) continue;
                try
                {
                    var parsed = ParseFilterDomains(File.ReadAllText(f));
                    var dest = src.Id == "easyprivacy" ? trackers : ads;
                    foreach (var d in parsed) dest.Add(d);
                }
                catch { }
            }

            string threatFile = Path.Combine(readDir, "blocked_domains.txt");
            if (File.Exists(threatFile))
            {
                try
                {
                    foreach (var raw in File.ReadLines(threatFile))
                    {
                        string l = raw.Trim().ToLowerInvariant();
                        if (l.Length > 0 && !l.StartsWith('#') && IsValidDomain(l)) malicious.Add(l);
                    }
                }
                catch { }
            }
        }

        if (_parental is not null)
        {
            try
            {
                var pp = await _parental.GetPolicyAsync(ct);
                if (pp.Enabled && !(pp.TempExceptionUntilUtc.HasValue && pp.TempExceptionUntilUtc.Value > DateTimeOffset.UtcNow))
                {
                    foreach (var d in pp.BlockedDomains) if (IsValidDomain(d)) parental.Add(d.ToLowerInvariant());
                    foreach (var a in pp.AllowedDomains) allowed.Add(a.Trim().ToLowerInvariant());
                }
            }
            catch { }
        }

        _dnsServer.UpdateRules(new LocalDnsRuleSet
        {
            Allowed = allowed, Ads = ads, Trackers = trackers, Malicious = malicious, Parental = parental,
            AdBlockingEnabled = policy.AdBlockingEnabled,
            TrackerBlockingEnabled = policy.TrackerBlockingEnabled,
            PhishingBlockingEnabled = policy.PhishingDomainBlockingEnabled,
            IsPaused = policy.IsPaused
        });
    }

    public static HashSet<string> ParseFilterDomains(string rawList)
    {
        HashSet<string> set = new(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in rawList.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('!') || line.StartsWith('#') || line.StartsWith('[') || line.StartsWith("@@")) continue;
            if (line.Contains("##") || line.Contains("#@#") || line.Contains("#?#")) continue;

            Match hosts = HostsLineRegex().Match(line);
            if (hosts.Success)
            {
                string d = hosts.Groups["d"].Value.ToLowerInvariant();
                if (IsValidDomain(d)) set.Add(d);
                continue;
            }
            Match abp = AbpDomainRegex().Match(line);
            if (abp.Success)
            {
                string d = abp.Groups["d"].Value.ToLowerInvariant();
                if (IsValidDomain(d)) set.Add(d);
                continue;
            }
            if (!line.Contains(' ') && !line.Contains('/') && !line.Contains('*') && IsValidDomain(line))
                set.Add(line.ToLowerInvariant());
        }
        return set;
    }

    public static string BuildUpdatedHostsContent(string existingHosts, IReadOnlyCollection<string> blockedDomains, IReadOnlyCollection<string> allowedDomains)
    {
        StringBuilder sb = new();
        bool skipping = false;
        foreach (string rawLine in existingHosts.Split(["\r\n", "\n"], StringSplitOptions.None))
        {
            if (rawLine.Trim() == HostsBeginMarker) { skipping = true; continue; }
            if (rawLine.Trim() == HostsEndMarker) { skipping = false; continue; }
            if (!skipping) sb.AppendLine(rawLine);
        }

        HashSet<string> allow = new(allowedDomains.Select(a => a.Trim().ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);
        var clean = blockedDomains.Select(d => d.Trim().ToLowerInvariant())
            .Where(d => IsValidDomain(d) && !allow.Contains(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(25000)
            .ToList();

        if (clean.Count > 0)
        {
            sb.AppendLine(HostsBeginMarker);
            foreach (string d in clean) sb.AppendLine($"0.0.0.0 {d}");
            sb.AppendLine(HostsEndMarker);
        }
        return sb.ToString();
    }

    private HashSet<string> GatherActiveDomains(AdBlockPolicy policy)
    {
        HashSet<string> set = new(StringComparer.OrdinalIgnoreCase);
        if (policy.AdBlockingEnabled) foreach (var d in BaselineAdDomains) set.Add(d);
        if (policy.TrackerBlockingEnabled) foreach (var d in BaselineTrackerDomains) set.Add(d);
        foreach (var d in policy.CustomBlockedDomains) if (IsValidDomain(d)) set.Add(d.ToLowerInvariant());

        foreach (string readDir in new[] { _storage.EffectiveDefinitionsReadDirectory, _storage.DefinitionsDirectory }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(readDir)) continue;
            foreach (var src in UpstreamLists)
            {
                if (src.Id == "indian" && !policy.RegionalFiltersEnabled) continue;
                if (src.Id == "easyprivacy" && !policy.TrackerBlockingEnabled) continue;
                if (src.Id is "easylist" or "peterlowe" && !policy.AdBlockingEnabled) continue;
                string f = Path.Combine(readDir, src.FileName);
                if (!File.Exists(f)) continue;
                try { foreach (var d in ParseFilterDomains(File.ReadAllText(f))) set.Add(d); } catch { }
            }
        }
        return set;
    }

    private IReadOnlyList<AdBlockFilterListInfo> BuildFilterListStatus(AdBlockPolicy policy)
    {
        List<AdBlockFilterListInfo> list = [];
        foreach (var src in UpstreamLists)
        {
            string p1 = Path.Combine(_storage.EffectiveDefinitionsReadDirectory, src.FileName);
            string p2 = Path.Combine(_storage.DefinitionsDirectory, src.FileName);
            string f = File.Exists(p1) ? p1 : p2;
            bool exists = File.Exists(f);
            int count = exists ? ParseFilterDomains(File.ReadAllText(f)).Count : (src.Id == "peterlowe" ? BaselineAdDomains.Length : src.Id == "easyprivacy" ? BaselineTrackerDomains.Length : 0);
            DateTimeOffset? dt = exists ? new DateTimeOffset(File.GetLastWriteTimeUtc(f), TimeSpan.Zero) : null;
            bool en = src.Id switch { "easyprivacy" => policy.TrackerBlockingEnabled, "indian" => policy.RegionalFiltersEnabled, _ => policy.AdBlockingEnabled };
            list.Add(new(src.Id, src.Name, src.Category, src.License, src.Url, en, count, dt, exists ? "Downloaded" : "Baseline / Click Update Filters"));
        }
        return list;
    }

    private async Task SyncExtensionBundleAsync(AdBlockPolicy policy, CancellationToken ct)
    {
        try
        {
            Directory.CreateDirectory(_storage.DefinitionsDirectory);
            var active = GatherActiveDomains(policy);
            var payload = new
            {
                version = policy.FilterVersion,
                adBlockingEnabled = policy.AdBlockingEnabled && !policy.IsPaused,
                trackerBlockingEnabled = policy.TrackerBlockingEnabled && !policy.IsPaused,
                annoyanceCookieFilteringEnabled = policy.AnnoyanceCookieFilteringEnabled,
                blockedDomains = active.Take(5000).ToList(),
                allowedDomains = policy.AllowedDomains,
                updatedAtUtc = DateTimeOffset.UtcNow
            };
            await File.WriteAllTextAsync(Path.Combine(_storage.DefinitionsDirectory, "adblock_extension_rules.json"), JsonSerializer.Serialize(payload, JsonOpts), ct);
        }
        catch { }
    }

    private bool IsHostsBlockActive()
    {
        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            return File.Exists(hostsPath) && File.ReadAllText(hostsPath).Contains(HostsBeginMarker, StringComparison.Ordinal);
        }
        catch { return false; }
    }

    private async Task<AdBlockPolicy> LoadPolicyInternalAsync(CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT json_value FROM adblock_policy WHERE key = $k LIMIT 1;";
        cmd.Parameters.AddWithValue("$k", PolicyKey);
        object? raw = await cmd.ExecuteScalarAsync(ct);
        if (raw is string json && !string.IsNullOrWhiteSpace(json))
            return JsonSerializer.Deserialize<AdBlockPolicy>(json, JsonOpts) ?? new AdBlockPolicy();
        return new AdBlockPolicy();
    }

    private async Task SavePolicyInternalAsync(AdBlockPolicy policy, CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO adblock_policy (key, json_value, updated_at_utc) VALUES ($k, $v, $t) ON CONFLICT(key) DO UPDATE SET json_value=excluded.json_value, updated_at_utc=excluded.updated_at_utc;";
        cmd.Parameters.AddWithValue("$k", PolicyKey);
        cmd.Parameters.AddWithValue("$v", JsonSerializer.Serialize(policy, JsonOpts));
        cmd.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static bool IsValidDomain(string d) => d.Length is >= 4 and <= 253 && d.Contains('.') && !d.Contains("localhost") && DomainRegex().IsMatch(d);

    [GeneratedRegex(@"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(?<d>[a-zA-Z0-9.-]+)(?:\s|$)")] private static partial Regex HostsLineRegex();
    [GeneratedRegex(@"^\|\|(?<d>[a-zA-Z0-9.-]+)\^(?:\$.*)?$")] private static partial Regex AbpDomainRegex();
    [GeneratedRegex(@"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")] private static partial Regex DomainRegex();
}
