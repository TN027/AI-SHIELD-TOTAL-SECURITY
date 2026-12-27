using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Network;

public sealed class WindowsFirewallService : IFirewallService
{
    private const string RulePrefix = "AIShield_Block_";
    private readonly IFirewallLedgerRepository _ledger;
    private readonly IActivityRepository _activity;
    private readonly ILogger<WindowsFirewallService> _logger;

    public WindowsFirewallService(IFirewallLedgerRepository ledger, IActivityRepository activity, ILogger<WindowsFirewallService> logger)
    { _ledger = ledger; _activity = activity; _logger = logger; }

    public async Task<FirewallStatusSnapshot> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var profTask = ProcessRunner.RunAsync("netsh.exe", ["advfirewall", "show", "allprofiles"], TimeSpan.FromSeconds(5), cancellationToken: cancellationToken);
            var ruleTask = ProcessRunner.RunAsync("netsh.exe", ["advfirewall", "firewall", "show", "rule", "name=all", "dir=in"], TimeSpan.FromSeconds(6), cancellationToken: cancellationToken);
            var managedTask = _ledger.GetAllAsync(cancellationToken);
            await Task.WhenAll(profTask, ruleTask, managedTask);

            var profRes = profTask.Result;
            if (profRes.TimedOut || profRes.ExitCode != 0)
                return new(false, [], [], profRes.TimedOut ? "Windows Firewall query timed out." : $"Could not query Windows Firewall (exit {profRes.ExitCode}).");

            var profiles = ParseProfiles(profRes.StandardOutput);
            var managed = managedTask.Result;
            List<FirewallRuleInfo> rules = managed.Where(m => m.IsActive)
                .Select(m => new FirewallRuleInfo(m.RuleName, m.DisplayName, m.Direction, m.Action, true, "All", true)).ToList();

            var ruleRes = ruleTask.Result;
            if (!ruleRes.TimedOut && ruleRes.ExitCode == 0) rules.AddRange(ParseRulesSample(ruleRes.StandardOutput, 35));

            bool allOn = profiles.Count > 0 && profiles.All(p => p.Enabled);
            return new(true, profiles, rules, allOn ? "All Windows Firewall profiles are enabled." : "One or more Windows Firewall profiles are disabled.");
        }
        catch (Exception ex) { _logger.LogWarning(ex, "Firewall query failed."); return new(false, [], [], ex.Message); }
    }

    public async Task<(bool Success, string Message)> EnableFirewallAsync(CancellationToken cancellationToken = default)
    {
        var res = await ProcessRunner.RunAsync("netsh.exe", ["advfirewall", "set", "allprofiles", "state", "on"], TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        if (res.ExitCode == 0)
        {
            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Firewall, ActivitySeverity.Success, "Windows Firewall enabled", "Enabled Domain, Private, and Public profiles."), cancellationToken);
            return (true, "Windows Firewall enabled for all profiles.");
        }
        return (false, "Enabling Windows Firewall requires administrator privileges.");
    }

    public async Task<(bool Success, string Message)> AddBlockProgramRuleAsync(string displayName, string programPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(displayName) || !PathGuard.TryNormalizePath(programPath, out string norm) || !File.Exists(norm))
            return (false, "Provide a valid display name and existing executable path.");

        // Prevent duplicate AI Shield rules for the exact same executable
        var existing = await _ledger.GetAllAsync(cancellationToken);
        if (existing.Any(r => r.IsActive && string.Equals(r.ProgramPath, norm, StringComparison.OrdinalIgnoreCase)))
            return (false, $"An active AI Shield firewall rule already exists for '{Path.GetFileName(norm)}'.");

        string safeName = RulePrefix + Guid.NewGuid().ToString("N")[..12];
        var res = await ProcessRunner.RunAsync("netsh.exe",
            ["advfirewall", "firewall", "add", "rule", $"name={safeName}", "dir=out", "action=block", $"program={norm}", "enable=yes"],
            TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        if (res.ExitCode != 0)
            return (false, $"Failed to add firewall rule (administrator rights required): {res.StandardError.Trim()}");

        await _ledger.RecordAsync(new(Guid.NewGuid().ToString("N"), safeName, displayName.Trim(), "Outbound", "Block", norm, DateTimeOffset.UtcNow, true), cancellationToken);
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Firewall, ActivitySeverity.Warning, $"Blocked outbound access: {displayName}", $"Program: {norm}", norm), cancellationToken);
        return (true, $"Added reversible outbound block rule '{displayName}'.");
    }

    public async Task<(bool Success, string Message)> RemoveManagedRuleAsync(string recordId, CancellationToken cancellationToken = default)
    {
        var rec = (await _ledger.GetAllAsync(cancellationToken)).FirstOrDefault(r => r.Id == recordId && r.IsActive);
        if (rec is null) return (false, "Managed rule not found or already removed.");
        if (!rec.RuleName.StartsWith(RulePrefix, StringComparison.Ordinal)) return (false, "Refused to remove non-AI Shield firewall rule.");

        var res = await ProcessRunner.RunAsync("netsh.exe", ["advfirewall", "firewall", "delete", "rule", $"name={rec.RuleName}"], TimeSpan.FromSeconds(10), cancellationToken: cancellationToken);
        if (res.ExitCode != 0) return (false, "Removing rule requires administrator privileges.");
        await _ledger.MarkRemovedAsync(rec.Id, cancellationToken);
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Firewall, ActivitySeverity.Info, $"Removed AI Shield firewall rule: {rec.DisplayName}", "Rolled back rule."), cancellationToken);
        return (true, $"Removed rule '{rec.DisplayName}'.");
    }

    public async Task<(bool Success, string Message)> RestoreAllManagedRulesAsync(CancellationToken cancellationToken = default)
    {
        var active = (await _ledger.GetAllAsync(cancellationToken)).Where(r => r.IsActive).ToList();
        if (active.Count == 0) return (true, "No active AI Shield-managed firewall rules to roll back.");
        int removed = 0;
        foreach (var rec in active)
        {
            var r = await RemoveManagedRuleAsync(rec.Id, cancellationToken);
            if (r.Success) removed++;
        }
        return (removed == active.Count, $"Removed {removed} of {active.Count} AI Shield-managed firewall rule(s). System/enterprise rules were untouched.");
    }

    public Task<IReadOnlyList<ManagedFirewallRuleRecord>> GetManagedRulesAsync(CancellationToken cancellationToken = default)
        => _ledger.GetAllAsync(cancellationToken);

    public static IReadOnlyList<FirewallProfileStatus> ParseProfiles(string output)
    {
        List<FirewallProfileStatus> list = [];
        string? curName = null; bool enabled = false; string policy = "BlockInbound,AllowOutbound";
        foreach (string raw in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.Trim();
            if (line.EndsWith("Profile Settings:", StringComparison.OrdinalIgnoreCase))
            {
                if (curName is not null) list.Add(BuildProfile(curName, enabled, policy));
                curName = line.Replace("Profile Settings:", "", StringComparison.OrdinalIgnoreCase).Trim();
                enabled = false;
            }
            else if (line.StartsWith("State", StringComparison.OrdinalIgnoreCase)) enabled = line.Contains("ON", StringComparison.OrdinalIgnoreCase);
            else if (line.StartsWith("Firewall Policy", StringComparison.OrdinalIgnoreCase)) policy = line[(line.IndexOf(' ') + 1)..].Replace("Policy", "", StringComparison.OrdinalIgnoreCase).Trim();
        }
        if (curName is not null) list.Add(BuildProfile(curName, enabled, policy));
        return list;
    }

    private static FirewallProfileStatus BuildProfile(string name, bool on, string policy)
    {
        string[] parts = policy.Split(',');
        return new(name, on, parts.Length > 0 ? parts[0].Trim() : "BlockInbound", parts.Length > 1 ? parts[1].Trim() : "AllowOutbound");
    }

    private static IReadOnlyList<FirewallRuleInfo> ParseRulesSample(string output, int max)
    {
        List<FirewallRuleInfo> list = [];
        string? name = null; string dir = "In"; string act = "Allow"; bool en = true; string prof = "Any";
        foreach (string raw in output.Split(['\r', '\n']))
        {
            string l = raw.Trim();
            if (l.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase))
            {
                if (name is not null && list.Count < max) list.Add(new(name, name, dir, act, en, prof, name.StartsWith(RulePrefix, StringComparison.Ordinal)));
                if (list.Count >= max) break;
                name = l[10..].Trim();
            }
            else if (l.StartsWith("Enabled:", StringComparison.OrdinalIgnoreCase)) en = l[8..].Trim().Equals("Yes", StringComparison.OrdinalIgnoreCase);
            else if (l.StartsWith("Direction:", StringComparison.OrdinalIgnoreCase)) dir = l[10..].Trim();
            else if (l.StartsWith("Action:", StringComparison.OrdinalIgnoreCase)) act = l[7..].Trim();
            else if (l.StartsWith("Profiles:", StringComparison.OrdinalIgnoreCase)) prof = l[9..].Trim();
        }
        return list;
    }
}

/// <summary>
/// 100% offline local domain blocklist and phishing URL heuristic analyzer.
/// Zero external URL reputation APIs, zero browsing history collection, zero HTTPS interception.
/// </summary>
public sealed partial class OfflineWebProtectionService : IWebReputationService
{
    private readonly AIShieldStorageOptions _storage;
    private readonly IActivityRepository _activity;
    private readonly HashSet<string> _blockedDomains = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _loadedAt = DateTime.MinValue;

    public OfflineWebProtectionService(AIShieldStorageOptions storage, IActivityRepository activity)
    { _storage = storage; _activity = activity; ReloadLists(); }

    public NetworkProtectionStatus GetProtectionStatus()
    {
        ReloadLists();
        bool extInstalled = DetectBrowserExtensionInstalled(out string browsers);
        string summary = extInstalled
            ? $"Browser Extension Detected ({browsers}). Offline local analysis active ({_blockedDomains.Count} blocked domain(s)); zero external APIs or TLS interception."
            : $"Limited Web Protection (offline local analysis active; {_blockedDomains.Count} local blocked domain(s)). Load '{Path.Combine(AIShieldPaths.AppInstallDirectory, "browser-extension")}' in Edge/Chrome/Firefox for browser-level blocking. Zero external URL APIs or TLS interception used.";
        return new(extInstalled, false, false, summary);
    }

    private static bool DetectBrowserExtensionInstalled(out string browsers)
    {
        List<string> found = [];
        try
        {
            string[] regPaths = [
                @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
                @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
                @"SOFTWARE\Google\Chrome\NativeMessagingHosts\com.aishield.localweb",
                @"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.aishield.localweb",
                @"SOFTWARE\Mozilla\NativeMessagingHosts\com.aishield.localweb"
            ];
            foreach (string rp in regPaths)
            {
                using var hkcu = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(rp);
                if (hkcu is not null)
                {
                    if (rp.Contains("Edge")) found.Add("Edge");
                    else if (rp.Contains("Chrome")) found.Add("Chrome");
                    else if (rp.Contains("Mozilla")) found.Add("Firefox");
                }
            }
        }
        catch { }
        var distinct = found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        browsers = string.Join(", ", distinct);
        return distinct.Count > 0;
    }

    public async Task<WebReputationResult> CheckUrlAsync(string rawUrl, CancellationToken cancellationToken = default)
    {
        ReloadLists();
        if (string.IsNullOrWhiteSpace(rawUrl) || !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https"))
            return new(rawUrl ?? "", true, "Invalid", false, "Enter a valid http:// or https:// URL.", ["Invalid URL syntax"]);

        List<string> indicators = EvaluateLocalPhishingHeuristics(uri);
        bool blocklistHit = IsDomainBlocked(uri.Host);
        if (blocklistHit) indicators.Insert(0, $"Domain '{uri.Host}' matched local blocked_domains.txt threat list.");

        bool suspicious = blocklistHit || indicators.Count >= 2;
        string risk = blocklistHit ? "High" : suspicious ? "Medium" : "Low";
        string summary = suspicious
            ? $"Warning ({risk} risk, offline check): {string.Join(" ", indicators)}"
            : "No local phishing indicators matched (offline heuristic cannot guarantee website safety).";

        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.WebProtection,
            suspicious ? ActivitySeverity.Warning : ActivitySeverity.Info, $"Offline URL check: {uri.Host}", summary), cancellationToken);
        return new(uri.AbsoluteUri, suspicious, risk, false, summary, indicators);
    }

    public bool IsDomainBlocked(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (_blockedDomains.Contains(h)) return true;
        int dot = h.IndexOf('.');
        while (dot > 0 && dot < h.Length - 1)
        {
            h = h[(dot + 1)..];
            if (_blockedDomains.Contains(h)) return true;
            dot = h.IndexOf('.');
        }
        return false;
    }

    public static List<string> EvaluateLocalPhishingHeuristics(Uri uri)
    {
        List<string> list = [];
        if (uri.Scheme == "http") list.Add("Uses unencrypted HTTP instead of HTTPS.");
        if (IpHostRegex().IsMatch(uri.Host)) list.Add("Uses raw IP address instead of a domain name.");
        if (uri.Host.Contains("xn--", StringComparison.OrdinalIgnoreCase)) list.Add("Contains punycode IDN characters (check for lookalike spoofing).");
        if (uri.Host.Split('.').Length >= 5) list.Add("Excessive subdomain depth commonly seen in phishing URLs.");
        if (uri.UserInfo.Length > 0) list.Add("Contains '@' user-info component used to obscure real host.");
        if (uri.AbsoluteUri.Contains("login", StringComparison.OrdinalIgnoreCase) && (uri.Host.EndsWith(".zip") || uri.Host.EndsWith(".tk") || uri.Host.EndsWith(".xyz")))
            list.Add("Credential-themed path on high-abuse top-level domain.");
        string lowerAll = uri.AbsoluteUri.ToLowerInvariant();
        if ((lowerAll.Contains("upi") || lowerAll.Contains("kyc") || lowerAll.Contains("netbanking") || lowerAll.Contains("verify-account")) &&
            !uri.Host.EndsWith(".gov.in", StringComparison.OrdinalIgnoreCase) && !uri.Host.EndsWith(".nic.in", StringComparison.OrdinalIgnoreCase) && uri.Scheme == "http")
            list.Add("Unencrypted financial/KYC-themed URL (common phishing indicator).");
        if (lowerAll.Contains("techsupport") || lowerAll.Contains("microsoft-support") || lowerAll.Contains("virus-alert") || lowerAll.Contains("free-crack"))
            list.Add("Tech-support scam or fake-download lure keyword detected.");
        return list;
    }

    private void ReloadLists()
    {
        string path = Path.Combine(_storage.EffectiveDefinitionsReadDirectory, "blocked_domains.txt");
        if (!File.Exists(path)) return;
        try
        {
            DateTime wt = File.GetLastWriteTimeUtc(path);
            if (wt <= _loadedAt) return;
            _blockedDomains.Clear();
            foreach (string raw in File.ReadLines(path))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                _blockedDomains.Add(line.ToLowerInvariant());
            }
            _loadedAt = wt;
        }
        catch { }
    }

    [GeneratedRegex(@"^\d{1,3}(?:\.\d{1,3}){3}$")]
    private static partial Regex IpHostRegex();
}

public static class NetworkServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldNetwork(this IServiceCollection services)
    {
        services.AddSingleton<LocalDnsFilterServer>();
        services.AddSingleton<WindowsDnsConfigurator>();
        services.AddSingleton<IFirewallService, WindowsFirewallService>();
        services.AddSingleton<IWebReputationService, OfflineWebProtectionService>();
        services.AddSingleton<IAdBlockerService, AdBlockerService>();
        return services;
    }
}
