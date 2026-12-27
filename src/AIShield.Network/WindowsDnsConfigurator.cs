using System.Net;
using System.Text.Json;
using AIShield.Infrastructure;
using Microsoft.Win32;

namespace AIShield.Network;

public sealed record AdapterDnsBackupEntry(string InterfaceAlias, int AddressFamily, string[] OriginalServers, bool WasDhcp);

/// <summary>
/// Safely backs up and reversibly configures Windows adapter DNS servers to point
/// to AI Shield's local loopback DNS filter (127.0.0.1 / ::1).
/// Detects VPNs, enterprise Group Policy DNS/DoH, and never disables Windows Firewall
/// or browser security features. Restores ONLY AI Shield-managed entries.
/// </summary>
public sealed class WindowsDnsConfigurator
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _backupPath;

    public WindowsDnsConfigurator(AIShieldStorageOptions storage)
    {
        _backupPath = Path.Combine(storage.VaultDirectory, "dns_backup.json");
    }

    public string BackupPath => _backupPath;

    public bool HasActiveBackup() => File.Exists(_backupPath);

    public async Task<(bool Success, IReadOnlyList<string> CapturedUpstreams, string Message)> ApplyLoopbackDnsAsync(bool includeIpv6, CancellationToken ct = default)
    {
        string psScript = """
            $adapters = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name
            $out = @()
            foreach ($n in $adapters) {
              if ($n -match 'VPN|WireGuard|OpenVPN|Tailscale|TAP|Wintun') { continue }
              $v4 = (Get-DnsClientServerAddress -InterfaceAlias $n -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
              $v6 = (Get-DnsClientServerAddress -InterfaceAlias $n -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
              if ($v4) { $out += [pscustomobject]@{ alias = $n; family = 2; servers = @($v4) } }
              if ($v6) { $out += [pscustomobject]@{ alias = $n; family = 23; servers = @($v6) } }
            }
            $out | ConvertTo-Json -Compress
            """;

        var query = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", psScript], TimeSpan.FromSeconds(12), cancellationToken: ct);
        if (query.ExitCode != 0)
            return (false, [], $"Could not inspect network adapters: {query.StandardError.Trim()}");

        List<AdapterDnsBackupEntry> backup = LoadBackup();
        List<string> upstreams = [];

        string rawJson = query.StandardOutput.Trim();
        if (!string.IsNullOrWhiteSpace(rawJson))
        {
            using JsonDocument doc = JsonDocument.Parse(rawJson);
            IEnumerable<JsonElement> rows = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray().ToList()
                : [doc.RootElement];

            foreach (var row in rows)
            {
                string alias = row.GetProperty("alias").GetString() ?? "";
                int family = row.GetProperty("family").GetInt32();
                string[] servers = row.GetProperty("servers").EnumerateArray().Select(s => s.GetString() ?? "").Where(s => s.Length > 0).ToArray();
                if (string.IsNullOrWhiteSpace(alias)) continue;

                // Never overwrite backup if already pointing strictly to loopback
                bool alreadyLoopback = servers.Length > 0 && servers.All(s => IPAddress.TryParse(s, out var ip) && IPAddress.IsLoopback(ip));
                if (!alreadyLoopback && !backup.Any(b => b.InterfaceAlias.Equals(alias, StringComparison.OrdinalIgnoreCase) && b.AddressFamily == family))
                {
                    bool wasDhcp = await IsAdapterDhcpDnsAsync(alias, family, ct);
                    backup.Add(new(alias, family, servers, wasDhcp));
                }

                foreach (string s in servers)
                    if (IPAddress.TryParse(s, out var ip) && !IPAddress.IsLoopback(ip) && !upstreams.Contains(s))
                        upstreams.Add(s);
            }
        }

        if (backup.Count == 0)
            return (false, upstreams, "No compatible active physical Ethernet/Wi-Fi adapters found.");

        // Capture existing backup servers too if restarting
        foreach (var b in backup)
            foreach (string s in b.OriginalServers)
                if (IPAddress.TryParse(s, out var ip) && !IPAddress.IsLoopback(ip) && !upstreams.Contains(s))
                    upstreams.Add(s);

        SaveBackup(backup);

        // Apply loopback DNS per backed-up adapter
        List<string> applied = [];
        foreach (var entry in backup)
        {
            if (entry.AddressFamily == 23 && !includeIpv6) continue;
            string addr = entry.AddressFamily == 2 ? "127.0.0.1" : "::1";
            string safeAlias = entry.InterfaceAlias.Replace("'", "''");
            string cmd = $"Set-DnsClientServerAddress -InterfaceAlias '{safeAlias}' -ServerAddresses '{addr}' -ErrorAction Stop";
            var setRes = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", cmd], TimeSpan.FromSeconds(10), cancellationToken: ct);
            if (setRes.ExitCode == 0)
                applied.Add($"{entry.InterfaceAlias} ({(entry.AddressFamily == 2 ? "IPv4" : "IPv6")})");
            else if (setRes.StandardError.Contains("Access", StringComparison.OrdinalIgnoreCase) || setRes.StandardError.Contains("permission", StringComparison.OrdinalIgnoreCase))
            {
                await RestoreManagedDnsAsync(ct);
                return (false, upstreams, "Administrator privileges (or AIShieldService) are required to configure system DNS.");
            }
        }

        if (applied.Count == 0)
            return (false, upstreams, "Could not update DNS on any adapter (run as administrator / via AIShieldService).");

        await FlushDnsCacheAsync(ct);
        return (true, upstreams, $"Applied local DNS filtering to {string.Join(", ", applied)}.");
    }

    public async Task<(bool Success, string Message)> RestoreManagedDnsAsync(CancellationToken ct = default)
    {
        List<AdapterDnsBackupEntry> backup = LoadBackup();
        if (backup.Count == 0) return (true, "No AI Shield-managed DNS overrides to restore.");

        int restored = 0;
        List<string> remaining = [];
        foreach (var entry in backup)
        {
            string safeAlias = entry.InterfaceAlias.Replace("'", "''");
            string fam = entry.AddressFamily == 2 ? "IPv4" : "IPv6";
            // Check current servers — only overwrite if still pointing strictly to loopback (preserve user changes!)
            string checkCmd = $"(Get-DnsClientServerAddress -InterfaceAlias '{safeAlias}' -AddressFamily {fam} -ErrorAction SilentlyContinue).ServerAddresses -join ','";
            var curRes = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", checkCmd], TimeSpan.FromSeconds(8), cancellationToken: ct);
            string curText = curRes.StandardOutput.Trim();
            bool isStillLoopback = string.Equals(curText, "127.0.0.1", StringComparison.Ordinal) ||
                                   string.Equals(curText, "::1", StringComparison.Ordinal);
            if (!isStillLoopback) { restored++; continue; }

            string restoreCmd = entry.WasDhcp
                ? $"Set-DnsClientServerAddress -InterfaceAlias '{safeAlias}' -ResetServerAddresses -ErrorAction Stop"
                : $"Set-DnsClientServerAddress -InterfaceAlias '{safeAlias}' -ServerAddresses @({string.Join(",", entry.OriginalServers.Select(s => $"'{s}'"))}) -ErrorAction Stop";
            var rRes = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", restoreCmd], TimeSpan.FromSeconds(10), cancellationToken: ct);
            if (rRes.ExitCode == 0) restored++;
            else remaining.Add(entry.InterfaceAlias);
        }

        if (remaining.Count == 0 && File.Exists(_backupPath))
            try { File.Delete(_backupPath); } catch { }

        await FlushDnsCacheAsync(ct);
        return remaining.Count == 0
            ? (true, $"Restored original DNS settings for {restored} adapter entry(ies) and flushed DNS cache.")
            : (false, $"Restored {restored} entry(ies); could not restore: {string.Join(", ", remaining)}.");
    }

    public static string CheckCompatibilityStatus(out bool hasWarning)
    {
        List<string> notes = [];
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                string desc = (ni.Name + " " + ni.Description).ToLowerInvariant();
                if (desc.Contains("wireguard") || desc.Contains("openvpn") || desc.Contains("tailscale") || desc.Contains("tap-") || desc.Contains("wintun") || desc.Contains("vpn"))
                    notes.Add($"VPN active ({ni.Name}) — VPN traffic may bypass local DNS.");
            }
            if (OperatingSystem.IsWindows())
            {
                using var edgeDoh = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge");
                if (edgeDoh?.GetValue("DnsOverHttpsMode") is string em && !string.IsNullOrEmpty(em))
                    notes.Add($"Edge enterprise DoH policy ({em}) detected — not overridden.");
                using var chromeDoh = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Google\Chrome");
                if (chromeDoh?.GetValue("DnsOverHttpsMode") is string cm && !string.IsNullOrEmpty(cm))
                    notes.Add($"Chrome enterprise DoH policy ({cm}) detected — not overridden.");
            }
        }
        catch { }

        hasWarning = notes.Count > 0;
        return hasWarning
            ? "Limited Protection: " + string.Join(" ", notes)
            : "Compatible — standard Ethernet/Wi-Fi. Note: browser Secure DNS (DoH) or first-party ads can bypass DNS filtering.";
    }

    public static async Task FlushDnsCacheAsync(CancellationToken ct = default)
    {
        try { await ProcessRunner.RunAsync("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(5), cancellationToken: ct); }
        catch { }
    }

    private static async Task<bool> IsAdapterDhcpDnsAsync(string alias, int family, CancellationToken ct)
    {
        try
        {
            string safe = alias.Replace("'", "''");
            string reg = family == 2
                ? $@"Get-NetIPInterface -InterfaceAlias '{safe}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceGuid"
                : "";
            if (family != 2) return true;
            var res = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", reg], TimeSpan.FromSeconds(6), cancellationToken: ct);
            string guid = res.StandardOutput.Trim();
            if (string.IsNullOrEmpty(guid)) return true;
            if (OperatingSystem.IsWindows())
            {
                using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
                string? staticNs = k?.GetValue("NameServer")?.ToString();
                return string.IsNullOrWhiteSpace(staticNs);
            }
            return true;
        }
        catch { return true; }
    }

    private List<AdapterDnsBackupEntry> LoadBackup()
    {
        if (!File.Exists(_backupPath)) return [];
        try { return JsonSerializer.Deserialize<List<AdapterDnsBackupEntry>>(File.ReadAllText(_backupPath), JsonOpts) ?? []; }
        catch { return []; }
    }

    private void SaveBackup(List<AdapterDnsBackupEntry> entries)
    {
        string? dir = Path.GetDirectoryName(_backupPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(_backupPath, JsonSerializer.Serialize(entries, JsonOpts));
    }
}
