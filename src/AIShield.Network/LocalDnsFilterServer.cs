using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AIShield.Core.Models;

namespace AIShield.Network;

public sealed record DnsBlockDecision(bool Blocked, string Category, string MatchedRule);

public sealed class LocalDnsRuleSet
{
    public HashSet<string> Allowed { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Ads { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Trackers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Malicious { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Parental { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool AdBlockingEnabled { get; init; } = true;
    public bool TrackerBlockingEnabled { get; init; } = true;
    public bool PhishingBlockingEnabled { get; init; } = true;
    public bool IsPaused { get; init; }

    public int TotalBlockedRuleCount =>
        (AdBlockingEnabled ? Ads.Count : 0) +
        (TrackerBlockingEnabled ? Trackers.Count : 0) +
        (PhishingBlockingEnabled ? Malicious.Count : 0) +
        Parental.Count;
}

/// <summary>
/// Loopback-only RFC 1035 UDP DNS filtering proxy (127.0.0.1 and optionally ::1).
/// Never exposes an open resolver to LAN/internet, never installs root certificates,
/// never intercepts HTTPS traffic, and always bypasses captive-portal / local LAN domains.
/// </summary>
public sealed class LocalDnsFilterServer : IDisposable
{
    public const string SelfTestBlockedDomain = "adtest.aishield.invalid";
    private static readonly string[] SafeBypassSuffixes = [
        "localhost", "local", "lan", "internal", "home.arpa",
        "msftconnecttest.com", "msftncsi.com", "connectivitycheck.gstatic.com",
        "detectportal.firefox.com", "captive.apple.com"
    ];

    private readonly ConcurrentDictionary<string, (byte[] Packet, DateTimeOffset ExpiresAt)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _uniqueBlocked = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastPhishNotify = new(StringComparer.OrdinalIgnoreCase);
    private UdpClient? _udp4;
    private UdpClient? _udp6;
    private CancellationTokenSource? _cts;
    private Task? _loop4;
    private Task? _loop6;
    private volatile LocalDnsRuleSet _rules = new();
    private volatile IPEndPoint[] _upstreams = [new(IPAddress.Parse("1.1.1.1"), 53), new(IPAddress.Parse("9.9.9.9"), 53)];

    public int BoundPort { get; private set; }
    public bool IsRunning => _udp4 is not null;
    public bool IsIpv6Running => _udp6 is not null;
    public long TotalQueries;
    public long BlockedAdQueries;
    public long BlockedTrackerQueries;
    public long BlockedMaliciousQueries;
    public long BlockedParentalQueries;
    public int UniqueBlockedDomainsCount => _uniqueBlocked.Count;
    public IReadOnlyList<string> UpstreamSummary => _upstreams.Select(u => u.Address.ToString()).ToList();

    public event Action<string, string, string>? DomainBlocked;

    public void UpdateRules(LocalDnsRuleSet rules) => _rules = rules ?? new LocalDnsRuleSet();

    public void SetUpstreams(IEnumerable<string> ipStrings)
    {
        List<IPEndPoint> list = [];
        foreach (string raw in ipStrings)
        {
            if (IPAddress.TryParse(raw.Trim(), out IPAddress? ip) && !IPAddress.IsLoopback(ip))
                list.Add(new IPEndPoint(ip, 53));
        }
        if (list.Count == 0)
            list.AddRange([new(IPAddress.Parse("1.1.1.1"), 53), new(IPAddress.Parse("9.9.9.9"), 53)]);
        _upstreams = list.ToArray();
    }

    public (bool Success, string Message) Start(int port = 53, bool tryIpv6 = true)
    {
        if (IsRunning) return (true, $"DNS filter already running on 127.0.0.1:{BoundPort}.");
        try
        {
            _udp4 = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            BoundPort = ((IPEndPoint)_udp4.Client.LocalEndPoint!).Port;
            _cts = new CancellationTokenSource();
            _loop4 = Task.Run(() => ServeLoopAsync(_udp4, _cts.Token));

            if (tryIpv6 && Socket.OSSupportsIPv6)
            {
                try
                {
                    _udp6 = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, BoundPort));
                    _loop6 = Task.Run(() => ServeLoopAsync(_udp6, _cts.Token));
                }
                catch { _udp6?.Dispose(); _udp6 = null; }
            }
            return (true, $"Local DNS filter active on 127.0.0.1:{BoundPort}" + (IsIpv6Running ? $" and [::1]:{BoundPort}." : " (IPv4)."));
        }
        catch (Exception ex)
        {
            Stop();
            return (false, $"Could not bind local DNS filter on 127.0.0.1:{port}: {ex.Message}");
        }
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _udp4?.Close(); _udp4?.Dispose(); } catch { }
        try { _udp6?.Close(); _udp6?.Dispose(); } catch { }
        _udp4 = null; _udp6 = null; _cts?.Dispose(); _cts = null;
        BoundPort = 0;
        _cache.Clear();
    }

    public static DnsBlockDecision EvaluateDomain(string qname, LocalDnsRuleSet rules)
    {
        string d = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length == 0) return new(false, "", "");
        if (d == SelfTestBlockedDomain) return new(true, "Advertisement", SelfTestBlockedDomain);

        if (SafeBypassSuffixes.Any(s => d == s || d.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)))
            return new(false, "", "");
        if (MatchesExactOrParent(d, rules.Allowed))
            return new(false, "", "");
        if (rules.IsPaused) return new(false, "", "");

        if (rules.PhishingBlockingEnabled && MatchesExactOrParent(d, rules.Malicious) is true)
            return new(true, "Phishing / Malicious", d);
        if (MatchesExactOrParent(d, rules.Parental))
            return new(true, "Parental Control", d);
        if (rules.TrackerBlockingEnabled && MatchesExactOrParent(d, rules.Trackers))
            return new(true, "Advertising Tracker", d);
        if (rules.AdBlockingEnabled && MatchesExactOrParent(d, rules.Ads))
            return new(true, "Advertisement", d);
        return new(false, "", "");
    }

    public static bool MatchesExactOrParent(string domain, HashSet<string> set)
    {
        if (set.Count == 0) return false;
        string cur = domain;
        while (cur.Length > 0)
        {
            if (set.Contains(cur)) return true;
            int dot = cur.IndexOf('.');
            if (dot < 0 || dot >= cur.Length - 1) break;
            cur = cur[(dot + 1)..];
        }
        return false;
    }

    public static bool TryParseQuestion(ReadOnlySpan<byte> packet, out string qname, out ushort qtype, out int questionEndOffset)
    {
        qname = ""; qtype = 0; questionEndOffset = 0;
        if (packet.Length < 17) return false;
        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        if (qdCount == 0) return false;

        int pos = 12;
        StringBuilder sb = new();
        int jumps = 0;
        while (pos < packet.Length && jumps++ < 64)
        {
            byte len = packet[pos++];
            if (len == 0) break;
            if ((len & 0xC0) != 0) return false; // compressed query name unexpected
            if (pos + len > packet.Length) return false;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet.Slice(pos, len)));
            pos += len;
        }
        if (pos + 4 > packet.Length) return false;
        qname = sb.ToString().ToLowerInvariant();
        qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(pos, 2));
        questionEndOffset = pos + 4;
        return qname.Length > 0;
    }

    public static byte[] BuildBlockedResponse(ReadOnlySpan<byte> query, ushort qtype, int questionEndOffset)
    {
        // A (1) -> 0.0.0.0 | AAAA (28) -> :: | other -> NXDOMAIN (rc=3)
        bool sinkhole = qtype is 1 or 28;
        int ansLen = qtype == 1 ? 16 : (qtype == 28 ? 28 : 0);
        byte[] resp = new byte[questionEndOffset + ansLen];
        query[..questionEndOffset].CopyTo(resp);
        resp[2] = (byte)(0x80 | (query[2] & 0x01)); // QR=1, keep RD
        resp[3] = (byte)(sinkhole ? 0x80 : 0x83);   // RA=1, RCODE=0 or NXDOMAIN(3)
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), (ushort)(sinkhole ? 1 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 0);
        if (sinkhole)
        {
            int o = questionEndOffset;
            resp[o++] = 0xC0; resp[o++] = 0x0C; // pointer to question QNAME
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(o, 2), qtype); o += 2;
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(o, 2), 1); o += 2; // IN
            BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(o, 4), 60); o += 4; // TTL 60s
            ushort rdLen = (ushort)(qtype == 1 ? 4 : 16);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(o, 2), rdLen); o += 2;
            // remainder already zeroed (0.0.0.0 or ::)
        }
        return resp;
    }

    public static byte[] BuildQueryPacket(string domain, ushort qtype = 1, ushort id = 0xA153)
    {
        List<byte> buf = new(64) { (byte)(id >> 8), (byte)(id & 0xFF), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        foreach (string label in domain.Trim().TrimEnd('.').Split('.'))
        {
            byte[] lb = Encoding.ASCII.GetBytes(label);
            buf.Add((byte)lb.Length);
            buf.AddRange(lb);
        }
        buf.Add(0);
        buf.Add((byte)(qtype >> 8)); buf.Add((byte)(qtype & 0xFF));
        buf.Add(0); buf.Add(1);
        return buf.ToArray();
    }

    public static async Task<string?> QueryLocalARecordAsync(int port, string domain, int timeoutMs = 2500)
    {
        using UdpClient client = new();
        client.Client.ReceiveTimeout = timeoutMs;
        byte[] req = BuildQueryPacket(domain, 1, (ushort)Random.Shared.Next(1, 65000));
        await client.SendAsync(req, new IPEndPoint(IPAddress.Loopback, port));
        using CancellationTokenSource cts = new(timeoutMs);
        UdpReceiveResult res = await client.ReceiveAsync(cts.Token);
        byte[] p = res.Buffer;
        if (p.Length < 12) return null;
        int rcode = p[3] & 0x0F;
        if (rcode == 3) return "NXDOMAIN";
        ushort an = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6, 2));
        if (an == 0) return null;
        // Return last 4 bytes if A record ends cleanly
        if (TryParseQuestion(p, out _, out _, out int o) && o + 16 <= p.Length)
        {
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(o + 10, 2));
            if (rdLen == 4 && o + 16 <= p.Length)
                return new IPAddress(p.AsSpan(o + 12, 4)).ToString();
        }
        return "RESOLVED";
    }

    private async Task ServeLoopAsync(UdpClient listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult recv = await listener.ReceiveAsync(ct);
                _ = HandleQueryAsync(listener, recv.Buffer, recv.RemoteEndPoint, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    private async Task HandleQueryAsync(UdpClient listener, byte[] query, IPEndPoint clientEp, CancellationToken ct)
    {
        Interlocked.Increment(ref TotalQueries);
        try
        {
            if (!TryParseQuestion(query, out string qname, out ushort qtype, out int qEnd))
                return;

            DnsBlockDecision dec = EvaluateDomain(qname, _rules);
            if (dec.Blocked)
            {
                byte[] resp = BuildBlockedResponse(query, qtype, qEnd);
                await listener.SendAsync(resp, clientEp, ct);
                if (qname != SelfTestBlockedDomain)
                {
                    _uniqueBlocked.TryAdd(qname, 0);
                    if (dec.Category.Contains("Phishing", StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref BlockedMaliciousQueries);
                        DateTimeOffset now = DateTimeOffset.UtcNow;
                        if (!_lastPhishNotify.TryGetValue(qname, out var prev) || (now - prev) > TimeSpan.FromSeconds(45))
                        {
                            _lastPhishNotify[qname] = now;
                            DomainBlocked?.Invoke(qname, dec.Category, "LocalDNS");
                        }
                    }
                    else if (dec.Category.Contains("Parental", StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref BlockedParentalQueries);
                        DomainBlocked?.Invoke(qname, dec.Category, "LocalDNS");
                    }
                    else if (dec.Category.Contains("Tracker", StringComparison.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref BlockedTrackerQueries);
                        DomainBlocked?.Invoke(qname, dec.Category, "LocalDNS");
                    }
                    else
                    {
                        Interlocked.Increment(ref BlockedAdQueries);
                        DomainBlocked?.Invoke(qname, dec.Category, "LocalDNS");
                    }
                }
                return;
            }

            // Cache hit for allowed records
            string cacheKey = $"{qname}|{qtype}";
            if (_cache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow && cached.Packet.Length >= 2)
            {
                byte[] copy = (byte[])cached.Packet.Clone();
                copy[0] = query[0]; copy[1] = query[1];
                await listener.SendAsync(copy, clientEp, ct);
                return;
            }

            // Forward to original upstream DNS server(s)
            byte[]? upstreamResp = await ForwardUpstreamAsync(query, ct);
            if (upstreamResp is not null)
            {
                if (_cache.Count > 2048) _cache.Clear();
                _cache[cacheKey] = (upstreamResp, DateTimeOffset.UtcNow.AddSeconds(60));
                await listener.SendAsync(upstreamResp, clientEp, ct);
            }
            else
            {
                byte[] servFail = (byte[])query.Clone();
                servFail[2] = (byte)(0x80 | (query[2] & 0x01));
                servFail[3] = 0x82; // SERVFAIL
                await listener.SendAsync(servFail, clientEp, ct);
            }
        }
        catch { }
    }

    private async Task<byte[]?> ForwardUpstreamAsync(byte[] query, CancellationToken ct)
    {
        foreach (IPEndPoint ep in _upstreams)
        {
            try
            {
                using UdpClient fwd = new(ep.AddressFamily);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromMilliseconds(2200));
                await fwd.SendAsync(query, ep, cts.Token);
                var res = await fwd.ReceiveAsync(cts.Token);
                if (res.Buffer.Length >= 12) return res.Buffer;
            }
            catch { }
        }
        return null;
    }

    public void Dispose() => Stop();
}
