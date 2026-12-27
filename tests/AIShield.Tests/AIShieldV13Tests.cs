using AIShield.Core;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using AIShield.Network;
using AIShield.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AIShield.Tests;

public sealed class AIShieldV13Tests : IDisposable
{
    private readonly string _root;
    private readonly AIShieldStorageOptions _storage;

    public AIShieldV13Tests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"AIShieldV13_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        _storage = new() { DataRoot = _root, UseMachineDpapiScope = false };
    }

    [Fact]
    public async Task LocalDnsFilterServer_BlocksAdsTrackersPhishing_RespectsAllowlist_AndCaptivePortal()
    {
        using LocalDnsFilterServer srv = new();
        List<(string Domain, string Category)> events = [];
        srv.DomainBlocked += (d, c, _) => { lock (events) events.Add((d, c)); };

        srv.UpdateRules(new LocalDnsRuleSet
        {
            Ads = new(["ads.example.com"], StringComparer.OrdinalIgnoreCase),
            Trackers = new(["trk.example.org"], StringComparer.OrdinalIgnoreCase),
            Malicious = new(["phish.bad.example"], StringComparer.OrdinalIgnoreCase),
            Parental = new(["kidblock.example"], StringComparer.OrdinalIgnoreCase),
            Allowed = new(["safe.ads.example.com"], StringComparer.OrdinalIgnoreCase)
        });

        var start = srv.Start(port: 0, tryIpv6: false);
        Assert.True(start.Success, start.Message);
        Assert.True(srv.BoundPort > 0);

        // 1. Self-test fixture domain must return 0.0.0.0
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, LocalDnsFilterServer.SelfTestBlockedDomain));
        // 2. Ad domain & subdomain blocked
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, "ads.example.com"));
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, "banner.ads.example.com"));
        // 3. Tracker & phishing & parental blocked
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, "trk.example.org"));
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, "login.phish.bad.example"));
        Assert.Equal("0.0.0.0", await LocalDnsFilterServer.QueryLocalARecordAsync(srv.BoundPort, "kidblock.example"));

        await Task.Delay(50);
        Assert.True(Interlocked.Read(ref srv.BlockedAdQueries) >= 2);
        Assert.Equal(1, Interlocked.Read(ref srv.BlockedTrackerQueries));
        Assert.Equal(1, Interlocked.Read(ref srv.BlockedMaliciousQueries));
        Assert.Equal(1, Interlocked.Read(ref srv.BlockedParentalQueries));
        Assert.True(srv.UniqueBlockedDomainsCount >= 5);

        // 4. Allowlist and captive portal MUST NOT be blocked
        var curRules = new LocalDnsRuleSet
        {
            Ads = new(["ads.example.com"], StringComparer.OrdinalIgnoreCase),
            Allowed = new(["safe.ads.example.com"], StringComparer.OrdinalIgnoreCase)
        };
        Assert.False(LocalDnsFilterServer.EvaluateDomain("safe.ads.example.com", curRules).Blocked);
        Assert.False(LocalDnsFilterServer.EvaluateDomain("www.msftconnecttest.com", curRules).Blocked);
        Assert.False(LocalDnsFilterServer.EvaluateDomain("localhost", curRules).Blocked);

        // 5. Verify AAAA returns :: sinkhole (28-byte answer) & TXT returns NXDOMAIN (rcode 3)
        byte[] qAaaa = LocalDnsFilterServer.BuildQueryPacket("ads.example.com", 28);
        Assert.True(LocalDnsFilterServer.TryParseQuestion(qAaaa, out _, out ushort tAaaa, out int eAaaa));
        byte[] rAaaa = LocalDnsFilterServer.BuildBlockedResponse(qAaaa, tAaaa, eAaaa);
        Assert.Equal(eAaaa + 28, rAaaa.Length);
        Assert.Equal(0, rAaaa[3] & 0x0F);

        byte[] qTxt = LocalDnsFilterServer.BuildQueryPacket("ads.example.com", 16);
        Assert.True(LocalDnsFilterServer.TryParseQuestion(qTxt, out _, out ushort tTxt, out int eTxt));
        byte[] rTxt = LocalDnsFilterServer.BuildBlockedResponse(qTxt, tTxt, eTxt);
        Assert.Equal(3, rTxt[3] & 0x0F); // NXDOMAIN
    }

    [Fact]
    public void ClamAvDaemonClient_ParsesInstreamResponsesAccurately()
    {
        Assert.Equal((0, null, null), ClamAvDaemonClient.ParseInstreamResponse("stream: OK"));
        var hit = ClamAvDaemonClient.ParseInstreamResponse("stream: Win.Test.EICAR_HDB-1 FOUND");
        Assert.Equal(1, hit.Status);
        Assert.Equal("Win.Test.EICAR_HDB-1", hit.Signature);
        var err = ClamAvDaemonClient.ParseInstreamResponse("stream: Size limit exceeded ERROR");
        Assert.Equal(2, err.Status);
        Assert.Equal(2, ClamAvDaemonClient.ParseInstreamResponse("").Status);
    }

    [Fact]
    public async Task WaterReminder_SchemaV4_HydrationTracking_QuietHours_AndNotifications_Work()
    {
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        var health = await db.CheckHealthAsync();
        Assert.Equal(4, health.SchemaVersion);

        SqliteWaterReminderStore ws = new(db);
        WaterReminderSettings cfg = new()
        {
            Enabled = true, IntervalMinutes = 45, DailyGoalMl = 1500, GlassSizeMl = 250,
            StartTime = "08:00", EndTime = "22:00", QuietHoursEnabled = true, QuietStart = "22:30", QuietEnd = "07:00"
        };
        await ws.SaveSettingsAsync(cfg);
        Assert.Equal(45, (await ws.LoadSettingsAsync()).IntervalMinutes);

        // Schedule & midnight-crossing quiet hours
        Assert.True(AIShield.Core.Security.WaterReminderLogic.IsScheduleActiveNow(cfg, new DateTime(2026, 12, 28, 10, 0, 0)));
        Assert.False(AIShield.Core.Security.WaterReminderLogic.IsScheduleActiveNow(cfg, new DateTime(2026, 12, 28, 23, 0, 0)));
        Assert.False(AIShield.Core.Security.WaterReminderLogic.IsScheduleActiveNow(cfg, new DateTime(2026, 12, 28, 6, 30, 0)));

        // Invalid interval rejected
        cfg.IntervalMinutes = 0;
        await Assert.ThrowsAsync<ArgumentException>(() => ws.SaveSettingsAsync(cfg));

        // Hydration logs: zero auto-entries, add -> undo -> reset
        DateOnly today = DateOnly.FromDateTime(DateTime.Now);
        Assert.Equal(0, (await ws.GetDailySummaryAsync(today)).TotalMl);
        await ws.AddIntakeAsync(250, "Quick +250 ml");
        await ws.AddIntakeAsync(500, "Quick +500 ml");
        var sum = await ws.GetDailySummaryAsync(today);
        Assert.Equal(750, sum.TotalMl);
        Assert.Equal(50.0, sum.ProgressPercent);
        Assert.True(await ws.UndoLastEntryAsync(today));
        Assert.Equal(250, (await ws.GetDailySummaryAsync(today)).TotalMl);
        await ws.ResetDayAsync(today);
        Assert.Equal(0, (await ws.GetDailySummaryAsync(today)).TotalMl);

        // Notification queue deduplicates IDs and marks delivered cleanly
        SqlitePendingNotificationStore ns = new(db);
        PendingUserNotification n = new("dup_id_1", DateTimeOffset.UtcNow, "ThreatDetected", "AI Shield — Threat Detected", "Test", "EICAR", "ClamAV", "C:\\test.txt", "Quarantined");
        await ns.EnqueueAsync(n);
        await ns.EnqueueAsync(n);
        var dequeued = await ns.DequeuePendingAsync();
        Assert.Single(dequeued);
        Assert.Empty(await ns.DequeuePendingAsync());

        // Check bundled water droplet WAV scaling
        string wavFile = Path.Combine(FindRepoRoot(), "assets", "sounds", "water_reminder.wav");
        if (File.Exists(wavFile))
        {
            byte[] raw = await File.ReadAllBytesAsync(wavFile);
            byte[] half = AIShield.Core.Security.WaterReminderLogic.ScalePcm16Wav(raw, 0.5);
            Assert.Equal(raw.Length, half.Length);
            Assert.Equal((byte)'R', half[0]);
        }
    }

    [Fact]
    public void AdBlocker_ReportsExtensionFreeBrowsers_AndVersion141()
    {
        Assert.Equal("1.4.1", AIShield.Core.Security.AIShieldPaths.CurrentVersion);
        SqliteDatabase db = new(_storage, NullLogger<SqliteDatabase>.Instance);
        AdBlockerService ab = new(db, _storage, new SqliteActivityRepository(db), NullLogger<AdBlockerService>.Instance);
        var browsers = ab.DetectInstalledBrowsers();
        Assert.Contains(browsers, b => b.BrowserName == "Google Chrome");
        Assert.Contains(browsers, b => b.BrowserName == "Microsoft Edge");
        Assert.Contains(browsers, b => b.BrowserName == "Mozilla Firefox");
        Assert.Contains(browsers, b => b.BrowserName == "Brave");
        Assert.Contains(browsers, b => b.BrowserName == "Opera");
        Assert.All(browsers, b => Assert.False(b.ExtensionInstalled));
    }

    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "AIShieldTotalSecurity.sln"))) return dir.FullName;
            dir = dir.Parent;
        }
        return Directory.GetCurrentDirectory();
    }

    public void Dispose() { try { if (Directory.Exists(_root)) Directory.Delete(_root, true); } catch { } }
}
