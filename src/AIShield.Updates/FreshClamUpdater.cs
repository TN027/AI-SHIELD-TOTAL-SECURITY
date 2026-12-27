using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Updates;

public sealed partial class FreshClamUpdater : IDefinitionUpdater
{
    private readonly AIShieldStorageOptions _storage;
    private readonly IActivityRepository _activity;
    private readonly ILogger<FreshClamUpdater> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public FreshClamUpdater(AIShieldStorageOptions storage, IActivityRepository activity, ILogger<FreshClamUpdater> logger)
    { _storage = storage; _activity = activity; _logger = logger; }

    public static string? FindFreshClamPath(AIShieldStorageOptions storage)
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string c = AIShieldPaths.GetExecutableCandidate(
            Path.Combine(AIShieldPaths.BundledClamAvDirectory, "freshclam.exe"),
            Path.Combine(pf, "ClamAV", "freshclam.exe"),
            Path.Combine(storage.DataRoot, "engines", "clamav", "freshclam.exe"));
        return string.IsNullOrEmpty(c) ? null : c;
    }

    public DefinitionStatus GetCurrentStatus()
    {
        string dir = _storage.EffectiveDefinitionsReadDirectory;
        if (!Directory.Exists(dir)) return new(false, true, "Not downloaded", null, 0, "ClamAV (freshclam)", "No database downloaded yet. Local SHA-256 baseline active.");
        var dbs = Directory.EnumerateFiles(dir, "*.cvd").Concat(Directory.EnumerateFiles(dir, "*.cld")).Select(f => new FileInfo(f)).OrderByDescending(f => f.LastWriteTimeUtc).ToList();
        if (dbs.Count == 0) return new(false, true, "Not downloaded", null, 0, "ClamAV (freshclam)", "Click Update to download official ClamAV definitions.");
        DateTimeOffset dt = new(dbs[0].LastWriteTimeUtc, TimeSpan.Zero);
        bool outdated = (DateTimeOffset.UtcNow - dt).TotalDays >= 3;
        return new(true, outdated, ReadHeaderVersion(dbs[0].FullName), dt, dbs.Count, "Official ClamAV Mirror",
            outdated ? $"Outdated ({(DateTimeOffset.UtcNow - dt).TotalDays:0.0} days old). Update recommended." : $"{dbs.Count} database file(s) current.");
    }

    public async Task<DefinitionUpdateResult> CheckAndUpdateAsync(IProgress<(string Message, double Percent, long Bytes)>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken))
            return new(false, false, GetCurrentStatus().Version, 0, 0, 0, "Update already running.", DateTimeOffset.UtcNow);
        try
        {
            string? exe = FindFreshClamPath(_storage);
            if (exe is null) return new(false, false, "Unavailable", 0, 0, 0, "freshclam.exe not found.", DateTimeOffset.UtcNow);

            Directory.CreateDirectory(_storage.DefinitionsDirectory);
            Directory.CreateDirectory(_storage.DefinitionsStagingDirectory);
            Directory.CreateDirectory(_storage.DefinitionsBackupDirectory);
            CopyDbFiles(_storage.DefinitionsDirectory, _storage.DefinitionsStagingDirectory);
            string conf = WriteConf(_storage.DefinitionsStagingDirectory);

            long bytesBefore = DirSize(_storage.DefinitionsStagingDirectory);
            long lastSizeCheckTick = 0;
            long lastKnownDlBytes = 0;
            string lastErr = "";
            for (int attempt = 1; attempt <= 3; attempt++)
            {
                progress?.Report(($"Checking official ClamAV mirrors (attempt {attempt}/3)...", 10, 0));
                try
                {
                    var res = await ProcessRunner.RunAsync(exe, ["--config-file=" + conf, "--stdout"], TimeSpan.FromMinutes(5), onOutputLine: line =>
                    {
                        Match m = ProgressPercentRegex().Match(line);
                        if (m.Success && double.TryParse(m.Groups["pct"].Value, out double pct))
                        {
                            long tick = Environment.TickCount64;
                            if (tick - Interlocked.Read(ref lastSizeCheckTick) >= 500)
                            {
                                Interlocked.Exchange(ref lastSizeCheckTick, tick);
                                Interlocked.Exchange(ref lastKnownDlBytes, Math.Max(0, DirSize(_storage.DefinitionsStagingDirectory) - bytesBefore));
                            }
                            progress?.Report((line.Trim(), Math.Clamp(pct, 10, 95), Interlocked.Read(ref lastKnownDlBytes)));
                        }
                    }, cancellationToken: cancellationToken);

                    if (res.ExitCode == 0)
                    {
                        progress?.Report(("Verifying database integrity...", 96, Math.Max(0, DirSize(_storage.DefinitionsStagingDirectory) - bytesBefore)));
                        if (!VerifyDatabaseIntegrity(_storage.DefinitionsStagingDirectory))
                        {
                            lastErr = "Integrity verification failed; existing valid database preserved.";
                            break;
                        }
                        Backup();
                        try { Swap(); } catch { Rollback(); throw; }
                        long dlBytes = Math.Max(0, DirSize(_storage.DefinitionsStagingDirectory) - bytesBefore);
                        var st = GetCurrentStatus();
                        bool updated = !res.StandardOutput.Contains("is up-to-date", StringComparison.OrdinalIgnoreCase);
                        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Update, ActivitySeverity.Success,
                            updated ? "Virus database updated" : "Virus database already up to date", $"Version: {st.Version}. Downloaded: {PathGuard.FormatBytes(dlBytes)}."), cancellationToken);
                        progress?.Report((updated ? "Update Successful." : "Already up to date.", 100, dlBytes));
                        return new(true, updated, st.Version, st.DatabaseFileCount, dlBytes, attempt, updated ? "Update Successful." : "Definitions are already up to date.", DateTimeOffset.UtcNow);
                    }
                    lastErr = $"freshclam exited {res.ExitCode}: {(res.StandardError + " " + res.StandardOutput).Trim()}";
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) { lastErr = ex.Message; }

                if (attempt < 3) await Task.Delay(TimeSpan.FromSeconds((int)Math.Pow(2, attempt) * 3), cancellationToken);
            }

            await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Update, ActivitySeverity.Warning,
                "Virus database update failed", $"Continuing offline with last valid database. {lastErr}"), CancellationToken.None);
            return new(false, false, GetCurrentStatus().Version, 0, 0, 3, $"Update failed; last valid DB preserved. {lastErr}", DateTimeOffset.UtcNow);
        }
        finally { _lock.Release(); }
    }

    public static bool VerifyDatabaseIntegrity(string dir)
    {
        if (!Directory.Exists(dir)) return false;
        string[] files = Directory.EnumerateFiles(dir, "*.cvd").Concat(Directory.EnumerateFiles(dir, "*.cld")).ToArray();
        if (files.Length == 0) return false;
        foreach (string f in files)
        {
            try
            {
                if (new FileInfo(f).Length < 512) return false;
                byte[] hdr = new byte[12];
                using FileStream fs = File.OpenRead(f);
                if (fs.Read(hdr, 0, 12) < 11) return false;
                if (!Encoding.ASCII.GetString(hdr).StartsWith("ClamAV-VDB:", StringComparison.Ordinal)) return false;
            }
            catch { return false; }
        }
        return true;
    }

    private string WriteConf(string dir)
    {
        string path = Path.Combine(dir, "freshclam.conf");
        File.WriteAllText(path, $"DatabaseDirectory \"{dir.Replace('\\', '/')}\"\nDatabaseMirror database.clamav.net\nChecks 6\nDNSDatabaseInfo current.cvd.clamav.net\nScriptedUpdates yes\nTestDatabases yes\nMaxAttempts 2\nConnectTimeout 20\nReceiveTimeout 60\n", Encoding.ASCII);
        return path;
    }

    private void Backup() { if (Directory.Exists(_storage.DefinitionsBackupDirectory)) foreach (var f in Directory.EnumerateFiles(_storage.DefinitionsBackupDirectory)) File.Delete(f); CopyDbFiles(_storage.DefinitionsDirectory, _storage.DefinitionsBackupDirectory); }
    private void Swap() { foreach (var s in Directory.EnumerateFiles(_storage.DefinitionsStagingDirectory).Where(IsDb)) { string d = Path.Combine(_storage.DefinitionsDirectory, Path.GetFileName(s)); File.Copy(s, d + ".new", true); File.Move(d + ".new", d, true); } }
    private void Rollback() => CopyDbFiles(_storage.DefinitionsBackupDirectory, _storage.DefinitionsDirectory);
    private static void CopyDbFiles(string src, string dst) { if (!Directory.Exists(src)) return; Directory.CreateDirectory(dst); foreach (var f in Directory.EnumerateFiles(src).Where(IsDb)) File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true); }
    private static bool IsDb(string f) => f.EndsWith(".cvd", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".cld", StringComparison.OrdinalIgnoreCase);
    private static long DirSize(string dir) => Directory.Exists(dir) ? Directory.EnumerateFiles(dir).Where(IsDb).Sum(f => new FileInfo(f).Length) : 0;
    private static string ReadHeaderVersion(string path) { try { byte[] h = new byte[128]; using var fs = File.OpenRead(path); var p = Encoding.ASCII.GetString(h, 0, fs.Read(h, 0, 128)).Split(':'); return p.Length >= 3 && p[0] == "ClamAV-VDB" ? $"v{p[2]} ({p[1].Trim()})" : Path.GetFileName(path); } catch { return Path.GetFileName(path); } }

    [GeneratedRegex(@"(?<pct>\d{1,3}(?:\.\d+)?)%")]
    private static partial Regex ProgressPercentRegex();
}

public sealed class AppUpdateChecker : IAppUpdateChecker
{
    private readonly HttpClient _http;
    public AppUpdateChecker(HttpClient http) => _http = http;

    public async Task<AppUpdateInfo> CheckForAppUpdateAsync(CancellationToken cancellationToken = default)
    {
        const string cur = AIShieldPaths.CurrentVersion;
        try
        {
            using HttpRequestMessage req = new(HttpMethod.Get, AIShieldPaths.ReleasesApiUrl);
            req.Headers.UserAgent.ParseAdd($"AIShieldTotalSecurity/{cur}");
            req.Headers.Accept.ParseAdd("application/vnd.github+json");
            using var resp = await _http.SendAsync(req, cancellationToken);
            if (!resp.IsSuccessStatusCode)
                return new(false, false, cur, cur, AIShieldPaths.RepositoryUrl, "", null, false, false, $"GitHub Releases check returned HTTP {(int)resp.StatusCode}.");

            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(cancellationToken));
            string tag = (doc.RootElement.TryGetProperty("tag_name", out var t) ? t.GetString() : cur)?.TrimStart('v', 'V') ?? cur;
            string url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() ?? AIShieldPaths.RepositoryUrl : AIShieldPaths.RepositoryUrl;
            string body = doc.RootElement.TryGetProperty("body", out var b) ? b.GetString() ?? "" : "";
            bool newer = Version.TryParse(tag, out var lv) && Version.TryParse(cur, out var cv) && lv > cv;
            return new(true, newer, cur, tag, url, body.Length > 350 ? body[..350] + "..." : body, null, false, false,
                newer ? $"Version {tag} available. Manual download required while releases are unsigned; verify SHA256SUMS.txt." : $"You are on the latest version ({cur}).");
        }
        catch (Exception ex) { return new(false, false, cur, cur, AIShieldPaths.RepositoryUrl, "", null, false, false, $"Offline or update check failed: {ex.Message}"); }
    }
}

public static class UpdatesServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldUpdates(this IServiceCollection services)
    {
        services.AddSingleton<IDefinitionUpdater, FreshClamUpdater>();
        services.AddHttpClient<IAppUpdateChecker, AppUpdateChecker>(c => c.Timeout = TimeSpan.FromSeconds(15));
        return services;
    }
}
