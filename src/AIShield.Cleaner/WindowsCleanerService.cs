using System.Diagnostics;
using System.Runtime.InteropServices;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Cleaner;

public static class SafeCleanupValidator
{
    public static bool IsForbiddenPersonalOrSystemPath(string path)
    {
        if (!PathGuard.TryNormalizePath(path, out string norm)) return true;
        string[] forbidden = [
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
            Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "WinSxS"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Boot")
        ];
        if (forbidden.Any(f => !string.IsNullOrWhiteSpace(f) && PathGuard.IsSubPathOf(norm, f))) return true;
        string n = Path.GetFileName(norm);
        return n.Equals("Login Data", StringComparison.OrdinalIgnoreCase) || n.Equals("Bookmarks", StringComparison.OrdinalIgnoreCase) ||
               n.Equals("History", StringComparison.OrdinalIgnoreCase) || n.Equals("key4.db", StringComparison.OrdinalIgnoreCase) ||
               n.Equals("logins.json", StringComparison.OrdinalIgnoreCase) || n.Equals("places.sqlite", StringComparison.OrdinalIgnoreCase) ||
               n.Equals("cookies.sqlite", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSafeDeletionCandidate(string file, string root, IReadOnlyList<string> exclusions, out string reason)
    {
        reason = "";
        if (!PathGuard.TryNormalizePath(file, out string nf) || !PathGuard.TryNormalizePath(root, out string nr)) { reason = "Invalid path"; return false; }
        if (!PathGuard.IsSubPathOf(nf, nr)) { reason = "Escapes root"; return false; }
        if (IsForbiddenPersonalOrSystemPath(nf)) { reason = "Protected path"; return false; }
        if (PathGuard.HasReparsePointInHierarchy(nf, nr)) { reason = "Reparse point skipped"; return false; }
        if (exclusions.Any(e => !string.IsNullOrWhiteSpace(e) && (PathGuard.IsSubPathOf(nf, e) || string.Equals(nf, e, StringComparison.OrdinalIgnoreCase)))) { reason = "Excluded"; return false; }
        return true;
    }
}

public sealed class WindowsCleanerService : ICleanerService
{
    private readonly ISettingsStore _settings;
    private readonly ICleanerHistoryRepository _history;
    private readonly IActivityRepository _activity;
    private readonly ILogger<WindowsCleanerService> _logger;

    public WindowsCleanerService(ISettingsStore settings, ICleanerHistoryRepository history, IActivityRepository activity, ILogger<WindowsCleanerService> logger)
    { _settings = settings; _history = history; _activity = activity; _logger = logger; }

    public static IReadOnlyList<CleanerCategoryItem> CreateDefaultCategories() =>
    [
        new() { Kind = CleanerCategoryKind.UserTemp, Name = "User Temporary Files", Description = "Disposable files in %LOCALAPPDATA%\\Temp.", IsSelected = true },
        new() { Kind = CleanerCategoryKind.WindowsTemp, Name = "Windows Temporary Files", Description = "Accessible temporary files in %WINDIR%\\Temp.", IsSelected = true, RequiresAdmin = true },
        new() { Kind = CleanerCategoryKind.AppCache, Name = "Application Cache", Description = "Old shader/app caches (never documents).", IsSelected = true },
        new() { Kind = CleanerCategoryKind.ThumbnailCache, Name = "Thumbnail Cache", Description = "Explorer thumbnail databases.", IsSelected = true },
        new() { Kind = CleanerCategoryKind.BrowserCache, Name = "Browser Cache (No Passwords)", Description = "HTTP/code cache only for Edge, Chrome, Firefox.", IsSelected = false },
        new() { Kind = CleanerCategoryKind.CrashReports, Name = "Old Crash Reports", Description = "User crash dumps and WER archives.", IsSelected = true },
        new() { Kind = CleanerCategoryKind.DiagnosticLogs, Name = "Safe Diagnostic Logs", Description = "Old temporary WER logs (>7 days).", IsSelected = false },
        new() { Kind = CleanerCategoryKind.RecycleBin, Name = "Recycle Bin", Description = "Requires separate confirmation before emptying.", IsSelected = false, RequiresSeparateConfirmation = true }
    ];

    private static readonly EnumerationOptions FastCleanEnum = new()
    {
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false
    };

    public async Task<CleanerAnalysisResult> AnalyzeAsync(IReadOnlyCollection<CleanerCategoryKind> selectedCategories, CancellationToken cancellationToken = default)
    {
        AppSettings s = await _settings.LoadAsync(cancellationToken);
        return await Task.Run(() =>
        {
            List<CleanerCategoryItem> cats = CreateDefaultCategories().ToList();
            foreach (var c in cats) c.IsSelected = selectedCategories.Contains(c.Kind);
            CleanerAnalysisResult result = new() { Categories = cats };
            DateTimeOffset safeCut = s.SafeCleanupMode ? DateTimeOffset.UtcNow.AddHours(-24) : DateTimeOffset.UtcNow;
            string[] normExcl = s.CleanerExclusions.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => PathGuard.TryNormalizePath(e, out var n) ? n.TrimEnd('\\', '/') : "").Where(e => e.Length > 0).ToArray();

            foreach (var cat in cats)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (cat.Kind == CleanerCategoryKind.RecycleBin)
                {
                    var (bytes, cnt) = QueryRecycleBin(); cat.SizeBytes = bytes; cat.FileCount = (int)Math.Min(int.MaxValue, cnt); continue;
                }
                foreach (var (root, pat, old7) in ResolveRoots(cat.Kind))
                {
                    if (!Directory.Exists(root)) continue;
                    EnumerateSafe(cat, root, pat, old7 ? DateTimeOffset.UtcNow.AddDays(-7) : safeCut, normExcl, result, cancellationToken);
                }
            }
            return result;
        }, cancellationToken);
    }

    public async Task<CleanerRunResult> CleanAsync(CleanerAnalysisResult analysis, IReadOnlyCollection<CleanerCategoryKind> selectedCategories, bool recycleBinConfirmed, string initiatedBy = "User", CancellationToken cancellationToken = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        AppSettings s = await _settings.LoadAsync(cancellationToken);
        var (reclaimed, deleted, skipped, errors, notes) = await Task.Run(() =>
        {
            long rec = 0; int del = 0, skp = 0, err = 0; List<string> nList = [];
            var rootsByCat = Enum.GetValues<CleanerCategoryKind>().ToDictionary(k => k, k => ResolveRoots(k).Select(r => r.Root).ToArray());

            foreach (var cand in analysis.Candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!selectedCategories.Contains(cand.Category) || cand.Category == CleanerCategoryKind.RecycleBin) continue;
                string? root = rootsByCat[cand.Category].FirstOrDefault(r => PathGuard.IsSubPathOf(cand.FullPath, r));
                if (root is null || !SafeCleanupValidator.IsSafeDeletionCandidate(cand.FullPath, root, s.CleanerExclusions, out _)) { skp++; continue; }
                try
                {
                    FileInfo fi = new(cand.FullPath);
                    if (!fi.Exists || (fi.Attributes & FileAttributes.ReparsePoint) != 0) { skp++; continue; }
                    long sz = fi.Length; fi.Delete(); rec += sz; del++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { skp++; }
                catch (Exception ex) { err++; _logger.LogDebug(ex, "Clean failed {Path}", cand.FullPath); }
            }

            if (selectedCategories.Contains(CleanerCategoryKind.RecycleBin))
            {
                if (recycleBinConfirmed)
                {
                    var (bb, bc) = QueryRecycleBin();
                    int hr = SHEmptyRecycleBin(IntPtr.Zero, null, 7);
                    if (hr == 0) { rec += bb; del += (int)Math.Min(int.MaxValue, bc); nList.Add($"Recycle Bin emptied ({PathGuard.FormatBytes(bb)})."); }
                    else { err++; nList.Add($"Recycle Bin error 0x{hr:X8}."); }
                }
                else { skp++; nList.Add("Recycle Bin skipped (no confirmation)."); }
            }
            return (rec, del, skp, err, nList);
        }, cancellationToken);

        sw.Stop();
        await _history.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, selectedCategories.ToList(), reclaimed, deleted, skipped, initiatedBy), CancellationToken.None);
        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Cleaner, ActivitySeverity.Success,
            "PC Cleanup completed", $"Reclaimed {PathGuard.FormatBytes(reclaimed)} ({deleted} deleted, {skipped} skipped)."), CancellationToken.None);
        return new(errors == 0, reclaimed, deleted, skipped, errors, sw.Elapsed, notes);
    }

    public Task<IReadOnlyList<CleanerHistoryEntry>> GetHistoryAsync(CancellationToken cancellationToken = default)
        => _history.GetRecentAsync(100, cancellationToken);

    private static IReadOnlyList<(string Root, string Pat, bool Old7)> ResolveRoots(CleanerCategoryKind k)
    {
        string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return k switch
        {
            CleanerCategoryKind.UserTemp => [(Path.GetTempPath(), "*", false)],
            CleanerCategoryKind.WindowsTemp => [(Path.Combine(win, "Temp"), "*", true)],
            CleanerCategoryKind.ThumbnailCache => [(Path.Combine(la, "Microsoft", "Windows", "Explorer"), "thumbcache_*.db", false)],
            CleanerCategoryKind.AppCache => [(Path.Combine(la, "D3DSCache"), "*", true), (Path.Combine(la, "NVIDIA", "DXCache"), "*", true), (Path.Combine(la, "AMD", "DxCache"), "*", true)],
            CleanerCategoryKind.BrowserCache => BuildBrowsers(la),
            CleanerCategoryKind.CrashReports => [(Path.Combine(la, "CrashDumps"), "*.dmp", false), (Path.Combine(la, "Microsoft", "Windows", "WER", "ReportArchive"), "*", true)],
            CleanerCategoryKind.DiagnosticLogs => [(Path.Combine(la, "Microsoft", "Windows", "WER", "Temp"), "*.tmp", true)],
            _ => []
        };
    }

    private static List<(string, string, bool)> BuildBrowsers(string la)
    {
        List<(string, string, bool)> r = [
            (Path.Combine(la, "Microsoft", "Edge", "User Data", "Default", "Cache"), "*", false),
            (Path.Combine(la, "Microsoft", "Edge", "User Data", "Default", "Code Cache"), "*", false),
            (Path.Combine(la, "Google", "Chrome", "User Data", "Default", "Cache"), "*", false),
            (Path.Combine(la, "Google", "Chrome", "User Data", "Default", "Code Cache"), "*", false)
        ];
        string ff = Path.Combine(la, "Mozilla", "Firefox", "Profiles");
        if (Directory.Exists(ff)) try { foreach (var p in Directory.EnumerateDirectories(ff)) r.Add((Path.Combine(p, "cache2"), "*", false)); } catch { }
        return r;
    }

    private static void EnumerateSafe(CleanerCategoryItem cat, string root, string pat, DateTimeOffset cut, string[] normExcl, CleanerAnalysisResult res, CancellationToken ct)
    {
        if (PathGuard.HasReparsePointInHierarchy(root, root)) { cat.SkippedCount++; return; }
        Stack<string> st = new(); st.Push(root);
        while (st.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            string d = st.Pop();
            try
            {
                DirectoryInfo di = new(d);
                foreach (FileInfo fi in di.EnumerateFiles(pat, FastCleanEnum))
                {
                    string f = fi.FullName;
                    if (SafeCleanupValidator.IsForbiddenPersonalOrSystemPath(f) || normExcl.Any(ex => f.Equals(ex, StringComparison.OrdinalIgnoreCase) || (f.Length > ex.Length && f.StartsWith(ex, StringComparison.OrdinalIgnoreCase) && (f[ex.Length] == '\\' || f[ex.Length] == '/'))))
                    { cat.SkippedCount++; continue; }
                    try
                    {
                        if (new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero) > cut) { cat.SkippedCount++; continue; }
                        long sz = fi.Length;
                        cat.SizeBytes += sz; cat.FileCount++; res.Candidates.Add(new(cat.Kind, f, sz, new(fi.LastWriteTimeUtc, TimeSpan.Zero)));
                    }
                    catch { cat.SkippedCount++; }
                }
                if (pat == "*") foreach (DirectoryInfo sub in di.EnumerateDirectories("*", FastCleanEnum)) st.Push(sub.FullName);
            }
            catch { cat.SkippedCount++; }
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)] private struct SHQUERYRBINFO { public int cbSize; public long i64Size; public long i64NumItems; }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern int SHQueryRecycleBin(string? pszRootPath, ref SHQUERYRBINFO info);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern int SHEmptyRecycleBin(IntPtr hwnd, string? pszRootPath, uint dwFlags);
    private static (long, long) QueryRecycleBin() { try { SHQUERYRBINFO i = new() { cbSize = Marshal.SizeOf<SHQUERYRBINFO>() }; return SHQueryRecycleBin(null, ref i) == 0 ? (i.i64Size, i.i64NumItems) : (0, 0); } catch { return (0, 0); } }
}

public static class CleanerServiceCollectionExtensions { public static IServiceCollection AddAIShieldCleaner(this IServiceCollection s) => s.AddSingleton<ICleanerService, WindowsCleanerService>(); }
