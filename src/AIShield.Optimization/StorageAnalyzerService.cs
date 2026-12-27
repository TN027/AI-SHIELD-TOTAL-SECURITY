using System.Security.Cryptography;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;

namespace AIShield.Optimization;

public interface IStorageAnalyzerService
{
    Task<StorageAnalysisReport> AnalyzeDriveAsync(string rootPath, bool findDuplicates = true, int maxFiles = 20000, CancellationToken ct = default);
    Task<(bool Success, string Message)> OptimizeDriveAwareAsync(string driveLetter, CancellationToken ct = default);
}

/// <summary>
/// Real disk storage analyzer & safe duplicate file finder (size-collision -> SHA-256).
/// Never automatically deletes duplicate files. Uses SSD/HDD-aware Windows Optimize-Volume
/// (ReTrim for SSDs, never indiscriminate defragmentation on SSDs).
/// </summary>
public sealed class StorageAnalyzerService : IStorageAnalyzerService
{
    private static readonly EnumerationOptions SafeEnum = new()
    {
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
        RecurseSubdirectories = false
    };

    public Task<StorageAnalysisReport> AnalyzeDriveAsync(string rootPath, bool findDuplicates = true, int maxFiles = 20000, CancellationToken ct = default)
        => Task.Run<StorageAnalysisReport>(() =>
        {
            string normRoot = Path.GetFullPath(rootPath);
            DriveInfo di = new(Path.GetPathRoot(normRoot) ?? normRoot);
            long total = di.IsReady ? di.TotalSize : 0;
            long free = di.IsReady ? di.AvailableFreeSpace : 0;
            long used = Math.Max(0, total - free);

            List<LargeFileEntry> large = [];
            Dictionary<long, List<string>> bySize = [];
            Dictionary<string, (long Bytes, long Files)> topFolders = new(StringComparer.OrdinalIgnoreCase);

            int seen = 0;
            Stack<string> stack = new();
            stack.Push(normRoot);
            while (stack.Count > 0 && seen < maxFiles)
            {
                ct.ThrowIfCancellationRequested();
                string dir = stack.Pop();
                if (IsSystemProtected(dir)) continue;
                try
                {
                    DirectoryInfo info = new(dir);
                    foreach (FileInfo fi in info.EnumerateFiles("*", SafeEnum))
                    {
                        ct.ThrowIfCancellationRequested();
                        if (seen >= maxFiles) break;
                        seen++;
                        long len = 0;
                        try { len = fi.Length; } catch { continue; }
                        if (len <= 0) continue;

                        if (len >= 50L * 1024 * 1024)
                            large.Add(new(fi.Name, fi.FullName, len, fi.Extension));

                        if (findDuplicates && len >= 1024 && len <= 100L * 1024 * 1024)
                        {
                            if (!bySize.TryGetValue(len, out var list)) { list = []; bySize[len] = list; }
                            list.Add(fi.FullName);
                        }

                        string bucket = GetTopBucket(normRoot, fi.DirectoryName ?? normRoot);
                        var cur = topFolders.GetValueOrDefault(bucket);
                        topFolders[bucket] = (cur.Bytes + len, cur.Files + 1);
                    }
                    foreach (DirectoryInfo sub in info.EnumerateDirectories("*", SafeEnum))
                    {
                        if (!IsSystemProtected(sub.FullName)) stack.Push(sub.FullName);
                    }
                }
                catch { }
            }

            List<DuplicateFileGroup> dupGroups = [];
            if (findDuplicates)
            {
                foreach (var kv in bySize.Where(x => x.Value.Count >= 2).Take(250))
                {
                    ct.ThrowIfCancellationRequested();
                    Dictionary<string, List<DuplicateFileEntry>> byHash = new(StringComparer.OrdinalIgnoreCase);
                    foreach (string path in kv.Value)
                    {
                        try
                        {
                            string sha = ComputeSha256(path);
                            if (!byHash.TryGetValue(sha, out var hList)) { hList = []; byHash[sha] = hList; }
                            hList.Add(new(path, Path.GetFileName(path), kv.Key, sha));
                        }
                        catch { }
                    }
                    foreach (var hk in byHash.Where(h => h.Value.Count >= 2))
                        dupGroups.Add(new(hk.Key, kv.Key, hk.Value));
                }
            }

            var folderList = topFolders.Select(k => new FolderSizeSummary(Path.GetFileName(k.Key).Length == 0 ? k.Key : Path.GetFileName(k.Key), k.Key, k.Value.Bytes, k.Value.Files))
                .OrderByDescending(f => f.SizeBytes).Take(15).ToList();
            var largeList = large.OrderByDescending(l => l.SizeBytes).Take(25).ToList();
            var dupSorted = dupGroups.OrderByDescending(d => d.ReclaimableBytes).Take(30).ToList();
            long dupReclaim = dupSorted.Sum(d => d.ReclaimableBytes);

            string summary = $"Scanned {seen:N0} file(s) in '{normRoot}'. Found {largeList.Count} large file(s) (>=50 MB) and {dupSorted.Count} duplicate group(s) (~{PathGuard.FormatBytes(dupReclaim)}). Duplicates are NEVER auto-deleted.";
            return new(DateTimeOffset.UtcNow, di.Name, total, used, free, folderList, largeList, dupSorted, summary);
        }, ct);

    public async Task<(bool Success, string Message)> OptimizeDriveAwareAsync(string driveLetter, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(driveLetter) || !char.IsLetter(driveLetter.Trim()[0]))
            return (false, "Invalid drive letter.");
        char letter = char.ToUpperInvariant(driveLetter.Trim()[0]);
        var res = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-Command",
             $"$p = Get-Partition -DriveLetter {letter} -ErrorAction Stop; $d = Get-PhysicalDisk | Where-Object DeviceId -eq $p.DiskNumber; if ($d.MediaType -eq 'SSD') {{ Optimize-Volume -DriveLetter {letter} -ReTrim -ErrorAction Stop; 'SSD_RETRIM' }} else {{ Optimize-Volume -DriveLetter {letter} -Defrag -ErrorAction Stop; 'HDD_DEFRAG' }}"],
            TimeSpan.FromMinutes(3), cancellationToken: ct);
        if (!res.TimedOut && res.ExitCode == 0)
            return (true, res.StandardOutput.Contains("SSD_RETRIM") ? $"Drive {letter}: detected as SSD — ran TRIM (ReTrim) safely (no defrag)." : $"Drive {letter}: detected as HDD — ran Defrag optimization.");
        return (false, $"Administrator privileges required to optimize drive {letter}: (exit {res.ExitCode}): {res.StandardError.Trim()}");
    }

    private static bool IsSystemProtected(string path)
        => path.Contains(@"\Windows\System32", StringComparison.OrdinalIgnoreCase) ||
           path.Contains(@"\Windows\WinSxS", StringComparison.OrdinalIgnoreCase) ||
           path.Contains(@"\Windows\SysWOW64", StringComparison.OrdinalIgnoreCase) ||
           path.Contains(@"\$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
           path.Contains(@"\System Volume Information", StringComparison.OrdinalIgnoreCase);

    private static string GetTopBucket(string root, string dir)
    {
        string r = root.TrimEnd('\\', '/');
        if (dir.Equals(r, StringComparison.OrdinalIgnoreCase)) return r;
        string rel = dir.StartsWith(r, StringComparison.OrdinalIgnoreCase) ? dir[r.Length..].TrimStart('\\', '/') : dir;
        int idx = rel.IndexOfAny(['\\', '/']);
        return idx > 0 ? Path.Combine(r, rel[..idx]) : Path.Combine(r, rel);
    }

    private static string ComputeSha256(string path)
    {
        using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexStringLower(SHA256.HashData(fs));
    }
}
