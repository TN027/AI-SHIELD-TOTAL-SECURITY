using Microsoft.Win32;

namespace AIShield.Core.Security;

/// <summary>
/// Resolves real interactive user high-risk folders (Downloads, Desktop including OneDrive-redirected
/// Desktop, Temp, and Startup) even when executing inside the privileged LocalSystem Windows service.
/// Prevents LocalSystem from mistakenly watching C:\Windows\System32\config\systemprofile\*.
/// </summary>
public static class UserShellFoldersResolver
{
    private const string ShellFoldersSubKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    private const string DownloadsGuid = "{374DE290-123F-4565-9164-39C4925E467B}";
    private static readonly string[] IgnoredProfileNames = ["Public", "Default", "Default User", "All Users"];

    public static bool IsRunningAsSystemProfile()
    {
        string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return up.Contains(@"\system32\config\systemprofile", StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<string> ResolveDownloadsFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        if (!IsRunningAsSystemProfile())
        {
            if (OperatingSystem.IsWindows())
                TryAddShellFolder(dirs, Registry.CurrentUser, DownloadsGuid, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            TryAddDir(dirs, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));
        }
        else
        {
            if (OperatingSystem.IsWindows())
            {
                foreach (var (sid, profilePath) in EnumerateLoadedInteractiveUsers())
                {
                    using RegistryKey? hk = TryOpenUserKey(sid);
                    if (hk is not null) TryAddShellFolder(dirs, hk, DownloadsGuid, profilePath);
                    if (!string.IsNullOrEmpty(profilePath)) TryAddDir(dirs, Path.Combine(profilePath, "Downloads"));
                }
            }
            foreach (string profile in EnumerateDiskUserProfiles())
                TryAddDir(dirs, Path.Combine(profile, "Downloads"));
        }
        return dirs.ToList();
    }

    public static IReadOnlyList<string> ResolveDesktopFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        if (!IsRunningAsSystemProfile())
        {
            TryAddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (OperatingSystem.IsWindows())
                TryAddShellFolder(dirs, Registry.CurrentUser, "Desktop", up);
            TryAddDir(dirs, Path.Combine(up, "Desktop"));
            TryAddDir(dirs, Path.Combine(up, "OneDrive", "Desktop"));
        }
        else
        {
            if (OperatingSystem.IsWindows())
            {
                foreach (var (sid, profilePath) in EnumerateLoadedInteractiveUsers())
                {
                    using RegistryKey? hk = TryOpenUserKey(sid);
                    if (hk is not null) TryAddShellFolder(dirs, hk, "Desktop", profilePath);
                    if (!string.IsNullOrEmpty(profilePath))
                    {
                        TryAddDir(dirs, Path.Combine(profilePath, "Desktop"));
                        TryAddDir(dirs, Path.Combine(profilePath, "OneDrive", "Desktop"));
                    }
                }
            }
            foreach (string profile in EnumerateDiskUserProfiles())
            {
                TryAddDir(dirs, Path.Combine(profile, "Desktop"));
                TryAddDir(dirs, Path.Combine(profile, "OneDrive", "Desktop"));
            }
        }
        return dirs.ToList();
    }

    public static IReadOnlyList<string> ResolveTempFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        TryAddDir(dirs, Path.GetTempPath());
        if (IsRunningAsSystemProfile())
        {
            foreach (string profile in EnumerateDiskUserProfiles())
                TryAddDir(dirs, Path.Combine(profile, "AppData", "Local", "Temp"));
        }
        return dirs.ToList();
    }

    public static IReadOnlyList<string> ResolveDocumentsFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        if (!IsRunningAsSystemProfile())
        {
            TryAddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (OperatingSystem.IsWindows())
                TryAddShellFolder(dirs, Registry.CurrentUser, "Personal", up);
            TryAddDir(dirs, Path.Combine(up, "Documents"));
            TryAddDir(dirs, Path.Combine(up, "OneDrive", "Documents"));
        }
        else
        {
            if (OperatingSystem.IsWindows())
            {
                foreach (var (sid, profilePath) in EnumerateLoadedInteractiveUsers())
                {
                    using RegistryKey? hk = TryOpenUserKey(sid);
                    if (hk is not null) TryAddShellFolder(dirs, hk, "Personal", profilePath);
                    if (!string.IsNullOrEmpty(profilePath))
                    {
                        TryAddDir(dirs, Path.Combine(profilePath, "Documents"));
                        TryAddDir(dirs, Path.Combine(profilePath, "OneDrive", "Documents"));
                    }
                }
            }
            foreach (string profile in EnumerateDiskUserProfiles())
            {
                TryAddDir(dirs, Path.Combine(profile, "Documents"));
                TryAddDir(dirs, Path.Combine(profile, "OneDrive", "Documents"));
            }
        }
        return dirs.ToList();
    }

    public static IReadOnlyList<string> ResolveBrowserDownloadFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        foreach (string dl in ResolveDownloadsFolders()) dirs.Add(dl);
        IEnumerable<string> profiles = IsRunningAsSystemProfile()
            ? EnumerateDiskUserProfiles()
            : [Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)];
        foreach (string profile in profiles)
        {
            // Inspect Chrome/Edge/Brave Preferences for custom download.default_directory (read-only)
            string[] prefFiles = [
                Path.Combine(profile, @"AppData\Local\Google\Chrome\User Data\Default\Preferences"),
                Path.Combine(profile, @"AppData\Local\Microsoft\Edge\User Data\Default\Preferences"),
                Path.Combine(profile, @"AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Preferences")
            ];
            foreach (string pf in prefFiles)
            {
                if (!File.Exists(pf)) continue;
                try
                {
                    using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(pf));
                    if (doc.RootElement.TryGetProperty("download", out var dlObj) &&
                        dlObj.TryGetProperty("default_directory", out var dirProp) &&
                        dirProp.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        TryAddDir(dirs, dirProp.GetString());
                    }
                }
                catch { }
            }
        }
        return dirs.ToList();
    }

    public static IReadOnlyList<string> ResolveStartupFolders()
    {
        HashSet<string> dirs = new(StringComparer.OrdinalIgnoreCase);
        TryAddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        if (!IsRunningAsSystemProfile())
        {
            TryAddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        }
        else
        {
            foreach (string profile in EnumerateDiskUserProfiles())
                TryAddDir(dirs, Path.Combine(profile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        }
        return dirs.ToList();
    }

    private static IEnumerable<string> EnumerateDiskUserProfiles()
    {
        string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
        if (!Directory.Exists(usersRoot)) yield break;
        IEnumerable<string> dirs;
        try { dirs = Directory.EnumerateDirectories(usersRoot); } catch { yield break; }
        foreach (string d in dirs)
        {
            string name = Path.GetFileName(d);
            if (IgnoredProfileNames.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
            yield return d;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static IEnumerable<(string Sid, string ProfilePath)> EnumerateLoadedInteractiveUsers()
    {
        List<(string, string)> list = [];
        try
        {
            string[] subKeys = Registry.Users.GetSubKeyNames();
            foreach (string sid in subKeys)
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) || sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    continue;
                string profilePath = string.Empty;
                try
                {
                    using RegistryKey? p = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
                    profilePath = p?.GetValue("ProfileImagePath")?.ToString() ?? string.Empty;
                }
                catch { }
                list.Add((sid, profilePath));
            }
        }
        catch { }
        return list;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static RegistryKey? TryOpenUserKey(string sid)
    {
        try { return Registry.Users.OpenSubKey(sid); } catch { return null; }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void TryAddShellFolder(HashSet<string> dirs, RegistryKey userRoot, string valueName, string profilePath)
    {
        try
        {
            using RegistryKey? sf = userRoot.OpenSubKey(ShellFoldersSubKey);
            if (sf?.GetValue(valueName) is not string raw || string.IsNullOrWhiteSpace(raw)) return;
            string expanded = raw;
            if (!string.IsNullOrWhiteSpace(profilePath))
                expanded = expanded.Replace("%USERPROFILE%", profilePath, StringComparison.OrdinalIgnoreCase);
            expanded = Environment.ExpandEnvironmentVariables(expanded);
            TryAddDir(dirs, expanded);
        }
        catch { }
    }

    private static void TryAddDir(HashSet<string> dirs, string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            string full = Path.GetFullPath(path);
            if (Directory.Exists(full)) dirs.Add(full);
        }
        catch { }
    }
}
