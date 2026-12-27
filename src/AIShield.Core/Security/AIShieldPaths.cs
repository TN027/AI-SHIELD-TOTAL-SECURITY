namespace AIShield.Core.Security;

public static class AIShieldPaths
{
    public const string ProductName = "AI Shield Total Security";
    public const string ShortName = "AI Shield";
    public const string Tagline = "Smarter Protection. A Safer You.";
    public const string CurrentVersion = "1.4.1";
    public const string DeveloperBrand = "Ravi Patidar";
    public const string LicenseServerUrl = "https://ai-shield.shlokpatel303345.workers.dev";
    public const string LicensePublicKeySpkiBase64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfLP4ciezHIGGbUulTF4J/2b9OeWZ1TVV3OInk+9YTv4Wppy4xJN3dwhfDCzgn4ylYuBESkpJXGbxksy441VhDQ==";
    public const string WhatsAppSupportDisplay = "+91 6353017537";
    public const string WhatsAppSupportDigits = "916353017537";
    public const string WhatsAppSupportUrl = "https://wa.me/916353017537";
    public const string PipeName = "AIShield.Service.v1";
    public const string ServiceName = "AIShieldService";
    public const string RepositorySlug = "AI-SHIELD-TOTAL-SECURITY";
    public const string RepositoryUrl = "https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY";
    public const string ReleasesApiUrl = "https://api.github.com/repos/TN027/AI-SHIELD-TOTAL-SECURITY/releases/latest";

    // Canonical ProgramData layout owned by AIShieldService (never written directly by standard users)
    public static string SharedDataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "AIShield");

    public static string ProgramDataRoot => SharedDataRoot;
    public static string DataDirectory => Path.Combine(SharedDataRoot, "Database");
    public static string DatabasePath => Path.Combine(DataDirectory, "security.db");
    public static string LogsDirectory => Path.Combine(SharedDataRoot, "Logs");
    public static string QuarantineDirectory => Path.Combine(SharedDataRoot, "Quarantine");
    public static string DefinitionsDirectory => Path.Combine(SharedDataRoot, "Definitions");
    public static string DefinitionsBackupDirectory => Path.Combine(SharedDataRoot, "DefinitionsBackup");
    public static string DefinitionsStagingDirectory => Path.Combine(SharedDataRoot, "DefinitionsStaging");
    public static string ModelsDirectory => Path.Combine(SharedDataRoot, "Models");
    public static string RulesDirectory => Path.Combine(SharedDataRoot, "Rules");
    public static string ConfigDirectory => Path.Combine(SharedDataRoot, "Config");
    public static string ReportsDirectory => Path.Combine(SharedDataRoot, "Reports");

    // Canonical per-user writable LocalAppData layout for the non-elevated Desktop UI
    public static string UserDataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AIShield");

    public static string UserDatabaseDirectory => Path.Combine(UserDataRoot, "Database");
    public static string UserDatabasePath => Path.Combine(UserDatabaseDirectory, "user.db");
    public static string UserLogsDirectory => Path.Combine(UserDataRoot, "Logs");
    public static string UserFallbackRoot => UserDataRoot;

    public static string AppInstallDirectory => AppContext.BaseDirectory;
    public static string BundledEnginesDirectory => Path.Combine(AppInstallDirectory, "engines");
    public static string BundledClamAvDirectory => Path.Combine(BundledEnginesDirectory, "clamav");
    public static string BundledYaraDirectory => Path.Combine(BundledEnginesDirectory, "yara");
    public static string BundledRulesDirectory => Path.Combine(AppInstallDirectory, "rules");
    public static string BundledModelsDirectory => Path.Combine(AppInstallDirectory, "models");

    /// <summary>Returns the canonical service-owned ProgramData root (for AIShield.Service only).</summary>
    public static string ResolveServiceDataRoot()
    {
        Directory.CreateDirectory(DataDirectory);
        return SharedDataRoot;
    }

    /// <summary>Returns the always-writable per-user LocalAppData root (for the standard-user Desktop UI).</summary>
    public static string ResolveUserDataRoot()
    {
        Directory.CreateDirectory(UserDatabaseDirectory);
        return UserDataRoot;
    }

    /// <summary>
    /// Kept for backwards compatibility. Always returns the per-user writable root so a non-admin
    /// process is never fooled by ProgramData's directory-only (CI)(WD) ACL into opening a
    /// SYSTEM-owned SQLite database file as read-only (SQLite Error 8).
    /// </summary>
    public static string ResolveWritableDataRoot() => ResolveUserDataRoot();

    public static string GetExecutableCandidate(params string[] paths)
    {
        foreach (string p in paths)
        {
            if (!string.IsNullOrWhiteSpace(p) && File.Exists(p))
            {
                return p;
            }
        }

        return string.Empty;
    }
}
