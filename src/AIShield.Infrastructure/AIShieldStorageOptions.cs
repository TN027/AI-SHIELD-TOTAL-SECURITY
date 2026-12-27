using AIShield.Core.Security;

namespace AIShield.Infrastructure;

public sealed class AIShieldStorageOptions
{
    public string DataRoot { get; set; } = AIShieldPaths.ResolveUserDataRoot();
    public string? DatabaseFileName { get; set; }
    public string? SharedReadRoot { get; set; }
    public bool IsServiceOwned { get; set; }

    public string DatabaseDirectory => Path.Combine(DataRoot, "Database");
    public string DatabasePath => Path.Combine(DatabaseDirectory, string.IsNullOrWhiteSpace(DatabaseFileName) ? (IsServiceOwned ? "security.db" : "user.db") : DatabaseFileName);
    public string LogsDirectory => Path.Combine(DataRoot, "Logs");
    public string QuarantineDirectory => Path.Combine(DataRoot, "Quarantine");
    public string DefinitionsDirectory => Path.Combine(DataRoot, "Definitions");
    public string DefinitionsBackupDirectory => Path.Combine(DataRoot, "DefinitionsBackup");
    public string DefinitionsStagingDirectory => Path.Combine(DataRoot, "DefinitionsStaging");
    public string ModelsDirectory => Path.Combine(DataRoot, "Models");
    public string RulesDirectory => Path.Combine(DataRoot, "Rules");
    public string VaultDirectory => Path.Combine(DataRoot, "Config");
    public string ReportsDirectory => Path.Combine(DataRoot, "Reports");

    /// <summary>
    /// Prefers SharedReadRoot\Definitions ONLY when it actually contains ClamAV signature files (.cvd/.cld).
    /// Prevents an empty ProgramData\AIShield\Definitions folder (e.g. containing only parental_browser_rules.json)
    /// from shadowing valid definitions downloaded into %LocalAppData%\AIShield\Definitions.
    /// </summary>
    public string EffectiveDefinitionsReadDirectory
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(SharedReadRoot))
            {
                string shared = Path.Combine(SharedReadRoot, "Definitions");
                if (HasAnyMatchingFile(shared, "*.cvd", "*.cld")) return shared;
            }
            if (HasAnyMatchingFile(DefinitionsDirectory, "*.cvd", "*.cld")) return DefinitionsDirectory;
            if (!string.IsNullOrWhiteSpace(SharedReadRoot))
            {
                string shared = Path.Combine(SharedReadRoot, "Definitions");
                if (Directory.Exists(shared)) return shared;
            }
            return DefinitionsDirectory;
        }
    }

    public string EffectiveRulesReadDirectory
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(SharedReadRoot))
            {
                string shared = Path.Combine(SharedReadRoot, "Rules");
                if (HasAnyMatchingFile(shared, "*.yar", "*.yara")) return shared;
            }
            if (HasAnyMatchingFile(RulesDirectory, "*.yar", "*.yara")) return RulesDirectory;
            return AIShieldPaths.BundledRulesDirectory;
        }
    }

    public string EffectiveModelsReadDirectory
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(SharedReadRoot))
            {
                string shared = Path.Combine(SharedReadRoot, "Models");
                if (HasAnyMatchingFile(shared, "*.manifest.json")) return shared;
            }
            if (HasAnyMatchingFile(ModelsDirectory, "*.manifest.json")) return ModelsDirectory;
            if (HasAnyMatchingFile(AIShieldPaths.BundledModelsDirectory, "*.manifest.json")) return AIShieldPaths.BundledModelsDirectory;
            return ModelsDirectory;
        }
    }

    public bool UseMachineDpapiScope { get; set; }

    private static bool HasAnyMatchingFile(string directory, params string[] patterns)
    {
        if (!Directory.Exists(directory)) return false;
        try
        {
            foreach (string pat in patterns)
                if (Directory.EnumerateFiles(directory, pat).Any()) return true;
        }
        catch { }
        return false;
    }
}
