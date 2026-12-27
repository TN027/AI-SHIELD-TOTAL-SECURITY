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

    public string EffectiveDefinitionsReadDirectory =>
        !string.IsNullOrWhiteSpace(SharedReadRoot) && Directory.Exists(Path.Combine(SharedReadRoot, "Definitions"))
            ? Path.Combine(SharedReadRoot, "Definitions")
            : DefinitionsDirectory;

    public string EffectiveRulesReadDirectory =>
        !string.IsNullOrWhiteSpace(SharedReadRoot) && Directory.Exists(Path.Combine(SharedReadRoot, "Rules"))
            ? Path.Combine(SharedReadRoot, "Rules")
            : RulesDirectory;

    public string EffectiveModelsReadDirectory =>
        !string.IsNullOrWhiteSpace(SharedReadRoot) && Directory.Exists(Path.Combine(SharedReadRoot, "Models"))
            ? Path.Combine(SharedReadRoot, "Models")
            : ModelsDirectory;

    public bool UseMachineDpapiScope { get; set; }
}
