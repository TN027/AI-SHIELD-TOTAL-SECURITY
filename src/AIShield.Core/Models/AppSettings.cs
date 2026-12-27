namespace AIShield.Core.Models;

/// <summary>
/// Strictly local-only application settings. Zero external API keys or cloud accounts.
/// </summary>
public sealed class AppSettings
{
    public bool FirstRunCompleted { get; set; }
    public bool RealTimeProtectionEnabled { get; set; } = true;
    public AutoQuarantinePolicy AutoQuarantinePolicy { get; set; } = AutoQuarantinePolicy.AutoQuarantineConfirmedOnly;
    public bool AiAnalysisEnabled { get; set; } = true;
    public bool UseMicrosoftDefenderIntegration { get; set; } = true;
    public bool ScanArchives { get; set; } = true;
    public bool UseIncrementalScanCache { get; set; } = true;
    public int MaxArchiveDepth { get; set; } = 4;
    public long MaxFileSizeBytes { get; set; } = 100L * 1024 * 1024;
    public long MaxScanSizeBytes { get; set; } = 250L * 1024 * 1024;
    public int PerFileTimeoutSeconds { get; set; } = 30;
    public int MaxParallelScanWorkers { get; set; } = 2;
    public int CpuLimitPercent { get; set; } = 50;
    public UsbProtectionMode UsbProtectionMode { get; set; } = UsbProtectionMode.AutoScan;
    public bool PauseDuringBatteryLow { get; set; } = true;
    public int LowBatteryThresholdPercent { get; set; } = 20;
    public bool GamingModeEnabled { get; set; }
    public bool BatterySaverModeEnabled { get; set; }
    public bool AutoDefinitionUpdatesEnabled { get; set; } = true;
    public int DefinitionUpdateIntervalHours { get; set; } = 4;
    public int OutdatedDefinitionWarningDays { get; set; } = 3;
    public bool AppUpdateCheckEnabled { get; set; } = true;
    public bool NotificationsEnabled { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool StartWithWindows { get; set; }
    public bool StartMinimized { get; set; }
    public string Language { get; set; } = "en-US";
    public ThemePreference Theme { get; set; } = ThemePreference.DarkNavy;
    public bool ReducedMotionEnabled { get; set; }
    public double WindowWidth { get; set; } = 960;
    public double WindowHeight { get; set; } = 600;
    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public int QuarantineRetentionDays { get; set; } = 30;
    public int LogRetentionDays { get; set; } = 30;
    public bool SafeCleanupMode { get; set; } = true;
    public bool AutoCleanEnabled { get; set; }
    public int AutoCleanIntervalDays { get; set; } = 7;
    public bool BehaviorMonitoringEnabled { get; set; } = true;
    public List<string> ScanExclusions { get; set; } = [];
    public List<string> CleanerExclusions { get; set; } = [];
    public List<string> RealTimeMonitoredFolders { get; set; } = [];
    public List<string> BehaviorAllowlistedProcesses { get; set; } = ["devenv.exe", "dotnet.exe", "git.exe", "OneDrive.exe", "robocopy.exe"];

    public static AppSettings CreateDefaults() => new();

    public IReadOnlyList<string> Validate()
    {
        List<string> errors = [];
        if (MaxArchiveDepth is < 1 or > 16) errors.Add("Max archive depth must be between 1 and 16.");
        if (MaxFileSizeBytes is < 1024 or > 2L * 1024 * 1024 * 1024) errors.Add("Max file size must be between 1 KB and 2 GB.");
        if (MaxScanSizeBytes < MaxFileSizeBytes || MaxScanSizeBytes > 4L * 1024 * 1024 * 1024) errors.Add("Max scan size must be >= max file size and <= 4 GB.");
        if (PerFileTimeoutSeconds is < 5 or > 300) errors.Add("Per-file timeout must be between 5 and 300 seconds.");
        if (MaxParallelScanWorkers is < 1 or > 8) errors.Add("Parallel scan workers must be between 1 and 8.");
        if (CpuLimitPercent is < 10 or > 100) errors.Add("CPU limit must be between 10% and 100%.");
        if (LowBatteryThresholdPercent is < 5 or > 50) errors.Add("Low battery threshold must be between 5% and 50%.");
        if (DefinitionUpdateIntervalHours is < 1 or > 168) errors.Add("Definition update interval must be between 1 and 168 hours.");
        if (OutdatedDefinitionWarningDays is < 1 or > 30) errors.Add("Outdated definition threshold must be between 1 and 30 days.");
        if (QuarantineRetentionDays is < 0 or > 3650) errors.Add("Quarantine retention must be between 0 and 3650 days.");
        if (LogRetentionDays is < 1 or > 365) errors.Add("Log retention must be between 1 and 365 days.");
        if (AutoCleanIntervalDays is < 1 or > 90) errors.Add("Auto-clean interval must be between 1 and 90 days.");
        if (WindowWidth is < 800 or > 3840) errors.Add("Window width must be between 800 and 3840.");
        if (WindowHeight is < 520 or > 2160) errors.Add("Window height must be between 520 and 2160.");
        return errors;
    }
}
