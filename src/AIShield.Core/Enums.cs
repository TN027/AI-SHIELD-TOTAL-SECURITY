namespace AIShield.Core;

public enum ThreatVerdict
{
    Unknown = 0,
    NoThreatDetected = 1,
    Suspicious = 2,
    LikelyMalicious = 3,
    ConfirmedThreat = 4
}

public enum DetectionEngine
{
    None = 0,
    ClamAV = 1,
    Yara = 2,
    StaticSignature = 3,
    MicrosoftDefender = 4,
    AiOnnxModel = 5,
    StaticHeuristic = 6,
    BehaviorMonitor = 7
}

public enum ScanType
{
    Quick = 0,
    Full = 1,
    SmartIncremental = 2,
    CustomFolder = 3,
    SingleFile = 4,
    ExternalDrive = 5,
    UsbDrive = 6,
    Downloads = 7,
    StartupLocations = 8,
    Scheduled = 9,
    RealTime = 10,
    QuarantineRescan = 11,
    OfflineBootTime = 12
}

public enum ScanStatus
{
    Idle = 0,
    Running = 1,
    Paused = 2,
    Completed = 3,
    CompletedWithThreats = 4,
    Cancelled = 5,
    Failed = 6
}

public enum QuarantineStatus
{
    Quarantined = 0,
    Restored = 1,
    PermanentlyDeleted = 2,
    Failed = 3
}

public enum AutoQuarantinePolicy
{
    NotifyOnly = 0,
    AutoQuarantineConfirmedOnly = 1
}

public enum UsbProtectionMode
{
    AutoScan = 0,
    AskBeforeScanning = 1,
    ManualOnly = 2
}

public enum ShieldVisualState
{
    Gray = 0,
    Green = 1,
    Amber = 2,
    Red = 3,
    Blue = 4
}

public enum ProtectionHealthState
{
    Unknown = 0,
    Active = 1,
    Limited = 2,
    Unavailable = 3,
    Inactive = 4,
    AttentionRequired = 5
}

public enum HealthCheckStatus
{
    Healthy = 0,
    AttentionRequired = 1,
    Critical = 2,
    Unavailable = 3
}

public enum ThemePreference
{
    DarkNavy = 0,
    System = 1,
    Light = 2
}

public enum ScheduleFrequency
{
    Every30Minutes = 0,
    Every1Hour = 1,
    Every2Hours = 2,
    Every3Hours = 3,
    Every6Hours = 4,
    Every12Hours = 5,
    EveryDay = 6,
    Every2Days = 7,
    Every3Days = 8,
    Weekly = 9,
    Every2Weeks = 10,
    Monthly = 11,
    CustomInterval = 12,
    SpecificTime = 13,
    SelectedWeekdays = 14,
    AtWindowsStartup = 15,
    OnUsbInsertion = 16
}

public enum ScheduleTaskKind
{
    QuickScan = 0,
    FullScan = 1,
    SmartIncrementalScan = 2,
    CustomScan = 3,
    JunkClean = 4,
    DefinitionUpdate = 5,
    PcHealthCheckup = 6
}

public enum CleanerCategoryKind
{
    UserTemp = 0,
    WindowsTemp = 1,
    AppCache = 2,
    ThumbnailCache = 3,
    BrowserCache = 4,
    CrashReports = 5,
    DiagnosticLogs = 6,
    RecycleBin = 7
}

public enum RecoveryOperationKind
{
    SfcVerifyOnly = 0,
    SfcScanNow = 1,
    DismCheckHealth = 2,
    DismScanHealth = 3,
    DismRestoreHealth = 4
}

public enum ActivityCategory
{
    System = 0,
    Scan = 1,
    RealTime = 2,
    Quarantine = 3,
    Update = 4,
    Cleaner = 5,
    Optimization = 6,
    Schedule = 7,
    AiAnalysis = 8,
    Behavior = 9,
    Firewall = 10,
    Recovery = 11,
    WebProtection = 12,
    Usb = 13,
    HealthCheck = 14,
    ParentalControl = 15,
    ExploitProtection = 16,
    OfflineScan = 17,
    WaterReminder = 18
}

public enum ActivitySeverity
{
    Info = 0,
    Success = 1,
    Warning = 2,
    Critical = 3
}

public enum DatabaseHealthState
{
    Healthy = 0,
    ReadOnlyOrPermissionDenied = 1,
    Corrupt = 2,
    Unavailable = 3
}

public enum SelfTestStatus
{
    Pass = 0,
    Fail = 1,
    Unavailable = 2,
    NotVerified = 3
}

public enum IpcCommandType
{
    GetStatus = 1,
    StartScan = 2,
    CancelScan = 3,
    PauseScan = 4,
    ResumeScan = 5,
    SetRealTimeEnabled = 6,
    TriggerDefinitionUpdate = 7,
    QuarantineFile = 8,
    RestoreQuarantine = 9,
    DeleteQuarantine = 10,
    ReloadSettings = 11,
    ReloadSchedules = 12,
    SetGamingMode = 13,
    SetBatterySaverMode = 14,
    GetRecentEvents = 15,
    SaveSettings = 16,
    GetSettings = 17,
    CompleteSetup = 18,
    GetDatabaseHealth = 19,
    GetParentalPolicy = 20,
    SaveParentalPolicy = 21,
    VerifyParentalPin = 22,
    RunSelfTest = 23,
    GetPendingNotifications = 24,
    GetAdBlockStatus = 25,
    SetAdBlockerEnabled = 26,
    UpdateAdBlockFilters = 27,
    RestoreAdBlockNetwork = 28,
    TestAdBlocker = 29,
    GetAdBlockPolicy = 30,
    SaveAdBlockPolicy = 31,
    GetAdBlockEvents = 32
}
