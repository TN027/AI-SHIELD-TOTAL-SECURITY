using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using AIShield.Cleaner;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Network;
using AIShield.Optimization;
using AIShield.Reports;
using AIShield.Scheduler;
using AIShield.Security;
using AIShield.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AIShield.UI.ViewModels;

public enum NavPage { Home, Scan, Protection, InternetSecurity, Privacy, FamilyProtection, Tools, Reports, Update, Settings }
public enum ScanUiState { Ready, Scanning, CompletedClean, CompletedThreats }

public sealed partial class MainViewModel : ObservableObject
{
    private readonly ISettingsStore _settingsStore;
    private readonly IScanOrchestrator _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly IAiThreatAnalyzer _ai;
    private readonly ISecurityAssistant _assistant;
    private readonly IDefinitionUpdater _updater;
    private readonly IAppUpdateChecker _appUpdater;
    private readonly ICleanerService _cleaner;
    private readonly IOptimizationService _opt;
    private readonly IFirewallService _firewall;
    private readonly IWebReputationService _web;
    private readonly ISystemRecoveryService _recovery;
    private readonly ISchedulerRepository _schedRepo;
    private readonly ScheduleEvaluator _scheduler;
    private readonly IActivityRepository _activityRepo;
    private readonly IScanHistoryRepository _scanRepo;
    private readonly IRecoveryCounterRepository _repairCounter;
    private readonly IDefenderIntegration _defender;
    private readonly IScanCacheRepository _scanCache;
    private readonly IHealthCheckService _healthCheck;
    private readonly IParentalControlService _parental;
    private readonly IAdvancedSecurityService _advanced;
    private readonly IDatabaseHealthProvider _dbHealth;
    private readonly IAdBlockerService _adBlocker;
    private readonly IStorageAnalyzerService _storageAnalyzer;
    private readonly IIpcClient _ipc;
    private readonly IProtectionSelfTestService? _selfTest;
    private readonly NativeToastService? _toasts;
    private readonly WaterReminderService? _water;
    private readonly ILicenseService? _license;
    private readonly ReportExportService _exporter;
    private readonly PrivacyDataService _privacy;
    private readonly TrayIconService _tray;
    private readonly HashSet<string> _seenServiceEventIds = [];
    private bool _serviceEventsSeeded;
    private System.Windows.Threading.DispatcherTimer? _servicePollTimer;
    private System.Windows.Threading.DispatcherTimer? _waterTimer;
    private System.Windows.Threading.DispatcherTimer? _licensePollTimer;
    private readonly SemaphoreSlim _dashboardLock = new(1, 1);
    private readonly SemaphoreSlim _toolsLock = new(1, 1);
    private readonly SemaphoreSlim _cleanerLock = new(1, 1);
    private CleanerAnalysisResult? _lastAnalysis;
    private List<QuarantineEntry> _allQuarantine = [];
    private List<ActivityLogEntry> _allActivities = [];

    public MainViewModel(
        ISettingsStore settingsStore, IScanOrchestrator scanner, IQuarantineManager quarantine, IAiThreatAnalyzer ai,
        ISecurityAssistant assistant, IDefinitionUpdater updater, IAppUpdateChecker appUpdater, ICleanerService cleaner,
        IOptimizationService opt, IFirewallService firewall, IWebReputationService web, ISystemRecoveryService recovery,
        ISchedulerRepository schedRepo, ScheduleEvaluator scheduler, IActivityRepository activityRepo,
        IScanHistoryRepository scanRepo, IScanCacheRepository scanCache, IRecoveryCounterRepository repairCounter,
        IDefenderIntegration defender, IIpcClient ipc, IHealthCheckService healthCheck, IParentalControlService parental,
        IAdvancedSecurityService advanced, IDatabaseHealthProvider dbHealth,
        IAdBlockerService adBlocker, IStorageAnalyzerService storageAnalyzer,
        ReportExportService exporter, PrivacyDataService privacy, TrayIconService tray,
        IProtectionSelfTestService? selfTest = null,
        NativeToastService? toasts = null,
        WaterReminderService? water = null,
        ILicenseService? licenseService = null)
    {
        _settingsStore = settingsStore; _scanner = scanner; _quarantine = quarantine; _ai = ai; _assistant = assistant;
        _updater = updater; _appUpdater = appUpdater; _cleaner = cleaner; _opt = opt; _firewall = firewall; _web = web;
        _recovery = recovery; _schedRepo = schedRepo; _scheduler = scheduler; _activityRepo = activityRepo;
        _scanRepo = scanRepo; _scanCache = scanCache; _repairCounter = repairCounter; _defender = defender; _ipc = ipc;
        _healthCheck = healthCheck; _parental = parental; _advanced = advanced; _dbHealth = dbHealth;
        _adBlocker = adBlocker; _storageAnalyzer = storageAnalyzer;
        _exporter = exporter; _privacy = privacy; _tray = tray; _selfTest = selfTest; _toasts = toasts; _water = water; _license = licenseService;
        _scanner.ProgressChanged += (_, snap) => Dispatch(() => ApplyScanProgress(snap));
        if (_water is not null) _water.StateChanged += () => Dispatch(() => _ = RefreshWaterAsync());
    }

    // Navigation & Shell
    [ObservableProperty] private NavPage _currentPage = NavPage.Home;
    [ObservableProperty] private int _protectionTabIndex;
    [ObservableProperty] private int _toolsTabIndex;
    [ObservableProperty] private bool _showFirstRunWizard;
    [ObservableProperty] private bool _isLicenseRequired = true;
    [ObservableProperty] private bool _isLicenseBusy;
    [ObservableProperty] private string _licenseKeyInput = "";
    [ObservableProperty] private string _licenseStatusMessage = "Checking license activation status...";
    [ObservableProperty] private string _licenseSummaryText = "Not activated";
    [ObservableProperty] private string _licenseBadgeTitle = "Activation Required";
    [ObservableProperty] private string _licenseBadgeSubtitle = "Enter an approved license key";
    [ObservableProperty] private string _licenseDeviceId = "";
    [ObservableProperty] private string _licenseReqName = "";
    [ObservableProperty] private string _licenseReqEmail = "";
    [ObservableProperty] private string _licenseReqPhone = "";
    [ObservableProperty] private string _licenseTransferReason = "Moving license to this PC";
    [ObservableProperty] private int _licenseTabIndex;
    public bool ShowFirstRunOverlay => ShowFirstRunWizard && !IsLicenseRequired;
    public string WhatsAppSupportDisplay => AIShieldPaths.WhatsAppSupportDisplay;
    partial void OnShowFirstRunWizardChanged(bool value) => OnPropertyChanged(nameof(ShowFirstRunOverlay));
    partial void OnIsLicenseRequiredChanged(bool value) => OnPropertyChanged(nameof(ShowFirstRunOverlay));
    [ObservableProperty] private bool _firstRunFailed;
    [ObservableProperty] private bool _firstRunEnableUsbScan = true;
    [ObservableProperty] private string _firstRunStatus = "Ready to initialize AI Shield Total Security.";
    [ObservableProperty] private bool _firstRunRunQuickScan = true;
    [ObservableProperty] private string _statusBanner = "Ready";
    [ObservableProperty] private string _helpPopupMessage = string.Empty;

    // Health Checkup, Advanced Security, Privacy, Family, DB Health
    [ObservableProperty] private string _healthScoreText = "Not run";
    [ObservableProperty] private string _healthSummaryText = "Click Run Health Checkup for live diagnostics.";
    [ObservableProperty] private string _healthFormulaText = "Formula: (Healthy * 100 + Attention * 50) / Evaluable checks";
    [ObservableProperty] private string _exploitStatusText = "Click Refresh Status to inspect Windows mitigations.";
    [ObservableProperty] private string _exploitDepText = "—";
    [ObservableProperty] private string _exploitAslrText = "—";
    [ObservableProperty] private string _exploitSehopText = "—";
    [ObservableProperty] private string _exploitCfgText = "—";
    [ObservableProperty] private string _ransomwareStatusText = "Checking Controlled Folder Access...";
    [ObservableProperty] private string _newCfaFolderPath = "";
    [ObservableProperty] private string _newCfaAppPath = "";
    [ObservableProperty] private string _exploitTargetExe = "";
    [ObservableProperty] private string _offlineScanStatusText = "Microsoft Defender Offline Scan restarts Windows into a trusted offline environment.";
    [ObservableProperty] private ParentalPolicy _parentalPolicy = new();
    [ObservableProperty] private string _parentalPinStatusText = "PIN Not Set";
    [ObservableProperty] private string _parentalMessage = "";
    [ObservableProperty] private string _familyCardStatus = "Not Configured";
    [ObservableProperty] private string _newBlockedDomain = "";
    [ObservableProperty] private string _newRestrictedApp = "";
    [ObservableProperty] private string _databaseHealthText = "Click Check Database Health to verify read/write WAL status.";
    [ObservableProperty] private string _selfTestSummaryText = "Click Run Protection Self-Test to verify live engines, EICAR, YARA, AI, real-time, quarantine, firewall, and databases.";
    [ObservableProperty] private bool _isSelfTestRunning;
    public string DatabasePathsText => $"Service DB (owned by AIShieldService): {AIShieldPaths.DatabasePath}\nUser DB (writable by you): {_dbHealth.DatabasePath}";

    // Ad Blocker & Storage Analyzer (v1.3.0 extension-free DNS proxy)
    [ObservableProperty] private AdBlockPolicy _adBlockPolicy = new();
    [ObservableProperty] private string _adBlockModeText = "OFF";
    [ObservableProperty] private string _adBlockSummaryText = "Extension-free Local DNS Ad Blocker ready. Zero external analysis APIs.";
    [ObservableProperty] private string _adBlockNetworkNotice = "";
    [ObservableProperty] private string _adBlockFilterVersionText = "Baseline v1.3";
    [ObservableProperty] private int _adsBlockedCount;
    [ObservableProperty] private int _trackersBlockedCount;
    [ObservableProperty] private int _maliciousBlockedCount;
    [ObservableProperty] private int _adBlockTotalDomains;
    [ObservableProperty] private string _newAdDomainInput = "";
    [ObservableProperty] private string _storageTargetPath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    [ObservableProperty] private string _storageSummaryText = "Choose a drive or folder and click Analyze Storage.";

    // Water Reminder & Local Hydration Tracking (v1.3.0)
    [ObservableProperty] private WaterReminderSettings _waterSettings = new();
    [ObservableProperty] private string _selectedWaterPreset = "1 hour";
    [ObservableProperty] private string _waterCountdownText = "Off";
    [ObservableProperty] private string _waterStatusMessage = "Optional wellness feature — runs independently of antivirus protection.";
    [ObservableProperty] private string _hydrationProgressText = "Today: 0 / 2000 ml (0%)";
    [ObservableProperty] private double _hydrationProgressPercent;
    [ObservableProperty] private int _customWaterMl = 300;
    public IReadOnlyList<string> WaterPresetLabels { get; } = ["15 minutes", "30 minutes", "45 minutes", "1 hour", "1 hour 30 minutes", "2 hours", "3 hours", "Custom"];
    public ObservableCollection<HydrationLogEntry> HydrationEntries { get; } = [];

    // Home Protection Banner
    [ObservableProperty] private ProtectionHealthState _overallState = ProtectionHealthState.Unknown;
    [ObservableProperty] private ShieldVisualState _shieldState = ShieldVisualState.Gray;
    [ObservableProperty] private string _healthHeadline = "Checking Protection...";
    [ObservableProperty] private string _healthSubline = string.Empty;
    [ObservableProperty] private string _lastScanText = "No scan yet";
    [ObservableProperty] private bool _serviceConnected;
    [ObservableProperty] private string _serviceStatusText = "Standalone UI mode";

    // Six Home Cards Live Status
    [ObservableProperty] private string _realtimeCardStatus = "Checking...";
    [ObservableProperty] private string _aiCardStatus = "Checking...";
    [ObservableProperty] private string _recoveryCardStatus = "Ready";
    [ObservableProperty] private string _webCardStatus = "Limited";
    [ObservableProperty] private string _usbCardStatus = "Checking...";
    [ObservableProperty] private string _firewallCardStatus = "Checking...";

    // Security Summary
    [ObservableProperty] private int _totalScansCount;
    [ObservableProperty] private int _totalThreatsCount;
    [ObservableProperty] private int _quarantinedCount;
    [ObservableProperty] private int _repairedFilesCount;

    // Database Update Card & Update Page
    [ObservableProperty] private string _dbStatusText = "Checking...";
    [ObservableProperty] private string _dbVersionText = "Not downloaded";
    [ObservableProperty] private string _dbLastUpdatedText = "Never";
    [ObservableProperty] private string _dbNextUpdateText = "Not scheduled";
    [ObservableProperty] private string _updateMessage = "Ready to check official ClamAV signature mirrors.";
    [ObservableProperty] private double _updateProgressPercent;
    [ObservableProperty] private string _updateDownloadedText = "0 B";
    [ObservableProperty] private bool _isUpdating;
    [ObservableProperty] private string _appUpdateMessage = "Click Check for App Updates to query GitHub Releases.";
    [ObservableProperty] private string _defenderSummary = "Checking...";

    // Scan UI (Ready / Circular Progress / Complete)
    [ObservableProperty] private ScanUiState _scanState = ScanUiState.Ready;
    [ObservableProperty] private string _scanStageText = "Ready";
    [ObservableProperty] private string _scanCurrentFile = "";
    [ObservableProperty] private long _scanFilesScanned;
    [ObservableProperty] private long _scanCacheHits;
    [ObservableProperty] private double _scanFilesPerSecond;
    [ObservableProperty] private long _scanTotalFiles;
    [ObservableProperty] private long _scanFilesSkipped;
    [ObservableProperty] private long _scanThreatsFound;
    [ObservableProperty] private double _scanPercent;
    [ObservableProperty] private bool _scanIndeterminate;
    [ObservableProperty] private string _scanElapsedText = "00:00";
    [ObservableProperty] private string _scanEtaText = "Calculating...";
    [ObservableProperty] private string _scanStatusLine = "Select a scan type to begin.";
    [ObservableProperty] private bool _scanPaused;
    [ObservableProperty] private string _customScanPath = "";
    [ObservableProperty] private ScanFinding? _selectedFinding;

    // Protection Sub-modules
    [ObservableProperty] private int _watchedFoldersCount;
    [ObservableProperty] private long _rtEventsProcessed;
    [ObservableProperty] private long _rtOverflowRecoveries;
    [ObservableProperty] private string _newExclusionPath = "";
    [ObservableProperty] private string _newMonitorFolder = "";

    [ObservableProperty] private string _aiModelStatus = "AI Protection Unavailable";
    [ObservableProperty] private string _aiModelVersion = "N/A";
    [ObservableProperty] private string _aiTargetPath = "";
    [ObservableProperty] private AiAssessmentResult? _lastAiResult;
    [ObservableProperty] private string _assistantQuestion = "";
    [ObservableProperty] private string _assistantAnswer = "Ask about threats, scans, quarantine, Microsoft Defender, or AI status.";
    [ObservableProperty] private string _assistantSource = "AI Shield Offline Assistant";

    [ObservableProperty] private string _recoveryOutput = "Administrator authorization is required for SFC / DISM repairs.";
    [ObservableProperty] private bool _isRecoveryRunning;

    [ObservableProperty] private string _webStatusText = "";
    [ObservableProperty] private string _urlToCheck = "";
    [ObservableProperty] private WebReputationResult? _lastUrlResult;

    [ObservableProperty] private string _firewallStatusText = "Checking Windows Firewall...";
    [ObservableProperty] private string _newFwRuleName = "";
    [ObservableProperty] private string _newFwRuleProgram = "";
    [ObservableProperty] private ManagedFirewallRuleRecord? _selectedManagedRule;

    // Quarantine
    [ObservableProperty] private string _quarantineSearch = "";
    [ObservableProperty] private string _quarantineFilter = "All";
    [ObservableProperty] private QuarantineEntry? _selectedQuarantine;
    [ObservableProperty] private string _quarantineMessage = "";

    // Tools (Cleaner + Optimizer)
    [ObservableProperty] private long _cleanerReclaimableBytes;
    [ObservableProperty] private string _cleanerMessage = "Click Analyze PC to preview disposable files.";
    [ObservableProperty] private double _cpuPercent;
    [ObservableProperty] private double _memoryPercent;
    [ObservableProperty] private string _batteryText = "AC Power";
    [ObservableProperty] private PowerPlanInfo? _selectedPowerPlan;
    [ObservableProperty] private StartupItem? _selectedStartup;
    [ObservableProperty] private StartupChangeRecord? _selectedStartupUndo;
    [ObservableProperty] private string _optimizerMessage = "";

    // Scheduler
    [ObservableProperty] private string _newSchedName = "Daily Quick Scan";
    [ObservableProperty] private ScheduleTaskKind _newSchedKind = ScheduleTaskKind.QuickScan;
    [ObservableProperty] private ScheduleFrequency _newSchedFreq = ScheduleFrequency.EveryDay;
    [ObservableProperty] private int _newSchedCustomMin = 240;
    [ObservableProperty] private bool _newSchedAcOnly;
    [ObservableProperty] private bool _newSchedSkipLowBat = true;
    [ObservableProperty] private bool _newSchedPauseGame = true;
    [ObservableProperty] private ScheduledTaskItem? _selectedSchedule;

    // Reports & Privacy & Settings
    [ObservableProperty] private string _reportSearch = "";
    [ObservableProperty] private string _reportSeverityFilter = "All";
    [ObservableProperty] private string _reportMessage = "";
    [ObservableProperty] private string _privacyMessage = "";
    [ObservableProperty] private AppSettings _settings = AppSettings.CreateDefaults();
    [ObservableProperty] private string _settingsMessage = "";

    // Collections
    public ObservableCollection<EngineHealthStatus> Engines { get; } = [];
    public ObservableCollection<ActivityLogEntry> RecentActivities { get; } = [];
    public ObservableCollection<ActivityLogEntry> FilteredReports { get; } = [];
    public ObservableCollection<ScanReport> ScanHistory { get; } = [];
    public ObservableCollection<ScanFinding> ScanFindings { get; } = [];
    public ObservableCollection<QuarantineEntry> QuarantineItems { get; } = [];
    public ObservableCollection<FirewallProfileStatus> FirewallProfiles { get; } = [];
    public ObservableCollection<FirewallRuleInfo> FirewallRules { get; } = [];
    public ObservableCollection<ManagedFirewallRuleRecord> ManagedFirewallRules { get; } = [];
    public ObservableCollection<string> RemovableDrives { get; } = [];
    public ObservableCollection<string> ScanExclusions { get; } = [];
    public ObservableCollection<string> MonitoredFolders { get; } = [];
    public ObservableCollection<CleanerCategoryItem> CleanerCategories { get; } = [];
    public ObservableCollection<CleanerHistoryEntry> CleanerHistory { get; } = [];
    public ObservableCollection<StorageVolumeInfo> StorageVolumes { get; } = [];
    public ObservableCollection<ProcessUsageInfo> TopProcesses { get; } = [];
    public ObservableCollection<StartupItem> StartupItems { get; } = [];
    public ObservableCollection<StartupChangeRecord> StartupUndoItems { get; } = [];
    public ObservableCollection<PowerPlanInfo> PowerPlans { get; } = [];
    public ObservableCollection<OptimizationRecommendation> Recommendations { get; } = [];
    public ObservableCollection<ScheduledTaskItem> Schedules { get; } = [];
    public ObservableCollection<HealthCheckItem> HealthCheckItems { get; } = [];
    public ObservableCollection<WindowsPrivacyCheckResult> PrivacyChecks { get; } = [];
    public ObservableCollection<string> LocalWindowsAccounts { get; } = [];
    public ObservableCollection<string> ParentalBlockedDomains { get; } = [];
    public ObservableCollection<string> ParentalRestrictedApps { get; } = [];
    public ObservableCollection<BrowserProtectionStatus> BrowserStatuses { get; } = [];
    public ObservableCollection<AdBlockFilterListInfo> AdBlockFilterLists { get; } = [];
    public ObservableCollection<AdBlockEventRecord> AdBlockEvents { get; } = [];
    public ObservableCollection<LargeFileEntry> LargeFilesList { get; } = [];
    public ObservableCollection<DuplicateFileGroup> DuplicateGroupsList { get; } = [];
    public ObservableCollection<SelfTestItem> SelfTestItems { get; } = [];

    public IReadOnlyList<UsbProtectionMode> UsbModes { get; } = Enum.GetValues<UsbProtectionMode>();
    public IReadOnlyList<AutoQuarantinePolicy> QuarantinePolicies { get; } = Enum.GetValues<AutoQuarantinePolicy>();
    public IReadOnlyList<ThemePreference> Themes { get; } = Enum.GetValues<ThemePreference>();
    public IReadOnlyList<ScheduleTaskKind> ScheduleKinds { get; } = Enum.GetValues<ScheduleTaskKind>();
    public IReadOnlyList<ScheduleFrequency> ScheduleFrequencies { get; } = Enum.GetValues<ScheduleFrequency>();
    public IReadOnlyList<string> QuarantineFilters { get; } = ["All", "Quarantined", "Restored", "PermanentlyDeleted"];
    public IReadOnlyList<string> SeverityFilters { get; } = ["All", "Info", "Success", "Warning", "Critical"];
    public IReadOnlyList<string> Languages { get; } = ["en-US"];

    public string AppVersion => AIShieldPaths.CurrentVersion;
    public string ProductName => AIShieldPaths.ProductName;
    public string Tagline => AIShieldPaths.Tagline;
    public string LocalDataLocation => $"{AIShieldPaths.UserDataRoot} (user) • {AIShieldPaths.SharedDataRoot} (service)";
    public string ReducedMotionLabel => Settings.ReducedMotionEnabled ? "Reduced Motion On" : "Standard Motion";

    public void Navigate(NavPage page) => CurrentPage = page;
    public void OpenProtectionTab(int idx) { ProtectionTabIndex = idx; CurrentPage = NavPage.Protection; }
    [RelayCommand] public void OpenQuarantineTab() { ProtectionTabIndex = 5; CurrentPage = NavPage.Protection; }
    [RelayCommand] public void OpenAiTab() { ProtectionTabIndex = 1; CurrentPage = NavPage.Protection; }

    public async Task InitializeFastAsync()
    {
        Settings = await _settingsStore.LoadAsync();
        FirstRunEnableUsbScan = Settings.UsbProtectionMode != UsbProtectionMode.ManualOnly;
        ThemeManager.ApplyTheme(Settings.Theme);
        ShowFirstRunWizard = !Settings.FirstRunCompleted;
        if (_license is not null)
        {
            LicenseDeviceId = _license.GetDeviceId();
            var cached = await _license.GetCachedAsync();
            if (cached is not null)
            {
                LicenseKeyInput = cached.LicenseKey;
                var localCheck = AIShield.Infrastructure.LicenseService.ValidateCachedRecord(cached, LicenseDeviceId, DateTimeOffset.UtcNow);
                if (localCheck.Ok) ApplyLicenseState(localCheck);
            }
        }
        else
        {
            IsLicenseRequired = false;
        }
        SyncSettingLists();
        LoadCleanerDefaults();
        RefreshAiInfo();
        OnPropertyChanged(nameof(DatabasePathsText));
    }

    public async Task CompleteBackgroundStartupAsync(string? startupScanPath = null)
    {
        try
        {
            if (_license is not null)
            {
                var licRes = await _license.VerifyStartupAsync();
                ApplyLicenseState(licRes);
            }
            await _scheduler.EnsureDefaultSchedulesAsync();
            await RefreshAllAsync();
            await RefreshWaterAsync();
            StartServiceEventPoller();
            StartWaterTimer();
            if (!string.IsNullOrWhiteSpace(startupScanPath))
            {
                CustomScanPath = startupScanPath;
                CurrentPage = NavPage.Scan;
                await StartCustomScanAsync();
            }
        }
        catch (Exception ex) { StatusBanner = $"Startup check warning: {ex.Message}"; }
    }

    public async Task InitializeAsync(string? startupScanPath = null)
    {
        await InitializeFastAsync();
        await CompleteBackgroundStartupAsync(startupScanPath);
    }

    [RelayCommand]
    public async Task CompleteFirstRunAsync()
    {
        FirstRunFailed = false;
        FirstRunStatus = "1/4 Checking local database health & service connectivity...";
        try
        {
            Settings.UsbProtectionMode = FirstRunEnableUsbScan ? UsbProtectionMode.AutoScan : UsbProtectionMode.ManualOnly;
            var errs = Settings.Validate();
            if (errs.Count > 0)
            {
                FirstRunFailed = true;
                FirstRunStatus = $"Validation error: {string.Join(" ", errs)}";
                return;
            }

            var dbHealth = await _dbHealth.CheckHealthAsync();
            if (!dbHealth.CanWrite)
            {
                FirstRunFailed = true;
                FirstRunStatus = $"Database error: {dbHealth.Message}";
                return;
            }
            DatabaseHealthText = dbHealth.Message;

            FirstRunStatus = "2/4 Saving preferences transactionally...";
            bool wasDone = Settings.FirstRunCompleted;
            Settings.FirstRunCompleted = true;
            try
            {
                await _settingsStore.SaveAsync(Settings);
            }
            catch
            {
                Settings.FirstRunCompleted = wasDone;
                throw;
            }

            FirstRunStatus = "3/4 Syncing policies with AIShieldService...";
            var svcStatus = await _ipc.GetServiceStatusAsync();
            if (svcStatus is { IsRunning: true })
            {
                await _ipc.SendAsync(new()
                {
                    Command = IpcCommandType.CompleteSetup,
                    JsonPayload = System.Text.Json.JsonSerializer.Serialize(Settings, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))
                });
            }

            FirstRunStatus = "4/4 Verifying saved preferences...";
            AppSettings verify = await _settingsStore.LoadAsync();
            if (!verify.FirstRunCompleted)
            {
                Settings.FirstRunCompleted = false;
                FirstRunFailed = true;
                FirstRunStatus = "Saved preferences could not be verified. Click Retry.";
                return;
            }

            await RefreshAllAsync();
            ShowFirstRunWizard = false;
            StatusBanner = svcStatus is { IsRunning: true } ? "Setup complete. Service connected." : "Setup complete (standalone UI mode).";
            if (FirstRunRunQuickScan) await StartQuickScanAsync();
        }
        catch (Exception ex)
        {
            Settings.FirstRunCompleted = false;
            FirstRunFailed = true;
            FirstRunStatus = $"Setup failed: {ex.Message}";
        }
    }

    [RelayCommand]
    public async Task ContinueLimitedFirstRunAsync()
    {
        FirstRunFailed = false;
        try
        {
            Settings.UsbProtectionMode = FirstRunEnableUsbScan ? UsbProtectionMode.AutoScan : UsbProtectionMode.ManualOnly;
            Settings.FirstRunCompleted = true;
            await _settingsStore.SaveAsync(Settings);
            await RefreshAllAsync();
            ShowFirstRunWizard = false;
            StatusBanner = "Limited protection active (some components may require AIShieldService or updates).";
        }
        catch (Exception ex)
        {
            Settings.FirstRunCompleted = false;
            FirstRunFailed = true;
            FirstRunStatus = $"Could not save limited-mode settings: {ex.Message}";
        }
    }

    [RelayCommand]
    public async Task RefreshAllAsync()
    {
        RefreshAiInfo();
        await Task.WhenAll(
            RefreshDashboardAsync(),
            RefreshQuarantineAsync(),
            RefreshFirewallAsync(),
            RefreshToolsAsync(),
            RefreshSchedulesAsync(),
            RefreshReportsAsync(),
            RefreshAdvancedSecurityAsync(),
            RefreshPrivacyChecksAsync(),
            RefreshParentalAsync(),
            RefreshAdBlockAsync());
    }

    [RelayCommand]
    public async Task RefreshDashboardAsync()
    {
        if (!await _dashboardLock.WaitAsync(0)) return;
        try
        {
            var svcTask = _ipc.GetServiceStatusAsync();
            var defenderTask = _defender.GetStatusAsync();
            var fwTask = _firewall.GetStatusAsync();
            var scansTask = _scanRepo.GetRecentReportsAsync(100);
            var activeFindingsTask = _scanRepo.GetActiveFindingsAsync();
            var allFindingsTask = _scanRepo.GetAllFindingsAsync(500);
            var qAllTask = _quarantine.GetEntriesAsync();
            var repairedTask = _repairCounter.GetTotalRepairedFilesAsync();
            var schedsTask = _schedRepo.GetAllAsync();
            var actsTask = _activityRepo.GetRecentAsync(200);

            await Task.WhenAll(svcTask, defenderTask, fwTask, scansTask, activeFindingsTask, allFindingsTask, qAllTask, repairedTask, schedsTask, actsTask);

            var svc = svcTask.Result;
            ServiceConnected = svc is { IsRunning: true };
            ServiceStatusText = svc is not null ? (svc.RealTimeEnabled ? "Service Active" : "Service Paused") : "Standalone UI mode";
            if (svc is not null)
            {
                WatchedFoldersCount = svc.WatchedFolderCount;
                RtEventsProcessed = svc.RealTimeEventsProcessed;
                RtOverflowRecoveries = svc.WatcherOverflowRecoveries;
            }

            var eng = _scanner.GetEngineStatuses();
            Replace(Engines, eng);
            var def = _updater.GetCurrentStatus();
            DbVersionText = def.Version;
            DbLastUpdatedText = def.LastUpdatedUtc?.LocalDateTime.ToString("g") ?? "Never";
            DbStatusText = def.IsAvailable ? (def.IsOutdated ? "Outdated" : "Up to date") : "Not downloaded";

            var defender = defenderTask.Result;
            DefenderSummary = defender.IsAvailable ? (defender.AntivirusEnabled ? $"Active (sig {defender.AntivirusSignatureVersion})" : "Inactive") : "Unavailable";

            var ai = _ai.GetModelStatus();
            AiCardStatus = ai.IsModelLoaded ? "Active" : "Unavailable";
            RealtimeCardStatus = ServiceConnected && Settings.RealTimeProtectionEnabled ? "Active" : (Settings.RealTimeProtectionEnabled ? "Limited" : "Inactive");
            RecoveryCardStatus = _recovery.IsCurrentProcessElevated() ? "Active" : "Admin Needed";
            var webStatus = _web.GetProtectionStatus();
            WebStatusText = webStatus.Summary;
            WebCardStatus = "Limited (Offline)";
            Replace(RemovableDrives, DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable).Select(d => { try { return d.IsReady ? $"{d.Name} ({PathGuard.FormatBytes(d.TotalSize)})" : ""; } catch { return ""; } }).Where(x => x.Length > 0));
            UsbCardStatus = Settings.UsbProtectionMode == UsbProtectionMode.ManualOnly ? "Manual" : "Active";

            var fw = fwTask.Result;
            FirewallCardStatus = !fw.IsAvailable ? "Unavailable" : (fw.Profiles.Count > 0 && fw.Profiles.All(p => p.Enabled) ? "Active" : "Attention Required");

            var scans = scansTask.Result;
            var activeFindings = activeFindingsTask.Result;
            var allFindings = allFindingsTask.Result;
            var qAll = qAllTask.Result;
            TotalScansCount = scans.Count;
            TotalThreatsCount = allFindings.Count(f => f.Verdict >= ThreatVerdict.Suspicious);
            QuarantinedCount = qAll.Count(q => q.Status == QuarantineStatus.Quarantined);
            RepairedFilesCount = repairedTask.Result;
            LastScanText = scans.FirstOrDefault() is { } last ? $"{last.StartedAtUtc.LocalDateTime:g} ({last.ScanType})" : "Never scanned";

            var scheds = schedsTask.Result;
            var nextUpd = scheds.Where(s => s.IsEnabled && s.TaskKind == ScheduleTaskKind.DefinitionUpdate && s.NextRunUtc.HasValue).OrderBy(s => s.NextRunUtc).FirstOrDefault();
            DbNextUpdateText = nextUpd?.NextRunUtc?.LocalDateTime.ToString("g") ?? "Manual";

            _allActivities = actsTask.Result.ToList();
            Replace(RecentActivities, _allActivities.Take(10));

            bool clamReady = eng.Any(e => e.Engine == DetectionEngine.ClamAV && e.IsAvailable);
            if (_scanner.IsScanning || IsUpdating)
            {
                ShieldState = ShieldVisualState.Blue;
            }
            else if (activeFindings.Count > 0)
            {
                OverallState = ProtectionHealthState.AttentionRequired;
                ShieldState = ShieldVisualState.Red;
                HealthHeadline = "Security Attention Required";
                HealthSubline = $"{activeFindings.Count} unresolved detection(s) need review in Scan or Quarantine.";
            }
            else if (!Settings.RealTimeProtectionEnabled && !defender.AntivirusEnabled)
            {
                OverallState = ProtectionHealthState.Inactive;
                ShieldState = ShieldVisualState.Gray;
                HealthHeadline = "Protection Disabled";
                HealthSubline = "Enable real-time protection and Microsoft Defender.";
            }
            else if (ServiceConnected && Settings.RealTimeProtectionEnabled && (clamReady || defender.AntivirusEnabled) && !def.IsOutdated)
            {
                OverallState = ProtectionHealthState.Active;
                ShieldState = ShieldVisualState.Green;
                HealthHeadline = "Your PC is Protected!";
                HealthSubline = "Background service, monitoring, and local signature protection are healthy.";
            }
            else if (eng.Any(e => e.IsAvailable) || defender.AntivirusEnabled)
            {
                OverallState = ProtectionHealthState.Limited;
                ShieldState = ShieldVisualState.Amber;
                HealthHeadline = "Your Protection is Limited";
                List<string> gaps = [];
                if (!ServiceConnected) gaps.Add("AIShieldService not running");
                if (!clamReady) gaps.Add("ClamAV DB not downloaded");
                if (def.IsOutdated) gaps.Add("definitions outdated");
                if (!ai.IsModelLoaded) gaps.Add("AI model unavailable");
                HealthSubline = $"Offline scanning works. Gaps: {string.Join(", ", gaps)}.";
            }
            else
            {
                OverallState = ProtectionHealthState.Inactive;
                ShieldState = ShieldVisualState.Gray;
                HealthHeadline = "Your Protection is Limited";
                HealthSubline = "No real-time service or signature database active yet.";
            }
            _tray.UpdateStatus(HealthHeadline);
        }
        finally { _dashboardLock.Release(); }
    }

    // ---- SCANNING ----
    [RelayCommand] public Task StartQuickScanAsync() => RunScanAsync(ScanType.Quick, []);
    [RelayCommand] public Task StartSmartIncrementalScanAsync() => RunScanAsync(ScanType.SmartIncremental, []);
    [RelayCommand] public Task StartFullScanAsync() => RunScanAsync(ScanType.Full, []);
    [RelayCommand] public Task StartDownloadsScanAsync() => RunScanAsync(ScanType.Downloads, []);
    [RelayCommand] public Task StartStartupScanAsync() => RunScanAsync(ScanType.StartupLocations, []);
    [RelayCommand] public Task StartUsbScanAsync() => RunScanAsync(ScanType.UsbDrive, []);
    [RelayCommand] public Task ScanAgainAsync() { ScanState = ScanUiState.Ready; return StartQuickScanAsync(); }
    [RelayCommand] public void ResetScanView() => ScanState = ScanUiState.Ready;
    [RelayCommand] public void OpenReportsFromScan() => CurrentPage = NavPage.Reports;

    [RelayCommand]
    public Task StartCustomScanAsync()
    {
        if (string.IsNullOrWhiteSpace(CustomScanPath)) { ScanStatusLine = "Choose a file or folder first."; return Task.CompletedTask; }
        return RunScanAsync(File.Exists(CustomScanPath) ? ScanType.SingleFile : ScanType.CustomFolder, [CustomScanPath]);
    }

    [RelayCommand]
    public async Task RunDefenderScanAsync()
    {
        CurrentPage = NavPage.Scan;
        ScanState = ScanUiState.Scanning;
        ScanIndeterminate = true;
        ScanStageText = "Microsoft Defender (MpCmdRun.exe)";
        ScanStatusLine = "Running Defender quick scan...";
        ScanReport r = await _defender.RunDefenderScanAsync(ScanType.Quick, null);
        await _scanRepo.SaveReportAsync(r);
        Replace(ScanFindings, r.Findings);
        ScanFilesScanned = r.FilesScanned; ScanFilesSkipped = r.FilesSkipped; ScanThreatsFound = r.ThreatsDetected;
        ScanElapsedText = r.Duration.ToString(@"mm\:ss");
        ScanState = r.ThreatsDetected > 0 ? ScanUiState.CompletedThreats : ScanUiState.CompletedClean;
        await RefreshDashboardAsync();
    }

    [RelayCommand] public void TogglePauseScan() { if (ScanPaused) { _scanner.Resume(); ScanPaused = false; } else { _scanner.Pause(); ScanPaused = true; } }
    [RelayCommand] public void StopScan() { _scanner.Cancel(); ScanStatusLine = "Stopping scan..."; }

    private async Task RunScanAsync(ScanType type, IReadOnlyList<string> paths)
    {
        if (_scanner.IsScanning) return;
        CurrentPage = NavPage.Scan;
        ScanState = ScanUiState.Scanning;
        ShieldState = ShieldVisualState.Blue;
        ScanPaused = false; ScanIndeterminate = true; ScanPercent = 0;
        ScanFilesScanned = 0; ScanCacheHits = 0; ScanFilesPerSecond = 0; ScanFilesSkipped = 0; ScanThreatsFound = 0; ScanFindings.Clear();
        ScanStatusLine = $"Starting {type} scan...";
        try
        {
            ScanReport report = await _scanner.RunScanAsync(new(type, paths, Settings.ScanArchives, Settings.AiAnalysisEnabled));
            Replace(ScanFindings, report.Findings);
            ScanFilesScanned = report.FilesScanned; ScanCacheHits = report.CacheHits; ScanFilesPerSecond = report.FilesPerSecond;
            ScanFilesSkipped = report.FilesSkipped; ScanThreatsFound = report.ThreatsDetected;
            ScanElapsedText = report.Duration.ToString(@"mm\:ss");
            ScanPercent = 100; ScanIndeterminate = false;
            if (report.Status == ScanStatus.Failed)
            {
                ScanState = ScanUiState.Ready;
                ScanStatusLine = $"Scan could not complete: {report.ErrorMessage ?? "engine or file access error"}";
            }
            else if (report.ThreatsDetected > 0)
            {
                ScanState = ScanUiState.CompletedThreats;
                ScanStatusLine = $"{report.ThreatsDetected} threat(s) detected.";
            }
            else
            {
                ScanState = ScanUiState.CompletedClean;
                ScanStatusLine = report.EngineErrors.Count > 0
                    ? $"No threats found, with engine warning(s): {report.EngineErrors[0]}"
                    : "No threats were detected in the scanned locations.";
            }
            if (Settings.NotificationsEnabled)
                _tray.ShowNotification(
                    report.Status == ScanStatus.Failed ? "Scan Error" : "Scan Complete",
                    ScanStatusLine,
                    report.ThreatsDetected > 0 || report.Status == ScanStatus.Failed ? System.Windows.Forms.ToolTipIcon.Warning : System.Windows.Forms.ToolTipIcon.Info,
                    true);
        }
        finally
        {
            await RefreshDashboardAsync();
            await RefreshReportsAsync();
        }
    }

    private void ApplyScanProgress(ScanProgressSnapshot s)
    {
        ScanStageText = s.CurrentStage; ScanCurrentFile = s.CurrentFile;
        ScanFilesScanned = s.ScannedFiles; ScanCacheHits = s.CacheHits; ScanTotalFiles = s.TotalDiscoveredFiles;
        ScanFilesSkipped = s.SkippedFiles; ScanThreatsFound = s.ThreatCount; ScanFilesPerSecond = s.FilesPerSecond;
        ScanIndeterminate = s.IsIndeterminate;
        long processed = s.ScannedFiles + s.CacheHits;
        ScanPercent = !s.IsIndeterminate && s.TotalDiscoveredFiles > 0 ? Math.Round(processed * 100.0 / s.TotalDiscoveredFiles, 1) : 0;
        ScanElapsedText = s.Elapsed.ToString(@"mm\:ss");
        ScanEtaText = s.EstimatedRemaining.HasValue ? s.EstimatedRemaining.Value.ToString(@"mm\:ss") : "Calculating...";
        ScanStatusLine = s.StatusMessage;
    }

    [RelayCommand]
    public async Task QuarantineSelectedFindingAsync()
    {
        if (SelectedFinding is null) return;
        var res = await _quarantine.QuarantineFileAsync(SelectedFinding);
        StatusBanner = res.Message;
        if (res.Succeeded) SelectedFinding.RemediationStatus = "Quarantined";
        await RefreshQuarantineAsync();
        await RefreshDashboardAsync();
    }

    [RelayCommand]
    public async Task ClearScanCacheAsync()
    {
        await _scanCache.ClearAsync();
        StatusBanner = "Local incremental scan cache cleared.";
    }

    // ---- UPDATES ----
    [RelayCommand]
    public async Task CheckDefinitionUpdatesAsync()
    {
        if (IsUpdating) return;
        IsUpdating = true; ShieldState = ShieldVisualState.Blue; UpdateProgressPercent = 5; UpdateDownloadedText = "0 B"; UpdateMessage = "Connecting to official ClamAV mirrors...";
        try
        {
            if (ServiceConnected)
            {
                UpdateMessage = "Updating shared definitions via AIShieldService (ProgramData\\AIShield\\Definitions)...";
                UpdateProgressPercent = 35;
                var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.TriggerDefinitionUpdate });
                if (svcResp.Success && !string.IsNullOrWhiteSpace(svcResp.JsonPayload))
                {
                    var svcRes = System.Text.Json.JsonSerializer.Deserialize<DefinitionUpdateResult>(svcResp.JsonPayload, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
                    if (svcRes is not null)
                    {
                        UpdateMessage = svcRes.Message;
                        UpdateProgressPercent = 100;
                        UpdateDownloadedText = PathGuard.FormatBytes(svcRes.BytesDownloaded);
                        await RefreshDashboardAsync();
                        return;
                    }
                }
            }

            var p = new Progress<(string Msg, double Pct, long Bytes)>(t => Dispatch(() => { UpdateMessage = t.Msg; UpdateProgressPercent = t.Pct; UpdateDownloadedText = PathGuard.FormatBytes(t.Bytes); }));
            var res = await _updater.CheckAndUpdateAsync(p);
            UpdateMessage = res.Message;
            UpdateProgressPercent = res.Succeeded ? 100 : 0;
            UpdateDownloadedText = PathGuard.FormatBytes(res.BytesDownloaded);
            await RefreshDashboardAsync();
        }
        finally { IsUpdating = false; }
    }

    [RelayCommand] public async Task CheckAppUpdatesAsync() => AppUpdateMessage = (await _appUpdater.CheckForAppUpdateAsync()).Message;

    // ---- PROTECTION HUB ----
    public void RefreshAiInfo()
    {
        var st = _ai.GetModelStatus();
        AiModelStatus = st.StatusMessage;
        AiModelVersion = st.ModelVersion;
    }

    [RelayCommand] public void ReloadAiModel() { _ai.ReloadModel(); RefreshAiInfo(); _ = RefreshDashboardAsync(); }

    [RelayCommand]
    public async Task AnalyzeFileAiAsync()
    {
        if (!File.Exists(AiTargetPath)) { StatusBanner = "Choose an existing file."; return; }
        LastAiResult = await _ai.AnalyzeFileAsync(AiTargetPath);
        StatusBanner = $"AI Analysis: {LastAiResult.Verdict} ({LastAiResult.RiskScore:0.00})";
    }

    [RelayCommand]
    public async Task AskAssistantAsync()
    {
        if (string.IsNullOrWhiteSpace(AssistantQuestion)) return;
        var resp = await _assistant.AskAsync(new(AssistantQuestion));
        AssistantAnswer = resp.Answer; AssistantSource = resp.SourceEngine; AssistantQuestion = "";
    }

    [RelayCommand] public async Task RunSfcVerifyAsync() => await RunRecoveryAsync(RecoveryOperationKind.SfcVerifyOnly);
    [RelayCommand] public async Task RunSfcRepairAsync() => await RunRecoveryAsync(RecoveryOperationKind.SfcScanNow);
    [RelayCommand] public async Task RunDismCheckAsync() => await RunRecoveryAsync(RecoveryOperationKind.DismCheckHealth);
    [RelayCommand] public async Task RunDismRestoreAsync() => await RunRecoveryAsync(RecoveryOperationKind.DismRestoreHealth);

    private async Task RunRecoveryAsync(RecoveryOperationKind kind)
    {
        IsRecoveryRunning = true;
        try
        {
            var p = new Progress<string>(msg => Dispatch(() => RecoveryOutput = msg));
            var res = await _recovery.RunOperationAsync(kind, p);
            RecoveryOutput = $"{res.Summary}\n\n{res.OutputExcerpt}".Trim();
            await RefreshDashboardAsync();
        }
        finally { IsRecoveryRunning = false; }
    }

    [RelayCommand]
    public async Task CheckUrlAsync()
    {
        if (string.IsNullOrWhiteSpace(UrlToCheck)) return;
        LastUrlResult = await _web.CheckUrlAsync(UrlToCheck);
    }

    [RelayCommand]
    public async Task RefreshFirewallAsync()
    {
        var snap = await _firewall.GetStatusAsync();
        FirewallStatusText = snap.Details;
        Replace(FirewallProfiles, snap.Profiles);
        Replace(FirewallRules, snap.Rules);
        Replace(ManagedFirewallRules, await _firewall.GetManagedRulesAsync());
    }

    [RelayCommand]
    public async Task EnableFirewallAsync()
    {
        StatusBanner = (await _firewall.EnableFirewallAsync()).Message;
        await RefreshFirewallAsync(); await RefreshDashboardAsync();
    }

    [RelayCommand]
    public async Task AddFirewallBlockRuleAsync()
    {
        if (System.Windows.MessageBox.Show($"Block outbound connections for '{NewFwRuleProgram}'?", "Confirm Firewall Rule", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        StatusBanner = (await _firewall.AddBlockProgramRuleAsync(NewFwRuleName, NewFwRuleProgram)).Message;
        NewFwRuleName = ""; NewFwRuleProgram = "";
        await RefreshFirewallAsync();
    }

    [RelayCommand]
    public async Task RemoveManagedFirewallRuleAsync()
    {
        if (SelectedManagedRule is null) return;
        StatusBanner = (await _firewall.RemoveManagedRuleAsync(SelectedManagedRule.Id)).Message;
        await RefreshFirewallAsync();
    }

    [RelayCommand]
    public async Task RestoreAllManagedFirewallRulesAsync()
    {
        if (System.Windows.MessageBox.Show("Remove all AI Shield-managed firewall rules? System/enterprise rules are untouched.", "Restore Firewall Rules", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        StatusBanner = (await _firewall.RestoreAllManagedRulesAsync()).Message;
        await RefreshFirewallAsync();
    }

    [RelayCommand]
    public async Task AddExclusionAsync()
    {
        if (string.IsNullOrWhiteSpace(NewExclusionPath)) return;
        Settings.ScanExclusions.Add(NewExclusionPath.Trim()); NewExclusionPath = "";
        await _settingsStore.SaveAsync(Settings); SyncSettingLists();
        await _ipc.SendAsync(new() { Command = IpcCommandType.ReloadSettings });
    }

    [RelayCommand]
    public async Task AddMonitoredFolderAsync()
    {
        if (!Directory.Exists(NewMonitorFolder)) return;
        Settings.RealTimeMonitoredFolders.Add(NewMonitorFolder.Trim()); NewMonitorFolder = "";
        await _settingsStore.SaveAsync(Settings); SyncSettingLists();
        await _ipc.SendAsync(new() { Command = IpcCommandType.ReloadSettings });
    }

    // ---- QUARANTINE ----
    [RelayCommand]
    public async Task RefreshQuarantineAsync()
    {
        _allQuarantine = (await _quarantine.GetEntriesAsync()).ToList();
        ApplyQuarantineFilter();
    }

    [RelayCommand]
    public void ApplyQuarantineFilter()
    {
        IEnumerable<QuarantineEntry> q = _allQuarantine;
        if (QuarantineFilter != "All" && Enum.TryParse<QuarantineStatus>(QuarantineFilter, out var st)) q = q.Where(x => x.Status == st);
        if (!string.IsNullOrWhiteSpace(QuarantineSearch)) q = q.Where(x => x.FileName.Contains(QuarantineSearch, StringComparison.OrdinalIgnoreCase) || x.ThreatName.Contains(QuarantineSearch, StringComparison.OrdinalIgnoreCase));
        Replace(QuarantineItems, q);
    }

    [RelayCommand]
    public async Task RescanQuarantineAsync()
    {
        if (SelectedQuarantine is null) return;
        var res = await _quarantine.RescanEntryAsync(SelectedQuarantine.Id, _scanner.ScanSingleFileInternalAsync);
        QuarantineMessage = res is null ? "Rescan unavailable." : $"Rescan verdict: {res.Verdict} ({res.ThreatName}).";
    }

    [RelayCommand]
    public async Task RestoreQuarantineAsync()
    {
        if (SelectedQuarantine is null) return;
        if (System.Windows.MessageBox.Show($"Restore '{SelectedQuarantine.FileName}' to '{SelectedQuarantine.OriginalPath}'? It will be rescanned first.", "Confirm Restore", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        QuarantineMessage = (await _quarantine.RestoreAsync(SelectedQuarantine.Id, true, false, _scanner.ScanSingleFileInternalAsync)).Message;
        await RefreshQuarantineAsync(); await RefreshDashboardAsync();
    }

    [RelayCommand]
    public async Task DeleteQuarantineAsync()
    {
        if (SelectedQuarantine is null) return;
        if (System.Windows.MessageBox.Show($"Permanently delete '{SelectedQuarantine.FileName}'?", "Confirm Permanent Delete", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        QuarantineMessage = (await _quarantine.PermanentlyDeleteAsync(SelectedQuarantine.Id)).Message;
        await RefreshQuarantineAsync(); await RefreshDashboardAsync();
    }

    // ---- TOOLS: CLEANER & OPTIMIZER ----
    private void LoadCleanerDefaults() { if (CleanerCategories.Count == 0) Replace(CleanerCategories, WindowsCleanerService.CreateDefaultCategories()); }

    [RelayCommand]
    public async Task AnalyzeCleanerAsync()
    {
        if (!await _cleanerLock.WaitAsync(0)) return;
        try
        {
            var cats = CleanerCategories.Where(c => c.IsSelected).Select(c => c.Kind).ToArray();
            CleanerMessage = "Analyzing disposable files safely...";
            _lastAnalysis = await _cleaner.AnalyzeAsync(cats);
            Replace(CleanerCategories, _lastAnalysis.Categories);
            CleanerReclaimableBytes = _lastAnalysis.TotalReclaimableBytes;
            CleanerMessage = $"Found {PathGuard.FormatBytes(CleanerReclaimableBytes)} across {_lastAnalysis.TotalFileCount} item(s).";
            Replace(CleanerHistory, await _cleaner.GetHistoryAsync());
        }
        finally { _cleanerLock.Release(); }
    }

    [RelayCommand]
    public async Task CleanSelectedAsync()
    {
        if (_lastAnalysis is null) { CleanerMessage = "Run Analyze PC first."; return; }
        if (!await _cleanerLock.WaitAsync(0)) return;
        try
        {
            var sel = CleanerCategories.Where(c => c.IsSelected).Select(c => c.Kind).ToArray();
            bool binOk = sel.Contains(CleanerCategoryKind.RecycleBin) && System.Windows.MessageBox.Show("Permanently empty Windows Recycle Bin?", "Confirm Recycle Bin", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;
            CleanerMessage = "Cleaning selected disposable files...";
            var res = await _cleaner.CleanAsync(_lastAnalysis, sel, binOk);
            CleanerMessage = $"Reclaimed {PathGuard.FormatBytes(res.BytesReclaimed)} ({res.FilesDeleted} deleted, {res.FilesSkipped} skipped, {res.Duration.TotalSeconds:0.1}s).";
            _lastAnalysis = null;
        }
        finally { _cleanerLock.Release(); }
        await AnalyzeCleanerAsync();
    }

    [RelayCommand]
    public async Task QuickCleanAsync()
    {
        CleanerCategoryKind[] safeQuick = [CleanerCategoryKind.UserTemp, CleanerCategoryKind.ThumbnailCache, CleanerCategoryKind.CrashReports, CleanerCategoryKind.AppCache];
        CleanerMessage = "Running safe Quick Clean...";
        var analysis = await _cleaner.AnalyzeAsync(safeQuick);
        var res = await _cleaner.CleanAsync(analysis, safeQuick, recycleBinConfirmed: false, initiatedBy: "Quick Clean");
        CleanerMessage = $"Quick Clean reclaimed {PathGuard.FormatBytes(res.BytesReclaimed)} ({res.FilesDeleted} deleted, {res.FilesSkipped} skipped, {res.Duration.TotalSeconds:0.1}s). Personal files untouched.";
        Replace(CleanerHistory, await _cleaner.GetHistoryAsync());
    }

    [RelayCommand]
    public async Task RefreshAdBlockAsync()
    {
        AdBlockDashboardSnapshot? snap = null;
        IReadOnlyList<AdBlockEventRecord>? events = null;
        var polResp = await _ipc.SendAsync(new() { Command = IpcCommandType.GetAdBlockPolicy });
        var jsonOpts = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        if (polResp.Success && !string.IsNullOrWhiteSpace(polResp.JsonPayload))
        {
            var svcPol = System.Text.Json.JsonSerializer.Deserialize<AdBlockPolicy>(polResp.JsonPayload, jsonOpts);
            if (svcPol is not null) AdBlockPolicy = svcPol;
            var stResp = await _ipc.SendAsync(new() { Command = IpcCommandType.GetAdBlockStatus });
            if (stResp.Success && !string.IsNullOrWhiteSpace(stResp.JsonPayload))
                snap = System.Text.Json.JsonSerializer.Deserialize<AdBlockDashboardSnapshot>(stResp.JsonPayload, jsonOpts);
            var evResp = await _ipc.SendAsync(new() { Command = IpcCommandType.GetAdBlockEvents, IntValue = 50 });
            if (evResp.Success && !string.IsNullOrWhiteSpace(evResp.JsonPayload))
                events = System.Text.Json.JsonSerializer.Deserialize<List<AdBlockEventRecord>>(evResp.JsonPayload, jsonOpts);
        }
        else
        {
            AdBlockPolicy = await _adBlocker.GetPolicyAsync();
        }
        snap ??= await _adBlocker.GetDashboardSnapshotAsync();
        events ??= await _adBlocker.GetRecentEventsAsync(50);

        AdsBlockedCount = snap.AdsBlockedCount; TrackersBlockedCount = snap.TrackersBlockedCount; MaliciousBlockedCount = snap.MaliciousBlockedCount;
        AdBlockTotalDomains = snap.TotalRuleDomains; AdBlockFilterVersionText = snap.FilterVersion;
        AdBlockModeText = snap.SystemWideActive ? $"ON ({snap.FilteringMode})" : "OFF";
        AdBlockNetworkNotice = snap.DnsCompatibilityStatus;
        AdBlockSummaryText = $"Engine: {snap.FilteringMode} • Unique blocked domains: {snap.UniqueBlockedDomainsCount} • Upstreams: {snap.UpstreamDnsSummary} • {snap.FilterVersion}";
        Replace(BrowserStatuses, snap.Browsers);
        Replace(AdBlockFilterLists, snap.FilterLists);
        Replace(AdBlockEvents, events);
        _tray.UpdateToggles(snap.SystemWideActive, WaterSettings.Enabled, WaterSettings.IsPaused);
    }

    [RelayCommand]
    public async Task SaveAdBlockPolicyAsync()
    {
        var jsonOpts = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.SaveAdBlockPolicy, JsonPayload = System.Text.Json.JsonSerializer.Serialize(AdBlockPolicy, jsonOpts) });
        if (svcResp.Success) StatusBanner = svcResp.Message;
        else StatusBanner = (await _adBlocker.SavePolicyAsync(AdBlockPolicy)).Message;
        await RefreshAdBlockAsync();
    }

    [RelayCommand]
    public async Task UpdateAdBlockFiltersAsync()
    {
        AdBlockSummaryText = "Updating verified open-source filter lists...";
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.UpdateAdBlockFilters });
        StatusBanner = svcResp.Success ? svcResp.Message : (await _adBlocker.UpdateFilterListsAsync()).Message;
        await RefreshAdBlockAsync();
    }

    [RelayCommand]
    public async Task EnableSystemAdBlockAsync()
    {
        AdBlockSummaryText = "Starting extension-free local DNS filter via AIShieldService...";
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.SetAdBlockerEnabled, BoolValue = true });
        if (svcResp.Success) StatusBanner = svcResp.Message;
        else
        {
            var local = await _adBlocker.SetSystemWideEnabledAsync(true);
            StatusBanner = $"{local.Message}";
        }
        await RefreshAdBlockAsync();
    }

    [RelayCommand]
    public async Task DisableSystemAdBlockAsync()
    {
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.SetAdBlockerEnabled, BoolValue = false });
        StatusBanner = svcResp.Success ? svcResp.Message : (await _adBlocker.SetSystemWideEnabledAsync(false)).Message;
        await RefreshAdBlockAsync();
    }

    [RelayCommand]
    public async Task TestAdBlockerAsync()
    {
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.TestAdBlocker });
        if (!string.IsNullOrWhiteSpace(svcResp.Message)) StatusBanner = svcResp.Message;
        else StatusBanner = (await _adBlocker.TestAdBlockerAsync()).Message;
        AdBlockSummaryText = StatusBanner;
    }

    [RelayCommand]
    public async Task RestoreNetworkConfigAsync()
    {
        var svcResp = await _ipc.SendAsync(new() { Command = IpcCommandType.RestoreAdBlockNetwork });
        StatusBanner = svcResp.Success ? svcResp.Message : (await _adBlocker.RestoreOriginalNetworkConfigAsync()).Message;
        await RefreshAdBlockAsync();
    }

    public async Task ToggleAdBlockerFromTrayAsync()
    {
        if (AdBlockPolicy.SystemWideBlockingEnabled) await DisableSystemAdBlockAsync();
        else await EnableSystemAdBlockAsync();
    }

    [RelayCommand]
    public void OpenBrowserExtensionFolder()
    {
        string extDir = Path.Combine(AIShieldPaths.AppInstallDirectory, "browser-extension");
        if (Directory.Exists(extDir))
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"\"{extDir}\"") { UseShellExecute = true });
            StatusBanner = "Opened browser-extension folder. In Edge/Chrome/Brave enable Developer Mode -> Load unpacked.";
        }
        else StatusBanner = $"Extension folder not found at {extDir}.";
    }

    [RelayCommand]
    public async Task AddAdBlockDomainAsync()
    {
        string d = NewAdDomainInput.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(d)) return;
        if (!AdBlockPolicy.CustomBlockedDomains.Contains(d, StringComparer.OrdinalIgnoreCase)) AdBlockPolicy.CustomBlockedDomains.Add(d);
        NewAdDomainInput = "";
        await SaveAdBlockPolicyAsync();
    }

    [RelayCommand]
    public async Task AddAdAllowDomainAsync()
    {
        string d = NewAdDomainInput.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(d)) return;
        if (!AdBlockPolicy.AllowedDomains.Contains(d, StringComparer.OrdinalIgnoreCase)) AdBlockPolicy.AllowedDomains.Add(d);
        NewAdDomainInput = "";
        await SaveAdBlockPolicyAsync();
    }

    [RelayCommand]
    public async Task AnalyzeStorageAsync()
    {
        if (string.IsNullOrWhiteSpace(StorageTargetPath) || !Directory.Exists(StorageTargetPath)) { StorageSummaryText = "Enter an existing drive or folder path."; return; }
        StorageSummaryText = "Analyzing storage & SHA-256 duplicate candidates...";
        var rep = await _storageAnalyzer.AnalyzeDriveAsync(StorageTargetPath, findDuplicates: true);
        StorageSummaryText = rep.Summary;
        Replace(LargeFilesList, rep.LargeFiles);
        Replace(DuplicateGroupsList, rep.Duplicates);
    }

    [RelayCommand]
    public async Task OptimizeDriveAwareAsync()
    {
        string drive = Path.GetPathRoot(StorageTargetPath) ?? "C:\\";
        if (System.Windows.MessageBox.Show($"Optimize drive {drive} using SSD/HDD-aware Windows Optimize-Volume (ReTrim for SSDs, Defrag only for HDDs)?", "Confirm Drive Optimization", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var r = await _storageAnalyzer.OptimizeDriveAwareAsync(drive);
        StorageSummaryText = r.Message;
        StatusBanner = r.Message;
    }

    [RelayCommand]
    public async Task ApplyPerformanceModesAsync()
    {
        await _settingsStore.SaveAsync(Settings);
        await _ipc.SendAsync(new() { Command = IpcCommandType.SetGamingMode, BoolValue = Settings.GamingModeEnabled });
        await _ipc.SendAsync(new() { Command = IpcCommandType.SetBatterySaverMode, BoolValue = Settings.BatterySaverModeEnabled });
        OptimizerMessage = $"Saved modes — Gaming: {(Settings.GamingModeEnabled ? "ON" : "OFF")}, Battery Saver: {(Settings.BatterySaverModeEnabled ? "ON" : "OFF")}.";
    }

    [RelayCommand]
    public async Task RefreshToolsAsync()
    {
        if (!await _toolsLock.WaitAsync(0)) return;
        try
        {
            var snapTask = _opt.CaptureResourcesAsync();
            var startupTask = _opt.GetStartupItemsAsync();
            var undoTask = _opt.GetStartupChangeHistoryAsync();
            var plansTask = _opt.GetPowerPlansAsync();
            await Task.WhenAll(snapTask, startupTask, undoTask, plansTask);

            var snap = snapTask.Result;
            CpuPercent = snap.CpuUsagePercent; MemoryPercent = snap.MemoryUsedPercent;
            BatteryText = snap.HasBattery ? $"{snap.BatteryPercent}% ({(snap.IsOnAcPower ? "AC" : "Battery")})" : "AC Power";
            Replace(StorageVolumes, snap.Volumes); Replace(TopProcesses, snap.TopProcesses);
            Replace(StartupItems, startupTask.Result);
            Replace(StartupUndoItems, undoTask.Result);
            var plans = plansTask.Result; Replace(PowerPlans, plans); SelectedPowerPlan = plans.FirstOrDefault(p => p.IsActive);
            Replace(Recommendations, _opt.BuildRecommendations(snap, CleanerReclaimableBytes));
        }
        finally { _toolsLock.Release(); }
    }

    [RelayCommand]
    public async Task ToggleStartupItemAsync()
    {
        if (SelectedStartup is null) return;
        bool enable = !SelectedStartup.IsEnabled;
        if (!enable && System.Windows.MessageBox.Show($"Disable startup item '{SelectedStartup.Name}'? (Reversible via Undo)", "Confirm", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        OptimizerMessage = (await _opt.SetStartupEnabledAsync(SelectedStartup, enable)).Message;
        await RefreshToolsAsync();
    }

    [RelayCommand] public async Task UndoStartupAsync() { if (SelectedStartupUndo is null) return; OptimizerMessage = (await _opt.UndoStartupChangeAsync(SelectedStartupUndo.Id)).Message; await RefreshToolsAsync(); }
    [RelayCommand] public async Task ApplyPowerPlanAsync() { if (SelectedPowerPlan is null) return; OptimizerMessage = (await _opt.SetActivePowerPlanAsync(SelectedPowerPlan.Guid)).Message; await RefreshToolsAsync(); }

    // ---- SCHEDULES ----
    [RelayCommand] public async Task RefreshSchedulesAsync() => Replace(Schedules, await _schedRepo.GetAllAsync());

    [RelayCommand]
    public async Task AddScheduleAsync()
    {
        ScheduledTaskItem t = new() { Name = NewSchedName, TaskKind = NewSchedKind, Frequency = NewSchedFreq, CustomIntervalMinutes = Math.Clamp(NewSchedCustomMin, 15, 525600), RunOnlyOnAcPower = NewSchedAcOnly, SkipWhenBatteryLow = NewSchedSkipLowBat, PauseDuringHeavyLoadOrGaming = NewSchedPauseGame, IsEnabled = true };
        t.NextRunUtc = ScheduleCalculator.CalculateNextRunUtc(t, DateTimeOffset.UtcNow);
        await _schedRepo.UpsertAsync(t); await RefreshSchedulesAsync(); await RefreshDashboardAsync();
    }

    [RelayCommand] public async Task ToggleScheduleAsync() { if (SelectedSchedule is null) return; SelectedSchedule.IsEnabled = !SelectedSchedule.IsEnabled; SelectedSchedule.NextRunUtc = ScheduleCalculator.CalculateNextRunUtc(SelectedSchedule, DateTimeOffset.UtcNow); await _schedRepo.UpsertAsync(SelectedSchedule); await RefreshSchedulesAsync(); }
    [RelayCommand] public async Task DeleteScheduleAsync() { if (SelectedSchedule is null) return; await _schedRepo.DeleteAsync(SelectedSchedule.Id); await RefreshSchedulesAsync(); }

    // ---- REPORTS & PRIVACY & SETTINGS ----
    [RelayCommand]
    public async Task RefreshReportsAsync()
    {
        _allActivities = (await _activityRepo.GetRecentAsync(500)).ToList();
        Replace(ScanHistory, await _scanRepo.GetRecentReportsAsync(100));
        ApplyReportFilter();
    }

    [RelayCommand]
    public void ApplyReportFilter()
    {
        IEnumerable<ActivityLogEntry> q = _allActivities;
        if (ReportSeverityFilter != "All" && Enum.TryParse<ActivitySeverity>(ReportSeverityFilter, out var sv)) q = q.Where(x => x.Severity == sv);
        if (!string.IsNullOrWhiteSpace(ReportSearch)) q = q.Where(x => x.Title.Contains(ReportSearch, StringComparison.OrdinalIgnoreCase) || x.Details.Contains(ReportSearch, StringComparison.OrdinalIgnoreCase));
        Replace(FilteredReports, q);
    }

    [RelayCommand]
    public void ExportReportsCsv()
    {
        Microsoft.Win32.SaveFileDialog dlg = new() { Filter = "CSV File (*.csv)|*.csv", FileName = $"AIShield-Report-{DateTime.Now:yyyyMMdd}.csv" };
        if (dlg.ShowDialog() == true) ReportMessage = $"Exported CSV: {_exporter.ExportActivityCsv(dlg.FileName, FilteredReports)}";
    }

    [RelayCommand]
    public void ExportReportsPdf()
    {
        Microsoft.Win32.SaveFileDialog dlg = new() { Filter = "PDF Document (*.pdf)|*.pdf", FileName = $"AIShield-Report-{DateTime.Now:yyyyMMdd}.pdf" };
        if (dlg.ShowDialog() == true) ReportMessage = $"Exported PDF: {_exporter.ExportSecurityPdf(dlg.FileName, new(TotalScansCount, TotalThreatsCount, QuarantinedCount, RepairedFilesCount), ScanHistory.ToList(), FilteredReports.ToList())}";
    }

    [RelayCommand]
    public async Task ExportPersonalDataAsync()
    {
        Microsoft.Win32.SaveFileDialog dlg = new() { Filter = "JSON File (*.json)|*.json", FileName = $"AIShield-PersonalData-{DateTime.Now:yyyyMMdd}.json" };
        if (dlg.ShowDialog() == true) PrivacyMessage = $"Exported: {await _privacy.ExportPersonalDataJsonAsync(dlg.FileName)}";
    }

    [RelayCommand]
    public async Task ClearAppHistoryAsync()
    {
        if (System.Windows.MessageBox.Show("Clear scan, cleaner, and activity logs? (Quarantine vault is preserved.)", "Confirm Clear History", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        await _privacy.ClearHistoryAsync();
        PrivacyMessage = "Application history cleared.";
        await RefreshDashboardAsync(); await RefreshReportsAsync();
    }

    [RelayCommand]
    public async Task SaveSettingsAsync()
    {
        var errs = Settings.Validate();
        if (errs.Count > 0) { SettingsMessage = $"Validation error: {string.Join(" ", errs)}"; return; }
        await _settingsStore.SaveAsync(Settings);
        ThemeManager.ApplyTheme(Settings.Theme);
        var svcRes = await _ipc.SendAsync(new()
        {
            Command = IpcCommandType.SaveSettings,
            JsonPayload = System.Text.Json.JsonSerializer.Serialize(Settings, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))
        });
        SettingsMessage = svcRes.Success
            ? "Settings saved to user.db and synced to AIShieldService (security.db)."
            : "Local settings saved to user.db (standalone UI mode — zero external APIs).";
        OnPropertyChanged(nameof(ReducedMotionLabel));
        await RefreshDashboardAsync();
    }

    [RelayCommand]
    public async Task RestoreDefaultsAsync()
    {
        Settings = await _settingsStore.ResetDefaultsAsync();
        ThemeManager.ApplyTheme(Settings.Theme);
        SyncSettingLists();
        SettingsMessage = "Restored secure default settings.";
    }

    [RelayCommand]
    public void ShowHelp()
    {
        System.Windows.MessageBox.Show(
            $"{AIShieldPaths.ProductName} v{AIShieldPaths.CurrentVersion}\n{AIShieldPaths.Tagline}\n" +
            $"Developed by {AIShieldPaths.DeveloperBrand} • Made in India • Made For India\n\n" +
            $"• License: {LicenseSummaryText}\n" +
            $"• WhatsApp Support: {AIShieldPaths.WhatsAppSupportDisplay}\n" +
            "• All malware scanning, real-time monitoring, ad blocking, local AI, cleaning, and water reminders run locally.\n" +
            "• AI Shield coexists with Microsoft Defender and never disables Windows security protections.\n" +
            "• No antivirus guarantees detection of every threat.",
            "AI Shield Help", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    // ---- COMPULSORY LICENSE ACTIVATION & WHATSAPP SUPPORT ----
    private void ApplyLicenseState(LicenseActionResult res)
    {
        LicenseStatusMessage = res.Message;
        if (res.Ok && res.Record is not null)
        {
            StopLicenseApprovalPoller();
            IsLicenseRequired = false;
            bool isLife = string.Equals(res.Record.PlanType, "lifetime", StringComparison.OrdinalIgnoreCase);
            string exp = isLife ? "Lifetime" : (res.Record.ExpiresAtUtc.HasValue ? $"Valid until {res.Record.ExpiresAtUtc.Value:yyyy-MM-dd}" : "Active");
            LicenseBadgeTitle = isLife ? "Lifetime License" : "License Active";
            LicenseBadgeSubtitle = $"{res.Record.CustomerName} • {exp}";
            LicenseSummaryText = $"{res.Record.CustomerName} • {exp} ({(res.Status == LicenseStatusKind.OfflineCachedValid ? "Offline Verified" : "Online Verified")})";
            LicenseKeyInput = res.Record.LicenseKey;
        }
        else
        {
            IsLicenseRequired = true;
            LicenseBadgeTitle = res.Status == LicenseStatusKind.PendingApproval ? "Pending Approval" : "Activation Required";
            LicenseBadgeSubtitle = res.Code;
            LicenseSummaryText = $"{res.Code}: {res.Message}";
            if (res.Status == LicenseStatusKind.PendingApproval) StartLicenseApprovalPoller();
            else StopLicenseApprovalPoller();
        }
    }

    private void StartLicenseApprovalPoller()
    {
        if (_licensePollTimer is not null || _license is null) return;
        Dispatch(() =>
        {
            _licensePollTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
            _licensePollTimer.Tick += async (_, _) =>
            {
                if (!IsLicenseRequired || IsLicenseBusy) { StopLicenseApprovalPoller(); return; }
                var res = await _license.CheckApprovalStatusAsync(LicenseKeyInput);
                if (res.Ok || res.Status != LicenseStatusKind.PendingApproval) ApplyLicenseState(res);
            };
            _licensePollTimer.Start();
        });
    }

    private void StopLicenseApprovalPoller()
    {
        if (_licensePollTimer is null) return;
        Dispatch(() =>
        {
            _licensePollTimer?.Stop();
            _licensePollTimer = null;
        });
    }

    [RelayCommand]
    public async Task ActivateLicenseAsync()
    {
        if (_license is null) return;
        IsLicenseBusy = true;
        LicenseStatusMessage = "Submitting activation request...";
        try
        {
            var res = await _license.ActivateAsync(LicenseKeyInput);
            ApplyLicenseState(res);
            if (res.Ok)
            {
                StatusBanner = "License activated successfully.";
                await RefreshDashboardAsync();
            }
        }
        finally { IsLicenseBusy = false; }
    }

    [RelayCommand]
    public async Task VerifyLicenseNowAsync()
    {
        if (_license is null) return;
        IsLicenseBusy = true;
        LicenseStatusMessage = "Checking approval & license status...";
        try
        {
            var res = await _license.CheckApprovalStatusAsync(LicenseKeyInput);
            ApplyLicenseState(res);
            if (res.Ok)
            {
                StatusBanner = "License approved and active.";
                await RefreshDashboardAsync();
            }
        }
        finally { IsLicenseBusy = false; }
    }

    [RelayCommand]
    public async Task SubmitTransferRequestAsync()
    {
        if (_license is null) return;
        IsLicenseBusy = true;
        LicenseStatusMessage = "Submitting PC transfer request...";
        try
        {
            var res = await _license.RequestTransferAsync(LicenseKeyInput, LicenseTransferReason);
            LicenseStatusMessage = res.Message;
        }
        finally { IsLicenseBusy = false; }
    }

    [RelayCommand]
    public void CopyDeviceId()
    {
        try
        {
            System.Windows.Clipboard.SetText(LicenseDeviceId);
            LicenseStatusMessage = "Device ID copied to clipboard.";
        }
        catch { LicenseStatusMessage = "Could not copy Device ID automatically."; }
    }

    [RelayCommand]
    public void OpenWhatsAppSupport()
    {
        try
        {
            string msg = Uri.EscapeDataString($"Hello AI Shield Support, I need assistance with license activation. Device ID: {LicenseDeviceId}");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = $"{AIShieldPaths.WhatsAppSupportUrl}?text={msg}",
                UseShellExecute = true
            });
        }
        catch (Exception ex) { LicenseStatusMessage = $"Open WhatsApp manually at {AIShieldPaths.WhatsAppSupportDisplay} ({ex.Message})"; }
    }

    [RelayCommand]
    public async Task RunPcHealthCheckupAsync()
    {
        ToolsTabIndex = 0;
        CurrentPage = NavPage.Tools;
        HealthSummaryText = "Running live Windows diagnostics...";
        var rep = await _healthCheck.RunCheckupAsync(ServiceConnected);
        Replace(HealthCheckItems, rep.Items);
        HealthScoreText = $"{rep.ScorePercent}%";
        HealthSummaryText = rep.Summary;
        HealthFormulaText = rep.ScoreFormula;
    }

    [RelayCommand]
    public async Task FixSelectedHealthIssuesAsync()
    {
        var selected = HealthCheckItems.Where(i => i.IsSelectedForFix && i.CanAutoFix).ToList();
        if (selected.Count == 0) { StatusBanner = "Select at least one auto-fixable health issue first."; return; }
        List<string> results = [];
        foreach (var item in selected)
        {
            if (item.Id == "defs") { await CheckDefinitionUpdatesAsync(); results.Add("Virus definitions checked."); }
            else if (item.Id == "fw") { var r = await _firewall.EnableFirewallAsync(); results.Add(r.Message); }
            else if (item.Id == "junk") { ToolsTabIndex = 1; await AnalyzeCleanerAsync(); results.Add("Opened PC Junk Cleaner preview."); }
            else if (item.Id == "rt") { Settings.RealTimeProtectionEnabled = true; await SaveSettingsAsync(); results.Add("Real-time enabled."); }
        }
        StatusBanner = string.Join(" • ", results);
        await RunPcHealthCheckupAsync();
    }

    [RelayCommand]
    public async Task RefreshAdvancedSecurityAsync()
    {
        var expTask = _advanced.GetExploitProtectionStatusAsync();
        var ranTask = _advanced.GetRansomwareProtectionStatusAsync();
        var offTask = _advanced.CheckOfflineScanReadinessAsync();
        await Task.WhenAll(expTask, ranTask, offTask);
        var exp = expTask.Result;
        ExploitStatusText = exp.Summary; ExploitDepText = exp.DepPolicy; ExploitAslrText = exp.AslrBottomUp; ExploitSehopText = exp.SehopPolicy; ExploitCfgText = exp.CfgPolicy;
        RansomwareStatusText = ranTask.Result.Summary;
        OfflineScanStatusText = offTask.Result.Summary;
    }

    [RelayCommand]
    public async Task EnableCfaAsync() { var r = await _advanced.SetControlledFolderAccessModeAsync("Enabled"); StatusBanner = r.Message; RansomwareStatusText = r.Message; await RefreshAdvancedSecurityAsync(); }

    [RelayCommand]
    public async Task AuditCfaAsync() { var r = await _advanced.SetControlledFolderAccessModeAsync("AuditMode"); StatusBanner = r.Message; RansomwareStatusText = r.Message; await RefreshAdvancedSecurityAsync(); }

    [RelayCommand]
    public async Task AddCfaFolderAsync() { var r = await _advanced.AddProtectedFolderAsync(NewCfaFolderPath); StatusBanner = r.Message; if (r.Success) NewCfaFolderPath = ""; await RefreshAdvancedSecurityAsync(); }

    [RelayCommand]
    public async Task AddCfaAppAsync() { var r = await _advanced.AddAllowedAppAsync(NewCfaAppPath); StatusBanner = r.Message; if (r.Success) NewCfaAppPath = ""; }

    [RelayCommand]
    public async Task ApplyExploitMitigationAsync() { var r = await _advanced.ApplyExploitMitigationAsync(ExploitTargetExe); StatusBanner = r.Message; ExploitStatusText = r.Message; if (r.Success) ExploitTargetExe = ""; }

    [RelayCommand]
    public async Task RunOfflineBootScanAsync()
    {
        var ready = await _advanced.CheckOfflineScanReadinessAsync();
        OfflineScanStatusText = ready.Summary;
        if (!ready.DefenderAvailable) { StatusBanner = ready.Summary; return; }
        if (System.Windows.MessageBox.Show($"{ready.Summary}\n\nProceed and restart Windows for Microsoft Defender Offline Scan?", "Confirm Restart", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var res = await _advanced.TriggerDefenderOfflineScanAsync(true);
        StatusBanner = res.Message;
        OfflineScanStatusText = res.Message;
    }

    [RelayCommand]
    public async Task UpdateDefenderSignaturesAsync()
    {
        AppUpdateMessage = "Triggering Microsoft Defender signature update...";
        var res = await _advanced.TriggerDefenderSignatureUpdateAsync();
        AppUpdateMessage = res.Message;
        await RefreshDashboardAsync();
    }

    [RelayCommand]
    public async Task RefreshPrivacyChecksAsync() => Replace(PrivacyChecks, await _advanced.CheckWindowsPrivacyAsync());

    [RelayCommand]
    public async Task RefreshParentalAsync()
    {
        var polTask = _parental.GetPolicyAsync();
        var accTask = _parental.GetLocalWindowsAccountsAsync();
        await Task.WhenAll(polTask, accTask);
        ParentalPolicy = polTask.Result;
        ParentalPinStatusText = ParentalPolicy.HasPinConfigured ? "PIN Configured (PBKDF2-SHA256)" : "PIN Not Set";
        FamilyCardStatus = !ParentalPolicy.Enabled ? "Off" : (ServiceConnected && ParentalPolicy.SelectedChildAccounts.Count > 0 ? "Enforcing (Service)" : "Policy Saved (Limited)");
        Replace(LocalWindowsAccounts, accTask.Result);
        Replace(ParentalBlockedDomains, ParentalPolicy.BlockedDomains);
        Replace(ParentalRestrictedApps, ParentalPolicy.RestrictedApplications);
    }

    [RelayCommand]
    public void AddBlockedDomain()
    {
        string d = NewBlockedDomain.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(d)) return;
        if (!ParentalPolicy.BlockedDomains.Contains(d, StringComparer.OrdinalIgnoreCase)) ParentalPolicy.BlockedDomains.Add(d);
        Replace(ParentalBlockedDomains, ParentalPolicy.BlockedDomains);
        NewBlockedDomain = "";
    }

    [RelayCommand]
    public void AddRestrictedApp()
    {
        string a = NewRestrictedApp.Trim();
        if (string.IsNullOrWhiteSpace(a)) return;
        if (!ParentalPolicy.RestrictedApplications.Contains(a, StringComparer.OrdinalIgnoreCase)) ParentalPolicy.RestrictedApplications.Add(a);
        Replace(ParentalRestrictedApps, ParentalPolicy.RestrictedApplications);
        NewRestrictedApp = "";
    }

    public async Task SetOrVerifyParentalPinAsync(string pin)
    {
        if (!ParentalPolicy.HasPinConfigured)
        {
            var r = await _parental.SetPinAsync(pin);
            ParentalMessage = r.Message;
            await RefreshParentalAsync();
        }
        else
        {
            var vr = await _parental.VerifyPinAsync(pin);
            ParentalMessage = vr.Message;
        }
    }

    public async Task SaveParentalPolicyAsync(string pin)
    {
        var r = await _parental.SavePolicyAsync(ParentalPolicy, pin);
        ParentalMessage = r.Message;
        await RefreshParentalAsync();
    }

    public async Task GrantTempParentalExceptionAsync(int minutes, string pin)
    {
        var r = await _parental.GrantTemporaryExceptionAsync(minutes, pin);
        ParentalMessage = r.Message;
        await RefreshParentalAsync();
    }

    public async Task AdminResetParentalPinAsync(string newPin)
    {
        var r = await _parental.AdminResetPinAsync(newPin);
        ParentalMessage = r.Message;
        await RefreshParentalAsync();
    }

    [RelayCommand]
    public async Task CheckDatabaseHealthAsync()
    {
        var h = await _dbHealth.CheckHealthAsync();
        DatabaseHealthText = $"User DB: {h.Message}";
        var svcHealth = await _ipc.SendAsync(new() { Command = IpcCommandType.GetDatabaseHealth });
        if (svcHealth.Success && !string.IsNullOrWhiteSpace(svcHealth.JsonPayload))
        {
            var sh = System.Text.Json.JsonSerializer.Deserialize<DatabaseHealthResult>(svcHealth.JsonPayload, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
            if (sh is not null) DatabaseHealthText += $" | Service DB: {sh.Message}";
        }
    }

    [RelayCommand]
    public async Task BackupDatabaseAsync()
    {
        Microsoft.Win32.SaveFileDialog dlg = new() { Filter = "SQLite DB (*.db)|*.db", FileName = $"AIShield-user-backup-{DateTime.Now:yyyyMMdd}.db" };
        if (dlg.ShowDialog() == true) DatabaseHealthText = (await _dbHealth.BackupDatabaseAsync(dlg.FileName)).Message;
    }

    [RelayCommand]
    public async Task ResetSetupWizardAsync()
    {
        Settings.FirstRunCompleted = false;
        await _settingsStore.SaveAsync(Settings);
        FirstRunFailed = false;
        FirstRunStatus = "Ready to initialize AI Shield Total Security.";
        ShowFirstRunWizard = true;
    }

    [RelayCommand]
    public async Task RunProtectionSelfTestAsync()
    {
        if (_selfTest is null || IsSelfTestRunning) return;
        IsSelfTestRunning = true;
        SelfTestSummaryText = "Running live 12-point Protection Self-Test (ClamAV, EICAR, YARA, AI, Real-Time, Quarantine, DBs)...";
        SelfTestItems.Clear();
        try
        {
            var rep = await _selfTest.RunSelfTestAsync(ServiceConnected, true, Settings.NotificationsEnabled);
            Replace(SelfTestItems, rep.Items);
            SelfTestSummaryText = $"{rep.Summary}  (tested {rep.ExecutedAtUtc.LocalDateTime:T})";
            StatusBanner = $"Self-Test: {rep.Summary}";
            await RefreshDashboardAsync();
        }
        finally { IsSelfTestRunning = false; }
    }

    private void StartServiceEventPoller()
    {
        if (_servicePollTimer is not null) return;
        Dispatch(() =>
        {
            _servicePollTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(8) };
            _servicePollTimer.Tick += async (_, _) => await PollServiceEventsAsync();
            _servicePollTimer.Start();
        });
    }

    private async Task PollServiceEventsAsync()
    {
        try
        {
            var jsonOpts = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
            // 1. Dequeue persistent native notification queue from AIShieldService (real threats & phishing blocks)
            var notifResp = await _ipc.SendAsync(new() { Command = IpcCommandType.GetPendingNotifications, IntValue = 20 });
            if (notifResp.Success && !string.IsNullOrWhiteSpace(notifResp.JsonPayload))
            {
                var queued = System.Text.Json.JsonSerializer.Deserialize<List<PendingUserNotification>>(notifResp.JsonPayload, jsonOpts);
                if (queued is { Count: > 0 })
                {
                    foreach (var n in queued)
                    {
                        if (!Settings.NotificationsEnabled) continue;
                        if (n.Kind == "PhishingBlocked" && _toasts is not null)
                            _toasts.ShowPhishingToast(n.Target ?? "blocked domain", n.ThreatName ?? "Phishing");
                        else if (_toasts is not null)
                            _toasts.ShowThreatToast(n.Title, n.ThreatName ?? n.Message, n.Engine ?? "AI Shield", n.Target ?? "", n.ActionTaken ?? "Review required");
                        else
                            _tray.ShowNotification(n.Title, n.Message, System.Windows.Forms.ToolTipIcon.Error, true);
                    }
                    await RefreshDashboardAsync();
                }
            }

            // 2. Also keep activity/USB refresh in sync
            var resp = await _ipc.SendAsync(new() { Command = IpcCommandType.GetRecentEvents, IntValue = 15 });
            if (!resp.Success || string.IsNullOrWhiteSpace(resp.JsonPayload)) return;
            var events = System.Text.Json.JsonSerializer.Deserialize<List<ActivityLogEntry>>(resp.JsonPayload, jsonOpts);
            if (events is null || events.Count == 0) return;

            if (!_serviceEventsSeeded)
            {
                foreach (var ev in events) _seenServiceEventIds.Add(ev.Id);
                _serviceEventsSeeded = true;
                return;
            }

            bool refresh = false;
            foreach (var ev in events.OrderBy(e => e.TimestampUtc))
            {
                if (!_seenServiceEventIds.Add(ev.Id)) continue;
                if (ev.Category is ActivityCategory.RealTime or ActivityCategory.Quarantine or ActivityCategory.Usb)
                    refresh = true;
            }
            if (refresh) await RefreshDashboardAsync();
        }
        catch { }
    }

    // ---- WATER REMINDER & HYDRATION TRACKING ----
    private void StartWaterTimer()
    {
        if (_waterTimer is not null || _water is null) return;
        Dispatch(() =>
        {
            _waterTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _waterTimer.Tick += async (_, _) =>
            {
                WaterCountdownText = WaterReminderService.FormatCountdown(WaterSettings.NextReminderUtc, WaterSettings.Enabled, WaterSettings.IsPaused);
                if (WaterSettings.Enabled && !WaterSettings.IsPaused)
                    await _water.TickAsync();
            };
            _waterTimer.Start();
        });
    }

    public async Task RefreshWaterAsync()
    {
        if (_water is null) return;
        WaterSettings = await _water.LoadSettingsAsync();
        SelectedWaterPreset = WaterSettings.IntervalMinutes switch
        {
            15 => "15 minutes", 30 => "30 minutes", 45 => "45 minutes",
            60 => "1 hour", 90 => "1 hour 30 minutes", 120 => "2 hours", 180 => "3 hours", _ => "Custom"
        };
        WaterCountdownText = WaterReminderService.FormatCountdown(WaterSettings.NextReminderUtc, WaterSettings.Enabled, WaterSettings.IsPaused);
        var sum = await _water.GetTodaySummaryAsync();
        HydrationProgressText = $"Today: {sum.TotalMl} / {sum.GoalMl} ml ({sum.ProgressPercent:0.#}%)";
        HydrationProgressPercent = sum.ProgressPercent;
        Replace(HydrationEntries, sum.Entries);
        _tray.UpdateToggles(AdBlockPolicy.SystemWideBlockingEnabled, WaterSettings.Enabled, WaterSettings.IsPaused);
    }

    partial void OnSelectedWaterPresetChanged(string value)
    {
        int? mins = value switch
        {
            "15 minutes" => 15, "30 minutes" => 30, "45 minutes" => 45,
            "1 hour" => 60, "1 hour 30 minutes" => 90, "2 hours" => 120, "3 hours" => 180, _ => null
        };
        if (mins.HasValue) { WaterSettings.IntervalMinutes = mins.Value; WaterSettings.CustomHours = mins.Value / 60; WaterSettings.CustomMinutes = mins.Value % 60; }
    }

    [RelayCommand]
    public async Task SaveWaterSettingsAsync()
    {
        if (_water is null) return;
        var errs = WaterSettings.Validate();
        if (errs.Count > 0) { WaterStatusMessage = $"Invalid settings: {string.Join(" ", errs)}"; return; }
        WaterSettings.NextReminderUtc = WaterSettings.Enabled ? DateTimeOffset.UtcNow.AddMinutes(WaterSettings.IntervalMinutes) : null;
        await _water.SaveSettingsAsync(WaterSettings);
        WaterStatusMessage = WaterSettings.Enabled ? $"Saved — next reminder in {WaterSettings.IntervalMinutes} min." : "Water reminders disabled.";
        await RefreshWaterAsync();
    }

    [RelayCommand]
    public async Task ApplyCustomWaterIntervalAsync()
    {
        int total = Math.Clamp(WaterSettings.CustomHours, 0, 12) * 60 + Math.Clamp(WaterSettings.CustomMinutes, 0, 59);
        if (total < 1) { WaterStatusMessage = "Custom interval must be at least 1 minute."; return; }
        WaterSettings.IntervalMinutes = total;
        SelectedWaterPreset = "Custom";
        await SaveWaterSettingsAsync();
    }

    [RelayCommand]
    public async Task TogglePauseWaterAsync()
    {
        if (_water is null) return;
        WaterSettings.IsPaused = !WaterSettings.IsPaused;
        await _water.SaveSettingsAsync(WaterSettings);
        WaterStatusMessage = WaterSettings.IsPaused ? "Water reminders paused." : "Water reminders resumed.";
        await RefreshWaterAsync();
    }

    public async Task ToggleWaterFromTrayAsync()
    {
        WaterSettings.Enabled = !WaterSettings.Enabled;
        await SaveWaterSettingsAsync();
    }

    [RelayCommand] public void TestWaterSound() { _toasts?.PlayWaterSound(WaterSettings.SoundVolumePercent); WaterStatusMessage = $"Played water droplet WAV at {WaterSettings.SoundVolumePercent}% volume."; }

    [RelayCommand]
    public void TestWaterNotification()
    {
        if (_toasts is null) return;
        var (_, st) = _toasts.ShowWaterToast(WaterSettings.SoundEnabled, WaterSettings.SoundVolumePercent);
        WaterStatusMessage = st;
    }

    [RelayCommand] public Task AddWater150Async() => AddWaterAmountAsync(150, "Quick +150 ml");
    [RelayCommand] public Task AddWater200Async() => AddWaterAmountAsync(200, "Quick +200 ml");
    [RelayCommand] public Task AddWater250Async() => AddWaterAmountAsync(250, "Quick +250 ml");
    [RelayCommand] public Task AddWater500Async() => AddWaterAmountAsync(500, "Quick +500 ml");
    [RelayCommand] public Task AddCustomWaterAsync() => AddWaterAmountAsync(Math.Clamp(CustomWaterMl, 10, 5000), "Custom");

    private async Task AddWaterAmountAsync(int ml, string src)
    {
        if (_water is null) return;
        await _water.RecordDrinkAsync(ml, src);
        WaterStatusMessage = $"Recorded +{ml} ml ({src}).";
        await RefreshWaterAsync();
    }

    [RelayCommand]
    public async Task UndoWaterAsync()
    {
        if (_water is null) return;
        bool ok = await _water.UndoLastAsync();
        WaterStatusMessage = ok ? "Undid last hydration entry." : "No hydration entry to undo today.";
        await RefreshWaterAsync();
    }

    [RelayCommand]
    public async Task ResetWaterTodayAsync()
    {
        if (_water is null) return;
        if (System.Windows.MessageBox.Show("Reset all recorded water intake for today?", "Confirm Reset", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        await _water.ResetTodayAsync();
        WaterStatusMessage = "Today's hydration intake reset.";
        await RefreshWaterAsync();
    }

    public async Task PersistWindowBoundsAsync(double width, double height, double left, double top)
    {
        Settings.WindowWidth = Math.Clamp(Math.Round(width), 800, 3840);
        Settings.WindowHeight = Math.Clamp(Math.Round(height), 520, 2160);
        Settings.WindowLeft = Math.Round(left);
        Settings.WindowTop = Math.Round(top);
        try { await _settingsStore.SaveAsync(Settings); } catch { }
    }

    private void SyncSettingLists() { Replace(ScanExclusions, Settings.ScanExclusions); Replace(MonitoredFolders, Settings.RealTimeMonitoredFolders); }
    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> src) { target.Clear(); foreach (var i in src) target.Add(i); }
    private static void Dispatch(Action a) { var app = System.Windows.Application.Current; if (app is null || app.Dispatcher.CheckAccess()) a(); else app.Dispatcher.BeginInvoke(a); }
}
