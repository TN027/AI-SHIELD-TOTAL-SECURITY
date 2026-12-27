using AIShield.Core.Models;

namespace AIShield.Core.Contracts;

public interface ISettingsStore
{
    Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default);
    Task<AppSettings> ResetDefaultsAsync(CancellationToken cancellationToken = default);
}

public interface IActivityRepository
{
    Task AddAsync(ActivityLogEntry entry, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ActivityLogEntry>> GetRecentAsync(int limit = 300, ActivityCategory? category = null, CancellationToken cancellationToken = default);
    Task PruneOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken = default);
    Task ClearAllAsync(CancellationToken cancellationToken = default);
}

public interface IScanHistoryRepository
{
    Task SaveReportAsync(ScanReport report, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ScanReport>> GetRecentReportsAsync(int limit = 100, CancellationToken cancellationToken = default);
    Task<ScanReport?> GetLatestReportAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ScanFinding>> GetActiveFindingsAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ScanFinding>> GetAllFindingsAsync(int limit = 500, CancellationToken cancellationToken = default);
    Task UpdateFindingRemediationAsync(string findingId, string status, CancellationToken cancellationToken = default);
    Task ClearAllAsync(CancellationToken cancellationToken = default);
}

public interface IScanCacheRepository
{
    Task<Dictionary<string, ScanCacheEntry>> LoadAllAsync(CancellationToken cancellationToken = default);
    Task UpsertBatchAsync(IReadOnlyCollection<ScanCacheEntry> entries, CancellationToken cancellationToken = default);
    Task ClearAsync(CancellationToken cancellationToken = default);
}

public interface IQuarantineRepository
{
    Task UpsertAsync(QuarantineEntry entry, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<QuarantineEntry>> GetAllAsync(CancellationToken cancellationToken = default);
    Task<QuarantineEntry?> GetByIdAsync(string id, CancellationToken cancellationToken = default);
}

public interface ISchedulerRepository
{
    Task UpsertAsync(ScheduledTaskItem task, CancellationToken cancellationToken = default);
    Task DeleteAsync(string id, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ScheduledTaskItem>> GetAllAsync(CancellationToken cancellationToken = default);
}

public interface ICleanerHistoryRepository
{
    Task AddAsync(CleanerHistoryEntry entry, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<CleanerHistoryEntry>> GetRecentAsync(int limit = 100, CancellationToken cancellationToken = default);
    Task ClearAllAsync(CancellationToken cancellationToken = default);
}

public interface IStartupLedgerRepository
{
    Task RecordAsync(StartupChangeRecord record, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<StartupChangeRecord>> GetAllAsync(CancellationToken cancellationToken = default);
    Task MarkUndoneAsync(string recordId, CancellationToken cancellationToken = default);
}

public interface IFirewallLedgerRepository
{
    Task RecordAsync(ManagedFirewallRuleRecord record, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ManagedFirewallRuleRecord>> GetAllAsync(CancellationToken cancellationToken = default);
    Task MarkRemovedAsync(string id, CancellationToken cancellationToken = default);
}

public interface IRecoveryCounterRepository
{
    Task AddRepairedFilesAsync(int count, CancellationToken cancellationToken = default);
    Task<int> GetTotalRepairedFilesAsync(CancellationToken cancellationToken = default);
}

public interface ICredentialVault
{
    void SetSecret(string key, string value);
    string? GetSecret(string key);
    void DeleteSecret(string key);
    bool HasSecret(string key);
}

public interface IProtectedSystemGuard
{
    bool IsProtectedSystemPath(string fullPath);
    bool IsCriticalWindowsProcess(string processName);
}

public interface IScannerEngine
{
    DetectionEngine Engine { get; }
    string Name { get; }
    EngineHealthStatus GetHealthStatus();
    Task<ScanFinding?> ScanFileAsync(string filePath, AppSettings settings, CancellationToken cancellationToken = default);
}

public interface IBatchScannerEngine : IScannerEngine
{
    Task<IReadOnlyDictionary<string, ScanFinding>> ScanBatchAsync(IReadOnlyList<string> filePaths, AppSettings settings, CancellationToken cancellationToken = default);
}

public interface IDefenderIntegration
{
    Task<DefenderStatus> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<ScanReport> RunDefenderScanAsync(ScanType scanType, string? customPath, CancellationToken cancellationToken = default);
}

public interface IScanOrchestrator
{
    bool IsScanning { get; }
    bool IsPaused { get; }
    void Pause();
    void Resume();
    void Cancel();
    event EventHandler<ScanProgressSnapshot>? ProgressChanged;
    Task<ScanReport> RunScanAsync(ScanRequest request, IProgress<ScanProgressSnapshot>? progress = null, CancellationToken cancellationToken = default);
    Task<ScanFinding> ScanSingleFileInternalAsync(string filePath, CancellationToken cancellationToken = default);
    IReadOnlyList<EngineHealthStatus> GetEngineStatuses();
}

public interface IQuarantineManager
{
    Task<QuarantineOperationResult> QuarantineFileAsync(ScanFinding finding, CancellationToken cancellationToken = default);
    Task<QuarantineOperationResult> RestoreAsync(string entryId, bool userConfirmedDangerousRestore, bool allowOverwrite, Func<string, CancellationToken, Task<ScanFinding>>? rescanCallback = null, CancellationToken cancellationToken = default);
    Task<QuarantineOperationResult> PermanentlyDeleteAsync(string entryId, CancellationToken cancellationToken = default);
    Task<ScanFinding?> RescanEntryAsync(string entryId, Func<string, CancellationToken, Task<ScanFinding>> rescanCallback, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<QuarantineEntry>> GetEntriesAsync(CancellationToken cancellationToken = default);
    Task<int> PurgeExpiredAsync(int retentionDays, CancellationToken cancellationToken = default);
}

public interface IAiThreatAnalyzer
{
    AiModelValidationResult GetModelStatus();
    AiModelValidationResult ReloadModel();
    Task<AiAssessmentResult> AnalyzeFileAsync(string filePath, CancellationToken cancellationToken = default);
}

public interface IDefinitionUpdater
{
    DefinitionStatus GetCurrentStatus();
    Task<DefinitionUpdateResult> CheckAndUpdateAsync(IProgress<(string Message, double Percent, long Bytes)>? progress = null, CancellationToken cancellationToken = default);
}

public interface IAppUpdateChecker
{
    Task<AppUpdateInfo> CheckForAppUpdateAsync(CancellationToken cancellationToken = default);
}

public interface ICleanerService
{
    Task<CleanerAnalysisResult> AnalyzeAsync(IReadOnlyCollection<CleanerCategoryKind> selectedCategories, CancellationToken cancellationToken = default);
    Task<CleanerRunResult> CleanAsync(CleanerAnalysisResult analysis, IReadOnlyCollection<CleanerCategoryKind> selectedCategories, bool recycleBinConfirmed, string initiatedBy = "User", CancellationToken cancellationToken = default);
    Task<IReadOnlyList<CleanerHistoryEntry>> GetHistoryAsync(CancellationToken cancellationToken = default);
}

public interface IOptimizationService
{
    Task<SystemResourceSnapshot> CaptureResourcesAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<StartupItem>> GetStartupItemsAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> SetStartupEnabledAsync(StartupItem item, bool enable, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> UndoStartupChangeAsync(string recordId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<StartupChangeRecord>> GetStartupChangeHistoryAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PowerPlanInfo>> GetPowerPlansAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> SetActivePowerPlanAsync(string planGuid, CancellationToken cancellationToken = default);
    IReadOnlyList<OptimizationRecommendation> BuildRecommendations(SystemResourceSnapshot snapshot, long junkBytes);
}

public interface IFirewallService
{
    Task<FirewallStatusSnapshot> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> EnableFirewallAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> AddBlockProgramRuleAsync(string displayName, string programPath, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> RemoveManagedRuleAsync(string recordId, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> RestoreAllManagedRulesAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ManagedFirewallRuleRecord>> GetManagedRulesAsync(CancellationToken cancellationToken = default);
}

public interface IWebReputationService
{
    NetworkProtectionStatus GetProtectionStatus();
    Task<WebReputationResult> CheckUrlAsync(string rawUrl, CancellationToken cancellationToken = default);
}

public interface ISystemRecoveryService
{
    bool IsCurrentProcessElevated();
    Task<RecoveryOperationResult> RunOperationAsync(RecoveryOperationKind kind, IProgress<string>? progress = null, CancellationToken cancellationToken = default);
}

public interface ISecurityAssistant
{
    Task<AssistantResponse> AskAsync(AssistantQuery query, CancellationToken cancellationToken = default);
}

public interface IIpcClient
{
    Task<ServiceStatusSnapshot?> GetServiceStatusAsync(CancellationToken cancellationToken = default);
    Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default);
}

public interface IDatabaseHealthProvider
{
    string DatabasePath { get; }
    Task<DatabaseHealthResult> CheckHealthAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> BackupDatabaseAsync(string destinationPath, CancellationToken cancellationToken = default);
}

public interface IParentalControlService
{
    Task<ParentalPolicy> GetPolicyAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> SetPinAsync(string newPin, CancellationToken cancellationToken = default);
    Task<ParentalPinResult> VerifyPinAsync(string pin, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> SavePolicyAsync(ParentalPolicy policy, string? parentPin, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> GrantTemporaryExceptionAsync(int minutes, string parentPin, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> AdminResetPinAsync(string newPin, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> GetLocalWindowsAccountsAsync(CancellationToken cancellationToken = default);
}

public interface IAdvancedSecurityService
{
    Task<ExploitProtectionStatus> GetExploitProtectionStatusAsync(CancellationToken cancellationToken = default);
    Task<RansomwareProtectionStatus> GetRansomwareProtectionStatusAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> SetControlledFolderAccessModeAsync(string mode, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> AddProtectedFolderAsync(string folderPath, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> AddAllowedAppAsync(string exePath, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> ApplyExploitMitigationAsync(string processName, CancellationToken cancellationToken = default);
    Task<OfflineScanReadiness> CheckOfflineScanReadinessAsync(CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> TriggerDefenderOfflineScanAsync(bool userConfirmedRestart, CancellationToken cancellationToken = default);
    Task<(bool Success, string Message)> TriggerDefenderSignatureUpdateAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<WindowsPrivacyCheckResult>> CheckWindowsPrivacyAsync(CancellationToken cancellationToken = default);
}

public interface IHealthCheckService
{
    Task<HealthCheckReport> RunCheckupAsync(bool serviceConnected, CancellationToken cancellationToken = default);
}

public interface IProtectionSelfTestService
{
    Task<ProtectionSelfTestReport> RunSelfTestAsync(bool serviceConnected, bool trayAvailable, bool notificationsEnabled, CancellationToken cancellationToken = default);
}

public interface ILicenseService
{
    string GetDeviceId();
    string GetDeviceLabel();
    Task<LocalLicenseRecord?> GetCachedAsync(CancellationToken cancellationToken = default);
    Task<LicenseActionResult> VerifyStartupAsync(CancellationToken cancellationToken = default);
    Task<LicenseActionResult> ActivateAsync(string licenseKey, CancellationToken cancellationToken = default);
    Task<LicenseActionResult> RequestManualApprovalAsync(string customerName, string email, string phone, string? optionalLicenseKey, CancellationToken cancellationToken = default);
    Task<LicenseActionResult> RequestTransferAsync(string licenseKey, string reason, CancellationToken cancellationToken = default);
    Task ClearLocalAsync(CancellationToken cancellationToken = default);
}
