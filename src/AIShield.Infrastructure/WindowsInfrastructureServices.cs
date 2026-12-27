using System.Diagnostics;
using System.Management;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace AIShield.Infrastructure;

public sealed class DpapiCredentialVault : ICredentialVault
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("AIShieldTotalSecurity.Vault.v1");
    private readonly string _vaultFilePath;
    private readonly DataProtectionScope _scope;
    private readonly object _sync = new();

    public DpapiCredentialVault(AIShieldStorageOptions options)
    {
        Directory.CreateDirectory(options.VaultDirectory);
        _vaultFilePath = Path.Combine(options.VaultDirectory, "credentials.dpapi");
        _scope = options.UseMachineDpapiScope ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser;
    }

    public void SetSecret(string key, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        lock (_sync)
        {
            Dictionary<string, string> store = Load();
            if (string.IsNullOrEmpty(value)) store.Remove(key); else store[key] = value;
            Save(store);
        }
    }

    public string? GetSecret(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        lock (_sync) return Load().TryGetValue(key, out string? v) ? v : null;
    }

    public void DeleteSecret(string key)
    {
        lock (_sync)
        {
            Dictionary<string, string> store = Load();
            if (store.Remove(key)) Save(store);
        }
    }

    public bool HasSecret(string key) => !string.IsNullOrEmpty(GetSecret(key));

    private Dictionary<string, string> Load()
    {
        if (!File.Exists(_vaultFilePath)) return new(StringComparer.Ordinal);
        try
        {
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(_vaultFilePath), Entropy, _scope);
            return JsonSerializer.Deserialize<Dictionary<string, string>>(plain) ?? new(StringComparer.Ordinal);
        }
        catch { return new(StringComparer.Ordinal); }
    }

    private void Save(Dictionary<string, string> store)
    {
        string? dir = Path.GetDirectoryName(_vaultFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
            WindowsSecurityAclHelper.TryRestrictDirectoryToOwnerAndAdmins(dir);
        }

        byte[] enc = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(store), Entropy, _scope);
        string tmp = _vaultFilePath + ".tmp";
        File.WriteAllBytes(tmp, enc);
        File.Move(tmp, _vaultFilePath, overwrite: true);
    }
}

public sealed class ProtectedSystemGuard : IProtectedSystemGuard
{
    private static readonly string[] CriticalProcesses =
    [
        "system", "idle", "registry", "smss", "csrss", "wininit", "services",
        "lsass", "lsm", "winlogon", "dwm", "fontdrvhost", "svchost",
        "msmpeng", "nisrv", "securityhealthservice", "smartscreen",
        "explorer", "sihost", "ctfmon", "audiodg", "spoolsv"
    ];

    private readonly string[] _protectedDirs;

    public ProtectedSystemGuard()
    {
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        List<string> dirs = [];
        if (!string.IsNullOrEmpty(win))
        {
            dirs.AddRange([
                Path.Combine(win, "System32"), Path.Combine(win, "SysWOW64"),
                Path.Combine(win, "WinSxS"), Path.Combine(win, "Boot"),
                Path.Combine(win, "SystemApps"), Path.Combine(win, "Servicing"),
                Path.Combine(win, "Microsoft.NET")
            ]);
        }
        if (!string.IsNullOrEmpty(pf))
        {
            dirs.AddRange([
                Path.Combine(pf, "Windows Defender"),
                Path.Combine(pf, "Windows Defender Advanced Threat Protection"),
                Path.Combine(pf, "Windows Security")
            ]);
        }
        if (!string.IsNullOrEmpty(pf86)) dirs.Add(Path.Combine(pf86, "Windows Defender"));
        dirs.Add(AIShieldPaths.QuarantineDirectory);
        _protectedDirs = dirs.ToArray();
    }

    public bool IsProtectedSystemPath(string fullPath)
    {
        if (!PathGuard.TryNormalizePath(fullPath, out string norm)) return true;
        string name = Path.GetFileName(norm);
        if (name is "bootmgr" or "pagefile.sys" or "hiberfil.sys" or "swapfile.sys") return true;
        return _protectedDirs.Any(d => PathGuard.IsSubPathOf(norm, d));
    }

    public bool IsCriticalWindowsProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return true;
        string clean = processName.Trim();
        if (clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) clean = clean[..^4];
        return CriticalProcesses.Contains(clean, StringComparer.OrdinalIgnoreCase);
    }
}

public sealed record ProcessExecutionResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut, TimeSpan Duration);

public static class ProcessRunner
{
    private const int MaxChars = 512 * 1024;

    public static async Task<ProcessExecutionResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        string? workingDirectory = null,
        Action<string>? onOutputLine = null,
        CancellationToken cancellationToken = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        ProcessStartInfo psi = new()
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        if (!string.IsNullOrWhiteSpace(workingDirectory) && Directory.Exists(workingDirectory)) psi.WorkingDirectory = workingDirectory;
        foreach (string a in arguments) psi.ArgumentList.Add(a);

        using Process process = new() { StartInfo = psi };
        StringBuilder stdout = new();
        StringBuilder stderr = new();
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            if (stdout.Length < MaxChars) stdout.AppendLine(e.Data);
            onOutputLine?.Invoke(e.Data);
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null && stderr.Length < MaxChars) stderr.AppendLine(e.Data);
        };

        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        bool timedOut = false;
        try { await process.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException)
        {
            timedOut = !cancellationToken.IsCancellationRequested;
            try { process.Kill(entireProcessTree: true); } catch { }
            if (cancellationToken.IsCancellationRequested) throw;
        }

        sw.Stop();
        return new ProcessExecutionResult(timedOut ? -1 : process.ExitCode, stdout.ToString(), stderr.ToString(), timedOut, sw.Elapsed);
    }
}

public static class WindowsSecurityAclHelper
{
    public static bool TryRestrictDirectoryToOwnerAndAdmins(string directoryPath)
    {
        try
        {
            DirectoryInfo info = new(directoryPath);
            if (!info.Exists) info.Create();
            DirectorySecurity sec = new();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            AddAllow(sec, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
            AddAllow(sec, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
            using WindowsIdentity cur = WindowsIdentity.GetCurrent();
            if (cur.User is not null) AddAllow(sec, cur.User, FileSystemRights.FullControl);
            info.SetAccessControl(sec);
            return true;
        }
        catch { return false; }
    }

    public static bool TryRestrictQuarantineDirectory(string directoryPath)
    {
        try
        {
            DirectoryInfo info = new(directoryPath);
            if (!info.Exists) info.Create();
            DirectorySecurity sec = new();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            FileSystemRights nonExec = FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData |
                FileSystemRights.ReadExtendedAttributes | FileSystemRights.WriteExtendedAttributes |
                FileSystemRights.ReadAttributes | FileSystemRights.WriteAttributes | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ReadPermissions |
                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.Synchronize |
                FileSystemRights.Traverse;
            AddAllow(sec, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), nonExec);
            AddAllow(sec, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), nonExec);
            using WindowsIdentity cur = WindowsIdentity.GetCurrent();
            if (cur.User is not null) AddAllow(sec, cur.User, nonExec);
            info.SetAccessControl(sec);
            return true;
        }
        catch { return false; }
    }

    private static void AddAllow(DirectorySecurity sec, SecurityIdentifier sid, FileSystemRights rights)
        => sec.AddAccessRule(new FileSystemAccessRule(sid, rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
}

public sealed class SecretRedactingEnricher : ILogEventEnricher
{
    public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
    {
        foreach (string key in logEvent.Properties.Keys.ToList())
        {
            if (key.Contains("apikey", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("password", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("token", StringComparison.OrdinalIgnoreCase))
            {
                logEvent.AddOrUpdateProperty(propertyFactory.CreateProperty(key, "[REDACTED]"));
            }
            else if (logEvent.Properties[key] is ScalarValue { Value: string str })
            {
                string redacted = PathGuard.RedactSensitiveText(str);
                if (redacted != str) logEvent.AddOrUpdateProperty(propertyFactory.CreateProperty(key, redacted));
            }
        }
    }
}

public static class LoggingConfiguration
{
    public static Serilog.ILogger CreateLogger(AIShieldStorageOptions options, string component, int retentionDays = 30)
    {
        Directory.CreateDirectory(options.LogsDirectory);
        return new LoggerConfiguration()
            .MinimumLevel.Information()
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .MinimumLevel.Override("System", LogEventLevel.Warning)
            .Enrich.With(new SecretRedactingEnricher())
            .WriteTo.File(Path.Combine(options.LogsDirectory, $"{component}-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: Math.Clamp(retentionDays, 1, 365),
                fileSizeLimitBytes: 10L * 1024 * 1024,
                rollOnFileSizeLimit: true,
                shared: true,
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {SourceContext} {Message:lj}{NewLine}{Exception}")
            .CreateLogger();
    }
}

public sealed class WindowsDefenderIntegration : IDefenderIntegration
{
    private readonly ILogger<WindowsDefenderIntegration> _logger;
    public WindowsDefenderIntegration(ILogger<WindowsDefenderIntegration> logger) => _logger = logger;

    public static string? FindMpCmdRunPath()
    {
        string c1 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
        if (File.Exists(c1)) return c1;
        string pDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender", "Platform");
        if (!Directory.Exists(pDir)) return null;
        return Directory.GetDirectories(pDir).OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
            .Select(d => Path.Combine(d, "MpCmdRun.exe")).FirstOrDefault(File.Exists);
    }

    public async Task<DefenderStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        Task<DefenderStatus> wmiTask = Task.Run(() =>
        {
            try
            {
                ConnectionOptions conn = new() { Timeout = TimeSpan.FromSeconds(3) };
                ManagementScope scope = new(@"\\.\root\Microsoft\Windows\Defender", conn);
                scope.Connect();
                System.Management.EnumerationOptions opts = new() { Timeout = TimeSpan.FromSeconds(3), ReturnImmediately = true, Rewindable = false };
                using ManagementObjectSearcher searcher = new(scope, new ObjectQuery("SELECT AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureVersion, AMEngineVersion, AntivirusSignatureLastUpdated FROM MSFT_MpComputerStatus"), opts);
                foreach (ManagementObject obj in searcher.Get())
                {
                    bool av = obj["AntivirusEnabled"] is true;
                    bool rtp = obj["RealTimeProtectionEnabled"] is true;
                    bool bm = obj["BehaviorMonitorEnabled"] is true;
                    string sig = obj["AntivirusSignatureVersion"]?.ToString() ?? "Unknown";
                    string eng = obj["AMEngineVersion"]?.ToString() ?? "Unknown";
                    DateTimeOffset? dt = null;
                    if (obj["AntivirusSignatureLastUpdated"] is string raw && !string.IsNullOrWhiteSpace(raw))
                    {
                        try { dt = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(raw).ToUniversalTime(), TimeSpan.Zero); } catch { }
                    }
                    return new DefenderStatus(true, av, rtp, bm, sig, dt, eng,
                        av ? "Microsoft Defender is active and coexisting with AI Shield." : "Microsoft Defender is present but inactive.");
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "WMI MSFT_MpComputerStatus unavailable."); }

            string? mp = FindMpCmdRunPath();
            return new DefenderStatus(mp is not null, false, false, false, "Unavailable", null, "Unavailable",
                mp is not null ? "MpCmdRun.exe found; WMI query denied or unavailable." : "Microsoft Defender not detected.");
        }, cancellationToken);

        Task completed = await Task.WhenAny(wmiTask, Task.Delay(TimeSpan.FromSeconds(4), cancellationToken));
        if (completed == wmiTask) return await wmiTask;
        string? mpFallback = FindMpCmdRunPath();
        return new DefenderStatus(mpFallback is not null, false, false, false, "Timeout", null, "Timeout",
            mpFallback is not null ? "Defender WMI timed out (slow WMI); MpCmdRun.exe remains available." : "Defender query timed out.");
    }

    public async Task<ScanReport> RunDefenderScanAsync(ScanType scanType, string? customPath, CancellationToken cancellationToken = default)
    {
        DateTimeOffset started = DateTimeOffset.UtcNow;
        string? mp = FindMpCmdRunPath();
        if (mp is null)
            return new ScanReport { ScanType = scanType, Status = ScanStatus.Failed, StartedAtUtc = started, CompletedAtUtc = DateTimeOffset.UtcNow, ErrorMessage = "Microsoft Defender MpCmdRun.exe not available." };

        List<string> args = ["-Scan"];
        if (scanType == ScanType.Full) args.AddRange(["-ScanType", "2"]);
        else if (!string.IsNullOrWhiteSpace(customPath) && PathGuard.TryNormalizePath(customPath, out string norm))
            args.AddRange(["-ScanType", "3", "-File", norm, "-DisableRemediation"]);
        else args.AddRange(["-ScanType", "1"]);

        ProcessExecutionResult exec = await ProcessRunner.RunAsync(mp, args, scanType == ScanType.Full ? TimeSpan.FromHours(2) : TimeSpan.FromMinutes(20), cancellationToken: cancellationToken);
        bool threats = exec.ExitCode == 2;
        bool ok = exec.ExitCode is 0 or 2;
        ScanReport report = new()
        {
            ScanType = scanType, Status = ok ? (threats ? ScanStatus.CompletedWithThreats : ScanStatus.Completed) : ScanStatus.Failed,
            StartedAtUtc = started, CompletedAtUtc = DateTimeOffset.UtcNow, Duration = exec.Duration,
            TargetPaths = string.IsNullOrWhiteSpace(customPath) ? ["System"] : [customPath],
            EnginesUsed = ["Microsoft Defender (MpCmdRun.exe)"], ThreatsDetected = threats ? 1 : 0,
            ErrorMessage = ok ? null : (exec.TimedOut ? "Defender scan timed out." : $"MpCmdRun exited {exec.ExitCode}: {exec.StandardError.Trim()}")
        };
        if (threats)
        {
            report.Findings.Add(new ScanFinding
            {
                ScanId = report.ScanId, FilePath = customPath ?? "Windows Security",
                FileName = string.IsNullOrWhiteSpace(customPath) ? "Defender Detection" : Path.GetFileName(customPath),
                Verdict = ThreatVerdict.ConfirmedThreat, PrimaryEngine = DetectionEngine.MicrosoftDefender,
                ReportingEngines = [DetectionEngine.MicrosoftDefender], ThreatName = "Detected by Microsoft Defender",
                Confidence = 0.99, RecommendedAction = "Open Windows Security to complete Defender remediation or Offline Scan.",
                Reasons = [exec.StandardOutput.Length > 400 ? exec.StandardOutput[..400] : exec.StandardOutput.Trim()]
            });
        }
        return report;
    }
}

public static class InfrastructureServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldInfrastructure(this IServiceCollection services, AIShieldStorageOptions? options = null)
    {
        services.AddSingleton(options ?? new AIShieldStorageOptions());
        services.AddSingleton<SqliteDatabase>();
        services.AddSingleton<IDatabaseHealthProvider>(sp => sp.GetRequiredService<SqliteDatabase>());
        services.AddSingleton<ISettingsStore, SqliteSettingsStore>();
        services.AddSingleton<IActivityRepository, SqliteActivityRepository>();
        services.AddSingleton<IWaterReminderStore, SqliteWaterReminderStore>();
        services.AddSingleton<IPendingNotificationStore, SqlitePendingNotificationStore>();
        services.AddSingleton<IParentalControlService, ParentalControlService>();
        services.AddSingleton<IScanHistoryRepository, SqliteScanHistoryRepository>();
        services.AddSingleton<IScanCacheRepository, SqliteScanCacheRepository>();
        services.AddSingleton<IQuarantineRepository, SqliteQuarantineRepository>();
        services.AddSingleton<ISchedulerRepository, SqliteSchedulerRepository>();
        services.AddSingleton<ICleanerHistoryRepository, SqliteCleanerHistoryRepository>();
        services.AddSingleton<IStartupLedgerRepository, SqliteStartupLedgerRepository>();
        services.AddSingleton<IFirewallLedgerRepository, SqliteFirewallLedgerRepository>();
        services.AddSingleton<IRecoveryCounterRepository, SqliteRecoveryCounterRepository>();
        services.AddSingleton<ICredentialVault, DpapiCredentialVault>();
        services.AddSingleton<ILicenseService, LicenseService>();
        services.AddSingleton<IProtectedSystemGuard, ProtectedSystemGuard>();
        services.AddSingleton<IDefenderIntegration, WindowsDefenderIntegration>();
        return services;
    }
}
