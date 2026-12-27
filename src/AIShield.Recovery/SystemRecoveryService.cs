using System.Security.Principal;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace AIShield.Recovery;

public sealed class SystemRecoveryService : ISystemRecoveryService
{
    private readonly IRecoveryCounterRepository _counter;
    private readonly IActivityRepository _activity;

    public SystemRecoveryService(IRecoveryCounterRepository counter, IActivityRepository activity)
    { _counter = counter; _activity = activity; }

    public bool IsCurrentProcessElevated()
    {
        using WindowsIdentity id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public async Task<RecoveryOperationResult> RunOperationAsync(RecoveryOperationKind kind, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!IsCurrentProcessElevated())
        {
            return new(kind, false, true, -1, 0,
                "Administrator privileges are required to run SFC / DISM system repair operations. Relaunch AI Shield elevated or run from an Administrator PowerShell prompt.",
                "", DateTimeOffset.UtcNow);
        }

        (string exe, string[] args, string label) = kind switch
        {
            RecoveryOperationKind.SfcVerifyOnly => ("sfc.exe", new[] { "/verifyonly" }, "System File Checker (Verify Only)"),
            RecoveryOperationKind.SfcScanNow => ("sfc.exe", new[] { "/scannow" }, "System File Checker (Scan & Repair)"),
            RecoveryOperationKind.DismCheckHealth => ("dism.exe", new[] { "/Online", "/Cleanup-Image", "/CheckHealth" }, "DISM CheckHealth"),
            RecoveryOperationKind.DismScanHealth => ("dism.exe", new[] { "/Online", "/Cleanup-Image", "/ScanHealth" }, "DISM ScanHealth"),
            RecoveryOperationKind.DismRestoreHealth => ("dism.exe", new[] { "/Online", "/Cleanup-Image", "/RestoreHealth" }, "DISM RestoreHealth"),
            _ => ("sfc.exe", new[] { "/verifyonly" }, "System File Checker")
        };

        progress?.Report($"Running {label}...");
        var exec = await ProcessRunner.RunAsync(exe, args, TimeSpan.FromMinutes(30), onOutputLine: line =>
        {
            string clean = line.Replace("\0", "").Trim();
            if (clean.Length > 0) progress?.Report(clean);
        }, cancellationToken: cancellationToken);

        string cleanOut = exec.StandardOutput.Replace("\0", "").Trim();
        int repaired = ParseConfirmedRepairs(cleanOut, kind, exec.ExitCode);
        if (repaired > 0) await _counter.AddRepairedFilesAsync(repaired, CancellationToken.None);

        bool ok = !exec.TimedOut && exec.ExitCode == 0;
        string summary = ok
            ? (repaired > 0 ? $"{label} succeeded and reported repairs." : $"{label} completed cleanly (exit 0).")
            : $"{label} did not succeed (exit {exec.ExitCode}). Review output below.";

        await _activity.AddAsync(new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Recovery,
            ok ? ActivitySeverity.Success : ActivitySeverity.Warning, label, summary), CancellationToken.None);

        return new(kind, ok, false, exec.ExitCode, repaired, summary, cleanOut.Length > 2000 ? cleanOut[^2000..] : cleanOut, DateTimeOffset.UtcNow);
    }

    public static int ParseConfirmedRepairs(string output, RecoveryOperationKind kind, int exitCode)
    {
        if (exitCode != 0 || string.IsNullOrWhiteSpace(output)) return 0;
        if (kind == RecoveryOperationKind.SfcScanNow && output.Contains("successfully repaired them", StringComparison.OrdinalIgnoreCase)) return 1;
        if (kind == RecoveryOperationKind.DismRestoreHealth && output.Contains("restore operation completed successfully", StringComparison.OrdinalIgnoreCase)) return 1;
        return 0;
    }
}

public static class RecoveryServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldRecovery(this IServiceCollection services)
    {
        services.AddSingleton<ISystemRecoveryService, SystemRecoveryService>();
        return services;
    }
}
