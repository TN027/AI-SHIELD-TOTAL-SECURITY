using System.Security.Cryptography;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AIShield.Quarantine;

/// <summary>
/// Dedicated AES-256-GCM encrypted non-executable quarantine vault (.asq files).
/// Key material protected by Windows DPAPI. Refuses to delete protected OS files,
/// rescans before restoration, and never silently overwrites existing files.
/// </summary>
public sealed class QuarantineManager : IQuarantineManager
{
    private const string VaultKeyName = "aishield_quarantine_aes256_key";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly byte[] MagicHeader = "ASQV1"u8.ToArray();

    private readonly AIShieldStorageOptions _storage;
    private readonly IQuarantineRepository _repository;
    private readonly IScanHistoryRepository _scanHistory;
    private readonly IActivityRepository _activity;
    private readonly ICredentialVault _vault;
    private readonly IProtectedSystemGuard _systemGuard;
    private readonly ILogger<QuarantineManager> _logger;

    public QuarantineManager(
        AIShieldStorageOptions storage,
        IQuarantineRepository repository,
        IScanHistoryRepository scanHistory,
        IActivityRepository activity,
        ICredentialVault vault,
        IProtectedSystemGuard systemGuard,
        ILogger<QuarantineManager> logger)
    {
        _storage = storage;
        _repository = repository;
        _scanHistory = scanHistory;
        _activity = activity;
        _vault = vault;
        _systemGuard = systemGuard;
        _logger = logger;
    }

    public async Task<QuarantineOperationResult> QuarantineFileAsync(ScanFinding finding, CancellationToken cancellationToken = default)
    {
        if (!PathGuard.TryNormalizePath(finding.FilePath, out string normPath))
            return new QuarantineOperationResult(false, null, "Invalid file path.");
        if (_systemGuard.IsProtectedSystemPath(normPath))
            return new QuarantineOperationResult(false, null, "Refused to quarantine a protected Windows system component. Run Microsoft Defender Offline Scan instead.", RequiresDefenderRemediation: true);
        if (!File.Exists(normPath))
            return new QuarantineOperationResult(false, null, "Target file no longer exists.");

        try
        {
            Directory.CreateDirectory(_storage.QuarantineDirectory);
            WindowsSecurityAclHelper.TryRestrictQuarantineDirectory(_storage.QuarantineDirectory);

            string sha256 = string.IsNullOrWhiteSpace(finding.Sha256)
                ? await PathGuard.ComputeSha256Async(normPath, cancellationToken)
                : finding.Sha256;

            string entryId = Guid.NewGuid().ToString("N");
            string vaultFileName = $"{entryId}.asq";
            string vaultPath = Path.Combine(_storage.QuarantineDirectory, vaultFileName);

            byte[] key = GetOrCreateMasterKey();
            byte[] plainBytes = await File.ReadAllBytesAsync(normPath, cancellationToken);
            long originalSize = plainBytes.LongLength; // Captured BEFORE File.Delete!
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] ciphertext = new byte[plainBytes.Length];
            byte[] tag = new byte[TagSize];

            using (AesGcm aes = new(key, TagSize)) aes.Encrypt(nonce, plainBytes, ciphertext, tag);

            await using (FileStream fs = new(vaultPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await fs.WriteAsync(MagicHeader, cancellationToken);
                await fs.WriteAsync(nonce, cancellationToken);
                await fs.WriteAsync(tag, cancellationToken);
                await fs.WriteAsync(ciphertext, cancellationToken);
            }

            Array.Clear(plainBytes, 0, plainBytes.Length);
            File.Delete(normPath);

            QuarantineEntry entry = new()
            {
                Id = entryId,
                OriginalPath = normPath,
                FileName = Path.GetFileName(normPath),
                VaultFileName = vaultFileName,
                Sha256 = sha256,
                FileSizeBytes = originalSize,
                ThreatName = string.IsNullOrWhiteSpace(finding.ThreatName) ? "Quarantined item" : finding.ThreatName,
                DetectionReason = string.Join("; ", finding.Reasons),
                DetectionEngine = finding.PrimaryEngine,
                QuarantinedAtUtc = DateTimeOffset.UtcNow,
                Status = QuarantineStatus.Quarantined
            };

            await _repository.UpsertAsync(entry, cancellationToken);
            if (!string.IsNullOrWhiteSpace(finding.Id))
                await _scanHistory.UpdateFindingRemediationAsync(finding.Id, "Quarantined", cancellationToken);

            await _activity.AddAsync(new ActivityLogEntry(
                Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Quarantine,
                ActivitySeverity.Warning, $"Quarantined {entry.FileName}",
                $"Isolated in encrypted vault (.asq). Threat: {entry.ThreatName} ({entry.DetectionEngine}).",
                entry.OriginalPath), cancellationToken);

            return new QuarantineOperationResult(true, entry, $"Safely quarantined {entry.FileName}.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Quarantine failed for {Path}", normPath);
            return new QuarantineOperationResult(false, null,
                $"Quarantine failed ({ex.GetType().Name}): {ex.Message}. Try closing programs using the file or run Microsoft Defender remediation.",
                RequiresDefenderRemediation: true);
        }
    }

    public async Task<QuarantineOperationResult> RestoreAsync(
        string entryId,
        bool userConfirmedDangerousRestore,
        bool allowOverwrite,
        Func<string, CancellationToken, Task<ScanFinding>>? rescanCallback = null,
        CancellationToken cancellationToken = default)
    {
        QuarantineEntry? entry = await _repository.GetByIdAsync(entryId, cancellationToken);
        if (entry is null || entry.Status != QuarantineStatus.Quarantined)
            return new QuarantineOperationResult(false, entry, "Quarantine entry not found or already removed.");
        if (!userConfirmedDangerousRestore)
            return new QuarantineOperationResult(false, entry, "Explicit user confirmation is required before restoring a quarantined file.");
        if (_systemGuard.IsProtectedSystemPath(entry.OriginalPath))
            return new QuarantineOperationResult(false, entry, "Refused to overwrite a protected Windows system path.");
        if (File.Exists(entry.OriginalPath) && !allowOverwrite)
            return new QuarantineOperationResult(false, entry, "A file already exists at the original path. AI Shield will not silently overwrite it.");

        string vaultPath = ResolveVaultPath(entry.VaultFileName);
        if (!File.Exists(vaultPath))
            return new QuarantineOperationResult(false, entry, "Encrypted quarantine payload is missing.");

        string tempPath = Path.Combine(_storage.QuarantineDirectory, $".restore_{Guid.NewGuid():N}.tmp");
        try
        {
            byte[] plain = await DecryptVaultFileAsync(vaultPath, cancellationToken);
            await File.WriteAllBytesAsync(tempPath, plain, cancellationToken);

            string verdictText = "Not rescanned";
            if (rescanCallback is not null)
            {
                ScanFinding rescan = await rescanCallback(tempPath, cancellationToken);
                verdictText = rescan.Verdict.ToString();
            }

            string? dir = Path.GetDirectoryName(entry.OriginalPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.Move(tempPath, entry.OriginalPath, overwrite: allowOverwrite);

            entry.Status = QuarantineStatus.Restored;
            entry.StatusChangedAtUtc = DateTimeOffset.UtcNow;
            entry.Notes = $"Restored after explicit confirmation. Pre-restore verdict: {verdictText}.";
            await _repository.UpsertAsync(entry, cancellationToken);
            if (File.Exists(vaultPath)) File.Delete(vaultPath);

            await _activity.AddAsync(new ActivityLogEntry(
                Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Quarantine,
                ActivitySeverity.Warning, $"Restored {entry.FileName}",
                $"Confirmed restoration. Pre-restore verdict: {verdictText}.", entry.OriginalPath), cancellationToken);

            return new QuarantineOperationResult(true, entry, $"Restored {entry.FileName}. Pre-restore verdict: {verdictText}.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Restore failed for {Id}", entryId);
            return new QuarantineOperationResult(false, entry, $"Restore failed: {ex.Message}");
        }
        finally
        {
            if (File.Exists(tempPath)) try { File.Delete(tempPath); } catch { }
        }
    }

    public async Task<QuarantineOperationResult> PermanentlyDeleteAsync(string entryId, CancellationToken cancellationToken = default)
    {
        QuarantineEntry? entry = await _repository.GetByIdAsync(entryId, cancellationToken);
        if (entry is null) return new QuarantineOperationResult(false, null, "Quarantine entry not found.");
        string vaultPath = ResolveVaultPath(entry.VaultFileName);
        try
        {
            if (File.Exists(vaultPath)) File.Delete(vaultPath);
            entry.Status = QuarantineStatus.PermanentlyDeleted;
            entry.StatusChangedAtUtc = DateTimeOffset.UtcNow;
            await _repository.UpsertAsync(entry, cancellationToken);

            await _activity.AddAsync(new ActivityLogEntry(
                Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow, ActivityCategory.Quarantine,
                ActivitySeverity.Info, $"Permanently deleted {entry.FileName}", "Removed encrypted vault blob.", entry.OriginalPath), cancellationToken);

            return new QuarantineOperationResult(true, entry, $"Permanently deleted {entry.FileName}.");
        }
        catch (Exception ex)
        {
            return new QuarantineOperationResult(false, entry, $"Delete failed: {ex.Message}");
        }
    }

    public async Task<ScanFinding?> RescanEntryAsync(string entryId, Func<string, CancellationToken, Task<ScanFinding>> rescanCallback, CancellationToken cancellationToken = default)
    {
        QuarantineEntry? entry = await _repository.GetByIdAsync(entryId, cancellationToken);
        if (entry is null || entry.Status != QuarantineStatus.Quarantined) return null;
        string vaultPath = ResolveVaultPath(entry.VaultFileName);
        if (!File.Exists(vaultPath)) return null;

        string tempPath = Path.Combine(_storage.QuarantineDirectory, $".rescan_{Guid.NewGuid():N}.tmp");
        try
        {
            byte[] plain = await DecryptVaultFileAsync(vaultPath, cancellationToken);
            await File.WriteAllBytesAsync(tempPath, plain, cancellationToken);
            return await rescanCallback(tempPath, cancellationToken);
        }
        finally
        {
            if (File.Exists(tempPath)) try { File.Delete(tempPath); } catch { }
        }
    }

    public Task<IReadOnlyList<QuarantineEntry>> GetEntriesAsync(CancellationToken cancellationToken = default)
        => _repository.GetAllAsync(cancellationToken);

    public async Task<int> PurgeExpiredAsync(int retentionDays, CancellationToken cancellationToken = default)
    {
        if (retentionDays <= 0) return 0;
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-retentionDays);
        int count = 0;
        foreach (QuarantineEntry entry in (await _repository.GetAllAsync(cancellationToken))
                     .Where(e => e.Status == QuarantineStatus.Quarantined && e.QuarantinedAtUtc < cutoff))
        {
            if ((await PermanentlyDeleteAsync(entry.Id, cancellationToken)).Succeeded) count++;
        }
        return count;
    }

    private string ResolveVaultPath(string vaultFileName)
    {
        string safe = PathGuard.SanitizeFileName(vaultFileName);
        string candidate = Path.GetFullPath(Path.Combine(_storage.QuarantineDirectory, safe));
        if (!PathGuard.IsSubPathOf(candidate, _storage.QuarantineDirectory))
            throw new InvalidOperationException("Quarantine vault path traversal blocked.");
        return candidate;
    }

    private byte[] GetOrCreateMasterKey()
    {
        string? existing = _vault.GetSecret(VaultKeyName);
        if (!string.IsNullOrEmpty(existing))
        {
            byte[] decoded = Convert.FromBase64String(existing);
            if (decoded.Length == 32) return decoded;
        }
        byte[] fresh = RandomNumberGenerator.GetBytes(32);
        _vault.SetSecret(VaultKeyName, Convert.ToBase64String(fresh));
        return fresh;
    }

    private async Task<byte[]> DecryptVaultFileAsync(string vaultPath, CancellationToken ct)
    {
        byte[] blob = await File.ReadAllBytesAsync(vaultPath, ct);
        int headerLen = MagicHeader.Length + NonceSize + TagSize;
        if (blob.Length < headerLen || !blob.AsSpan(0, MagicHeader.Length).SequenceEqual(MagicHeader))
            throw new InvalidDataException("Invalid AI Shield quarantine vault format.");

        byte[] key = GetOrCreateMasterKey();
        byte[] plain = new byte[blob.Length - headerLen];
        using AesGcm aes = new(key, TagSize);
        aes.Decrypt(blob.AsSpan(MagicHeader.Length, NonceSize), blob.AsSpan(headerLen), blob.AsSpan(MagicHeader.Length + NonceSize, TagSize), plain);
        return plain;
    }
}

public static class QuarantineServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldQuarantine(this IServiceCollection services)
    {
        services.AddSingleton<IQuarantineManager, QuarantineManager>();
        return services;
    }
}
