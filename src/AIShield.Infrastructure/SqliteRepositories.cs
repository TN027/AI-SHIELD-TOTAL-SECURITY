using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace AIShield.Infrastructure;

public sealed class SqliteSettingsStore : ISettingsStore
{
    private const string SettingsKey = "aishield_settings_v1";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly SqliteDatabase _database;
    private readonly ILogger<SqliteSettingsStore> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public SqliteSettingsStore(SqliteDatabase database, ILogger<SqliteSettingsStore> logger)
    {
        _database = database;
        _logger = logger;
    }

    public async Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            await using SqliteConnection conn = await _database.OpenConnectionAsync(cancellationToken);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT json_value FROM settings WHERE key = $key LIMIT 1;";
            cmd.Parameters.AddWithValue("$key", SettingsKey);
            object? result = await cmd.ExecuteScalarAsync(cancellationToken);
            if (result is string json && !string.IsNullOrWhiteSpace(json))
            {
                AppSettings? loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                if (loaded is not null && loaded.Validate().Count == 0)
                {
                    return loaded;
                }

                _logger.LogWarning("Stored AI Shield settings invalid; falling back to defaults.");
            }

            AppSettings defaults = AppSettings.CreateDefaults();
            await SaveInternalAsync(conn, defaults, cancellationToken);
            return defaults;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed loading settings from SQLite; returning defaults.");
            return AppSettings.CreateDefaults();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        IReadOnlyList<string> errors = settings.Validate();
        if (errors.Count > 0)
        {
            throw new ArgumentException($"Invalid settings: {string.Join(" ", errors)}", nameof(settings));
        }

        await _lock.WaitAsync(cancellationToken);
        try
        {
            await using SqliteConnection conn = await _database.OpenConnectionAsync(cancellationToken);
            await SaveInternalAsync(conn, settings, cancellationToken);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<AppSettings> ResetDefaultsAsync(CancellationToken cancellationToken = default)
    {
        AppSettings defaults = AppSettings.CreateDefaults();
        defaults.FirstRunCompleted = true;
        await SaveAsync(defaults, cancellationToken);
        return defaults;
    }

    private static async Task SaveInternalAsync(SqliteConnection conn, AppSettings settings, CancellationToken ct)
    {
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO settings (key, json_value, updated_at_utc) VALUES ($k, $v, $t)
            ON CONFLICT(key) DO UPDATE SET json_value = excluded.json_value, updated_at_utc = excluded.updated_at_utc;
            """;
        cmd.Parameters.AddWithValue("$k", SettingsKey);
        cmd.Parameters.AddWithValue("$v", JsonSerializer.Serialize(settings, JsonOptions));
        cmd.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

public sealed class SqliteActivityRepository : IActivityRepository
{
    private readonly SqliteDatabase _db;
    public SqliteActivityRepository(SqliteDatabase db) => _db = db;

    public async Task AddAsync(ActivityLogEntry entry, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO activity_logs (id, timestamp_utc, category, severity, title, details, related_path)
            VALUES ($id, $ts, $cat, $sev, $title, $details, $path);
            """;
        cmd.Parameters.AddWithValue("$id", entry.Id);
        cmd.Parameters.AddWithValue("$ts", entry.TimestampUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$cat", (int)entry.Category);
        cmd.Parameters.AddWithValue("$sev", (int)entry.Severity);
        cmd.Parameters.AddWithValue("$title", entry.Title);
        cmd.Parameters.AddWithValue("$details", entry.Details);
        cmd.Parameters.AddWithValue("$path", (object?)entry.RelatedPath ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ActivityLogEntry>> GetRecentAsync(int limit = 300, ActivityCategory? category = null, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = category.HasValue
            ? "SELECT id, timestamp_utc, category, severity, title, details, related_path FROM activity_logs WHERE category = $c ORDER BY timestamp_utc DESC LIMIT $l;"
            : "SELECT id, timestamp_utc, category, severity, title, details, related_path FROM activity_logs ORDER BY timestamp_utc DESC LIMIT $l;";
        if (category.HasValue) cmd.Parameters.AddWithValue("$c", (int)category.Value);
        cmd.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 2000));

        List<ActivityLogEntry> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
        {
            list.Add(new ActivityLogEntry(
                r.GetString(0), DateTimeOffset.Parse(r.GetString(1)), (ActivityCategory)r.GetInt32(2),
                (ActivitySeverity)r.GetInt32(3), r.GetString(4), r.GetString(5), r.IsDBNull(6) ? null : r.GetString(6)));
        }
        return list;
    }

    public async Task PruneOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM activity_logs WHERE timestamp_utc < $c;";
        cmd.Parameters.AddWithValue("$c", cutoffUtc.ToString("O"));
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task ClearAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM activity_logs;";
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}

public sealed class SqliteScanHistoryRepository : IScanHistoryRepository
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly SqliteDatabase _db;
    public SqliteScanHistoryRepository(SqliteDatabase db) => _db = db;

    public async Task SaveReportAsync(ScanReport report, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken);
        await using (SqliteCommand cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO scan_reports (scan_id, scan_type, status, started_at_utc, completed_at_utc, duration_ms, target_paths_json,
                    files_scanned, files_skipped, threats_detected, bytes_scanned, engines_used_json, skipped_reasons_json, error_message, initiated_by)
                VALUES ($id, $t, $s, $st, $co, $d, $tp, $fs, $fk, $th, $b, $eu, $sr, $em, $by)
                ON CONFLICT(scan_id) DO UPDATE SET status=excluded.status, completed_at_utc=excluded.completed_at_utc, duration_ms=excluded.duration_ms,
                    files_scanned=excluded.files_scanned, files_skipped=excluded.files_skipped, threats_detected=excluded.threats_detected,
                    bytes_scanned=excluded.bytes_scanned, error_message=excluded.error_message;
                """;
            cmd.Parameters.AddWithValue("$id", report.ScanId);
            cmd.Parameters.AddWithValue("$t", (int)report.ScanType);
            cmd.Parameters.AddWithValue("$s", (int)report.Status);
            cmd.Parameters.AddWithValue("$st", report.StartedAtUtc.ToString("O"));
            cmd.Parameters.AddWithValue("$co", (object?)report.CompletedAtUtc?.ToString("O") ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$d", (long)report.Duration.TotalMilliseconds);
            cmd.Parameters.AddWithValue("$tp", JsonSerializer.Serialize(report.TargetPaths, JsonOptions));
            cmd.Parameters.AddWithValue("$fs", report.FilesScanned);
            cmd.Parameters.AddWithValue("$fk", report.FilesSkipped);
            cmd.Parameters.AddWithValue("$th", report.ThreatsDetected);
            cmd.Parameters.AddWithValue("$b", report.BytesScanned);
            cmd.Parameters.AddWithValue("$eu", JsonSerializer.Serialize(report.EnginesUsed, JsonOptions));
            cmd.Parameters.AddWithValue("$sr", JsonSerializer.Serialize(report.SkippedReasonsSample, JsonOptions));
            cmd.Parameters.AddWithValue("$em", (object?)report.ErrorMessage ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$by", report.InitiatedBy);
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }

        foreach (ScanFinding f in report.Findings)
        {
            await using SqliteCommand fc = conn.CreateCommand();
            fc.Transaction = tx;
            fc.CommandText = """
                INSERT OR REPLACE INTO scan_findings (id, scan_id, file_path, file_name, sha256, file_size_bytes, verdict,
                    primary_engine, reporting_engines_json, threat_name, confidence, is_protected_system_file, requires_verification,
                    recommended_action, reasons_json, detected_at_utc, remediation_status)
                VALUES ($id, $sid, $fp, $fn, $sha, $sz, $v, $pe, $re, $tn, $cf, $pr, $rv, $ra, $rs, $dt, $rm);
                """;
            fc.Parameters.AddWithValue("$id", f.Id);
            fc.Parameters.AddWithValue("$sid", report.ScanId);
            fc.Parameters.AddWithValue("$fp", f.FilePath);
            fc.Parameters.AddWithValue("$fn", f.FileName);
            fc.Parameters.AddWithValue("$sha", f.Sha256);
            fc.Parameters.AddWithValue("$sz", f.FileSizeBytes);
            fc.Parameters.AddWithValue("$v", (int)f.Verdict);
            fc.Parameters.AddWithValue("$pe", (int)f.PrimaryEngine);
            fc.Parameters.AddWithValue("$re", JsonSerializer.Serialize(f.ReportingEngines, JsonOptions));
            fc.Parameters.AddWithValue("$tn", f.ThreatName);
            fc.Parameters.AddWithValue("$cf", f.Confidence);
            fc.Parameters.AddWithValue("$pr", f.IsProtectedSystemFile ? 1 : 0);
            fc.Parameters.AddWithValue("$rv", f.RequiresAdditionalVerification ? 1 : 0);
            fc.Parameters.AddWithValue("$ra", f.RecommendedAction);
            fc.Parameters.AddWithValue("$rs", JsonSerializer.Serialize(f.Reasons, JsonOptions));
            fc.Parameters.AddWithValue("$dt", f.DetectedAtUtc.ToString("O"));
            fc.Parameters.AddWithValue("$rm", f.RemediationStatus);
            await fc.ExecuteNonQueryAsync(cancellationToken);
        }
        await tx.CommitAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ScanReport>> GetRecentReportsAsync(int limit = 100, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT scan_id, scan_type, status, started_at_utc, completed_at_utc, duration_ms, target_paths_json,
                   files_scanned, files_skipped, threats_detected, bytes_scanned, engines_used_json, skipped_reasons_json, error_message, initiated_by
            FROM scan_reports ORDER BY started_at_utc DESC LIMIT $l;
            """;
        cmd.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 500));
        List<ScanReport> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
        {
            list.Add(new ScanReport
            {
                ScanId = r.GetString(0), ScanType = (ScanType)r.GetInt32(1), Status = (ScanStatus)r.GetInt32(2),
                StartedAtUtc = DateTimeOffset.Parse(r.GetString(3)), CompletedAtUtc = r.IsDBNull(4) ? null : DateTimeOffset.Parse(r.GetString(4)),
                Duration = TimeSpan.FromMilliseconds(r.GetInt64(5)),
                TargetPaths = JsonSerializer.Deserialize<List<string>>(r.GetString(6), JsonOptions) ?? [],
                FilesScanned = r.GetInt64(7), FilesSkipped = r.GetInt64(8), ThreatsDetected = r.GetInt64(9), BytesScanned = r.GetInt64(10),
                EnginesUsed = JsonSerializer.Deserialize<List<string>>(r.GetString(11), JsonOptions) ?? [],
                SkippedReasonsSample = JsonSerializer.Deserialize<List<string>>(r.GetString(12), JsonOptions) ?? [],
                ErrorMessage = r.IsDBNull(13) ? null : r.GetString(13), InitiatedBy = r.GetString(14)
            });
        }
        return list;
    }

    public async Task<ScanReport?> GetLatestReportAsync(CancellationToken cancellationToken = default)
        => (await GetRecentReportsAsync(1, cancellationToken)).FirstOrDefault();

    public Task<IReadOnlyList<ScanFinding>> GetActiveFindingsAsync(CancellationToken cancellationToken = default)
        => QueryFindingsAsync("WHERE remediation_status = 'Pending' AND verdict >= 2", 500, cancellationToken);

    public Task<IReadOnlyList<ScanFinding>> GetAllFindingsAsync(int limit = 500, CancellationToken cancellationToken = default)
        => QueryFindingsAsync("", Math.Clamp(limit, 1, 2000), cancellationToken);

    private async Task<IReadOnlyList<ScanFinding>> QueryFindingsAsync(string where, int limit, CancellationToken ct)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT id, scan_id, file_path, file_name, sha256, file_size_bytes, verdict, primary_engine, reporting_engines_json,
                   threat_name, confidence, is_protected_system_file, requires_verification, recommended_action, reasons_json,
                   detected_at_utc, remediation_status
            FROM scan_findings {where} ORDER BY detected_at_utc DESC LIMIT $l;
            """;
        cmd.Parameters.AddWithValue("$l", limit);
        List<ScanFinding> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new ScanFinding
            {
                Id = r.GetString(0), ScanId = r.GetString(1), FilePath = r.GetString(2), FileName = r.GetString(3),
                Sha256 = r.GetString(4), FileSizeBytes = r.GetInt64(5), Verdict = (ThreatVerdict)r.GetInt32(6),
                PrimaryEngine = (DetectionEngine)r.GetInt32(7),
                ReportingEngines = JsonSerializer.Deserialize<List<DetectionEngine>>(r.GetString(8), JsonOptions) ?? [],
                ThreatName = r.GetString(9), Confidence = r.GetDouble(10), IsProtectedSystemFile = r.GetInt32(11) != 0,
                RequiresAdditionalVerification = r.GetInt32(12) != 0, RecommendedAction = r.GetString(13),
                Reasons = JsonSerializer.Deserialize<List<string>>(r.GetString(14), JsonOptions) ?? [],
                DetectedAtUtc = DateTimeOffset.Parse(r.GetString(15)), RemediationStatus = r.GetString(16)
            });
        }
        return list;
    }

    public async Task UpdateFindingRemediationAsync(string findingId, string status, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE scan_findings SET remediation_status = $s WHERE id = $id;";
        cmd.Parameters.AddWithValue("$s", status);
        cmd.Parameters.AddWithValue("$id", findingId);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task ClearAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scan_findings; DELETE FROM scan_reports;";
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}

public sealed class SqliteQuarantineRepository : IQuarantineRepository
{
    private readonly SqliteDatabase _db;
    public SqliteQuarantineRepository(SqliteDatabase db) => _db = db;

    public async Task UpsertAsync(QuarantineEntry entry, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO quarantine_entries (id, original_path, file_name, vault_file_name, sha256, file_size_bytes,
                threat_name, detection_reason, detection_engine, quarantined_at_utc, status, status_changed_at_utc, notes)
            VALUES ($id, $op, $fn, $vn, $sha, $sz, $tn, $dr, $de, $qa, $st, $sc, $n)
            ON CONFLICT(id) DO UPDATE SET status=excluded.status, status_changed_at_utc=excluded.status_changed_at_utc, notes=excluded.notes;
            """;
        cmd.Parameters.AddWithValue("$id", entry.Id);
        cmd.Parameters.AddWithValue("$op", entry.OriginalPath);
        cmd.Parameters.AddWithValue("$fn", entry.FileName);
        cmd.Parameters.AddWithValue("$vn", entry.VaultFileName);
        cmd.Parameters.AddWithValue("$sha", entry.Sha256);
        cmd.Parameters.AddWithValue("$sz", entry.FileSizeBytes);
        cmd.Parameters.AddWithValue("$tn", entry.ThreatName);
        cmd.Parameters.AddWithValue("$dr", entry.DetectionReason);
        cmd.Parameters.AddWithValue("$de", (int)entry.DetectionEngine);
        cmd.Parameters.AddWithValue("$qa", entry.QuarantinedAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$st", (int)entry.Status);
        cmd.Parameters.AddWithValue("$sc", (object?)entry.StatusChangedAtUtc?.ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$n", (object?)entry.Notes ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<QuarantineEntry>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, original_path, file_name, vault_file_name, sha256, file_size_bytes, threat_name, detection_reason, detection_engine, quarantined_at_utc, status, status_changed_at_utc, notes FROM quarantine_entries ORDER BY quarantined_at_utc DESC;";
        List<QuarantineEntry> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken)) list.Add(Read(r));
        return list;
    }

    public async Task<QuarantineEntry?> GetByIdAsync(string id, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, original_path, file_name, vault_file_name, sha256, file_size_bytes, threat_name, detection_reason, detection_engine, quarantined_at_utc, status, status_changed_at_utc, notes FROM quarantine_entries WHERE id = $id LIMIT 1;";
        cmd.Parameters.AddWithValue("$id", id);
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        return await r.ReadAsync(cancellationToken) ? Read(r) : null;
    }

    private static QuarantineEntry Read(SqliteDataReader r) => new()
    {
        Id = r.GetString(0), OriginalPath = r.GetString(1), FileName = r.GetString(2), VaultFileName = r.GetString(3),
        Sha256 = r.GetString(4), FileSizeBytes = r.GetInt64(5), ThreatName = r.GetString(6), DetectionReason = r.GetString(7),
        DetectionEngine = (DetectionEngine)r.GetInt32(8), QuarantinedAtUtc = DateTimeOffset.Parse(r.GetString(9)),
        Status = (QuarantineStatus)r.GetInt32(10), StatusChangedAtUtc = r.IsDBNull(11) ? null : DateTimeOffset.Parse(r.GetString(11)),
        Notes = r.IsDBNull(12) ? null : r.GetString(12)
    };
}

public sealed class SqliteSchedulerRepository : ISchedulerRepository
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly SqliteDatabase _db;
    public SqliteSchedulerRepository(SqliteDatabase db) => _db = db;

    public async Task UpsertAsync(ScheduledTaskItem task, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO scheduled_tasks (id, json_value, next_run_utc, is_enabled) VALUES ($id, $j, $n, $e) ON CONFLICT(id) DO UPDATE SET json_value=excluded.json_value, next_run_utc=excluded.next_run_utc, is_enabled=excluded.is_enabled;";
        cmd.Parameters.AddWithValue("$id", task.Id);
        cmd.Parameters.AddWithValue("$j", JsonSerializer.Serialize(task, JsonOptions));
        cmd.Parameters.AddWithValue("$n", (object?)task.NextRunUtc?.ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$e", task.IsEnabled ? 1 : 0);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task DeleteAsync(string id, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scheduled_tasks WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ScheduledTaskItem>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT json_value FROM scheduled_tasks ORDER BY next_run_utc ASC;";
        List<ScheduledTaskItem> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
        {
            ScheduledTaskItem? item = JsonSerializer.Deserialize<ScheduledTaskItem>(r.GetString(0), JsonOptions);
            if (item is not null) list.Add(item);
        }
        return list;
    }
}

public sealed class SqliteCleanerHistoryRepository : ICleanerHistoryRepository
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly SqliteDatabase _db;
    public SqliteCleanerHistoryRepository(SqliteDatabase db) => _db = db;

    public async Task AddAsync(CleanerHistoryEntry entry, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO cleaner_history (id, run_at_utc, categories_json, bytes_reclaimed, files_deleted, files_skipped, initiated_by) VALUES ($id, $ra, $cj, $br, $fd, $fs, $by);";
        cmd.Parameters.AddWithValue("$id", entry.Id);
        cmd.Parameters.AddWithValue("$ra", entry.RunAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$cj", JsonSerializer.Serialize(entry.Categories, JsonOptions));
        cmd.Parameters.AddWithValue("$br", entry.BytesReclaimed);
        cmd.Parameters.AddWithValue("$fd", entry.FilesDeleted);
        cmd.Parameters.AddWithValue("$fs", entry.FilesSkipped);
        cmd.Parameters.AddWithValue("$by", entry.InitiatedBy);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<CleanerHistoryEntry>> GetRecentAsync(int limit = 100, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, run_at_utc, categories_json, bytes_reclaimed, files_deleted, files_skipped, initiated_by FROM cleaner_history ORDER BY run_at_utc DESC LIMIT $l;";
        cmd.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 200));
        List<CleanerHistoryEntry> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
        {
            list.Add(new CleanerHistoryEntry(r.GetString(0), DateTimeOffset.Parse(r.GetString(1)),
                JsonSerializer.Deserialize<List<CleanerCategoryKind>>(r.GetString(2), JsonOptions) ?? [],
                r.GetInt64(3), r.GetInt32(4), r.GetInt32(5), r.GetString(6)));
        }
        return list;
    }

    public async Task ClearAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM cleaner_history;";
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}

public sealed class SqliteStartupLedgerRepository : IStartupLedgerRepository
{
    private readonly SqliteDatabase _db;
    public SqliteStartupLedgerRepository(SqliteDatabase db) => _db = db;

    public async Task RecordAsync(StartupChangeRecord record, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO startup_ledger (id, startup_item_id, name, location, previous_value, was_enabled, changed_at_utc, can_undo) VALUES ($id, $si, $n, $l, $p, $w, $c, $u);";
        cmd.Parameters.AddWithValue("$id", record.Id);
        cmd.Parameters.AddWithValue("$si", record.StartupItemId);
        cmd.Parameters.AddWithValue("$n", record.Name);
        cmd.Parameters.AddWithValue("$l", record.Location);
        cmd.Parameters.AddWithValue("$p", record.PreviousValue);
        cmd.Parameters.AddWithValue("$w", record.WasEnabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$c", record.ChangedAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$u", record.CanUndo ? 1 : 0);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<StartupChangeRecord>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, startup_item_id, name, location, previous_value, was_enabled, changed_at_utc, can_undo FROM startup_ledger ORDER BY changed_at_utc DESC LIMIT 200;";
        List<StartupChangeRecord> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
            list.Add(new StartupChangeRecord(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt32(5) != 0, DateTimeOffset.Parse(r.GetString(6)), r.GetInt32(7) != 0));
        return list;
    }

    public async Task MarkUndoneAsync(string recordId, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE startup_ledger SET can_undo = 0 WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", recordId);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}

public sealed class SqliteFirewallLedgerRepository : IFirewallLedgerRepository
{
    private readonly SqliteDatabase _db;
    public SqliteFirewallLedgerRepository(SqliteDatabase db) => _db = db;

    public async Task RecordAsync(ManagedFirewallRuleRecord record, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO firewall_ledger (id, rule_name, display_name, direction, action, program_path, created_at_utc, is_active) VALUES ($id, $rn, $dn, $d, $a, $pp, $c, $ac);";
        cmd.Parameters.AddWithValue("$id", record.Id);
        cmd.Parameters.AddWithValue("$rn", record.RuleName);
        cmd.Parameters.AddWithValue("$dn", record.DisplayName);
        cmd.Parameters.AddWithValue("$d", record.Direction);
        cmd.Parameters.AddWithValue("$a", record.Action);
        cmd.Parameters.AddWithValue("$pp", record.ProgramPath);
        cmd.Parameters.AddWithValue("$c", record.CreatedAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$ac", record.IsActive ? 1 : 0);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ManagedFirewallRuleRecord>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, rule_name, display_name, direction, action, program_path, created_at_utc, is_active FROM firewall_ledger ORDER BY created_at_utc DESC;";
        List<ManagedFirewallRuleRecord> list = [];
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
            list.Add(new ManagedFirewallRuleRecord(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), DateTimeOffset.Parse(r.GetString(6)), r.GetInt32(7) != 0));
        return list;
    }

    public async Task MarkRemovedAsync(string id, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE firewall_ledger SET is_active = 0 WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}

public sealed class SqliteRecoveryCounterRepository : IRecoveryCounterRepository
{
    private const string Key = "repaired_files_total";
    private readonly SqliteDatabase _db;
    public SqliteRecoveryCounterRepository(SqliteDatabase db) => _db = db;

    public async Task AddRepairedFilesAsync(int count, CancellationToken cancellationToken = default)
    {
        if (count <= 0) return;
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO counters (key, value) VALUES ($k, $c) ON CONFLICT(key) DO UPDATE SET value = value + excluded.value;";
        cmd.Parameters.AddWithValue("$k", Key);
        cmd.Parameters.AddWithValue("$c", count);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<int> GetTotalRepairedFilesAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM counters WHERE key = $k LIMIT 1;";
        cmd.Parameters.AddWithValue("$k", Key);
        object? res = await cmd.ExecuteScalarAsync(cancellationToken);
        return res is long l ? (int)Math.Min(int.MaxValue, l) : 0;
    }
}
