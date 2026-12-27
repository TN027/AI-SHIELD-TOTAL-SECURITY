using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace AIShield.Infrastructure;

public sealed class SqliteDatabase : IDatabaseHealthProvider
{
    public const int CurrentSchemaVersion = 4;
    private readonly AIShieldStorageOptions _options;
    private readonly ILogger<SqliteDatabase> _logger;
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private bool _initialized;

    public SqliteDatabase(AIShieldStorageOptions options, ILogger<SqliteDatabase> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string DatabasePath => _options.DatabasePath;

    public string ConnectionString => new SqliteConnectionStringBuilder
    {
        DataSource = _options.DatabasePath,
        Mode = SqliteOpenMode.ReadWriteCreate,
        Cache = SqliteCacheMode.Shared,
        DefaultTimeout = 10,
        Pooling = true
    }.ToString();

    public async Task<SqliteConnection> OpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken);
        SqliteConnection connection = new(ConnectionString);
        await connection.OpenAsync(cancellationToken);
        await using SqliteCommand pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 10000;";
        await pragma.ExecuteNonQueryAsync(cancellationToken);
        return connection;
    }

    public async Task EnsureInitializedAsync(CancellationToken cancellationToken = default)
    {
        if (_initialized) return;
        await _initLock.WaitAsync(cancellationToken);
        try
        {
            if (_initialized) return;
            string? dir = Path.GetDirectoryName(_options.DatabasePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

            await using SqliteConnection connection = new(ConnectionString);
            await connection.OpenAsync(cancellationToken);
            await using SqliteCommand cmd = connection.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;
                PRAGMA busy_timeout = 10000;

                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    json_value TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS counters (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS activity_logs (
                    id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    category INTEGER NOT NULL,
                    severity INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    details TEXT NOT NULL,
                    related_path TEXT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_activity_ts ON activity_logs(timestamp_utc DESC);
                CREATE INDEX IF NOT EXISTS idx_activity_cat ON activity_logs(category, timestamp_utc DESC);

                CREATE TABLE IF NOT EXISTS scan_reports (
                    scan_id TEXT PRIMARY KEY,
                    scan_type INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT NULL,
                    duration_ms INTEGER NOT NULL,
                    target_paths_json TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    files_skipped INTEGER NOT NULL,
                    threats_detected INTEGER NOT NULL,
                    bytes_scanned INTEGER NOT NULL,
                    engines_used_json TEXT NOT NULL,
                    skipped_reasons_json TEXT NOT NULL,
                    error_message TEXT NULL,
                    initiated_by TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scan_reports_started ON scan_reports(started_at_utc DESC);

                CREATE TABLE IF NOT EXISTS scan_findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    verdict INTEGER NOT NULL,
                    primary_engine INTEGER NOT NULL,
                    reporting_engines_json TEXT NOT NULL,
                    threat_name TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    is_protected_system_file INTEGER NOT NULL,
                    requires_verification INTEGER NOT NULL,
                    recommended_action TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    detected_at_utc TEXT NOT NULL,
                    remediation_status TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scan_reports(scan_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_scan_findings_status ON scan_findings(remediation_status, verdict);

                CREATE TABLE IF NOT EXISTS quarantine_entries (
                    id TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    vault_file_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    threat_name TEXT NOT NULL,
                    detection_reason TEXT NOT NULL,
                    detection_engine INTEGER NOT NULL,
                    quarantined_at_utc TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    status_changed_at_utc TEXT NULL,
                    notes TEXT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine_entries(status, quarantined_at_utc DESC);

                CREATE TABLE IF NOT EXISTS scheduled_tasks (
                    id TEXT PRIMARY KEY,
                    json_value TEXT NOT NULL,
                    next_run_utc TEXT NULL,
                    is_enabled INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cleaner_history (
                    id TEXT PRIMARY KEY,
                    run_at_utc TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    bytes_reclaimed INTEGER NOT NULL,
                    files_deleted INTEGER NOT NULL,
                    files_skipped INTEGER NOT NULL,
                    initiated_by TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS startup_ledger (
                    id TEXT PRIMARY KEY,
                    startup_item_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    location TEXT NOT NULL,
                    previous_value TEXT NOT NULL,
                    was_enabled INTEGER NOT NULL,
                    changed_at_utc TEXT NOT NULL,
                    can_undo INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS firewall_ledger (
                    id TEXT PRIMARY KEY,
                    rule_name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    action TEXT NOT NULL,
                    program_path TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    is_active INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_cache (
                    file_path TEXT PRIMARY KEY,
                    size_bytes INTEGER NOT NULL,
                    last_write_ticks INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    engine_version TEXT NOT NULL,
                    definition_version TEXT NOT NULL,
                    ai_model_version TEXT NOT NULL,
                    verdict INTEGER NOT NULL,
                    cached_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS parental_policies (
                    key TEXT PRIMARY KEY,
                    json_value TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS health_check_history (
                    id TEXT PRIMARY KEY,
                    checked_at_utc TEXT NOT NULL,
                    score_percent INTEGER NOT NULL,
                    healthy_count INTEGER NOT NULL,
                    attention_count INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    summary TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS parental_usage_daily (
                    account_name TEXT NOT NULL,
                    usage_date TEXT NOT NULL,
                    minutes_used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (account_name, usage_date)
                );

                CREATE TABLE IF NOT EXISTS exploit_ledger (
                    id TEXT PRIMARY KEY,
                    target_process TEXT NOT NULL,
                    previous_json TEXT NOT NULL,
                    applied_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS adblock_policy (
                    key TEXT PRIMARY KEY,
                    json_value TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS adblock_events (
                    id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    category TEXT NOT NULL,
                    source TEXT NOT NULL,
                    action_taken TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_adblock_events_ts ON adblock_events(timestamp_utc DESC);

                CREATE TABLE IF NOT EXISTS water_reminder_settings (
                    key TEXT PRIMARY KEY,
                    json_value TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS hydration_logs (
                    id TEXT PRIMARY KEY,
                    recorded_at_utc TEXT NOT NULL,
                    local_date TEXT NOT NULL,
                    amount_ml INTEGER NOT NULL,
                    source TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_hydration_date ON hydration_logs(local_date, recorded_at_utc DESC);

                CREATE TABLE IF NOT EXISTS pending_notifications (
                    id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    threat_name TEXT NULL,
                    engine TEXT NULL,
                    target TEXT NULL,
                    action_taken TEXT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_pending_notif_deliv ON pending_notifications(delivered, created_at_utc ASC);
                """;
            await cmd.ExecuteNonQueryAsync(cancellationToken);

            await using SqliteCommand mig = connection.CreateCommand();
            mig.CommandText = "INSERT OR IGNORE INTO schema_migrations (version, applied_at_utc) VALUES ($v, $t);";
            mig.Parameters.AddWithValue("$v", CurrentSchemaVersion);
            mig.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
            await mig.ExecuteNonQueryAsync(cancellationToken);

            _initialized = true;
            _logger.LogInformation("AI Shield SQLite database initialized at {Path} (schema v{Ver})", _options.DatabasePath, CurrentSchemaVersion);
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task<DatabaseHealthResult> CheckHealthAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await EnsureInitializedAsync(cancellationToken);
            await using SqliteConnection conn = await OpenConnectionAsync(cancellationToken);

            // Integrity check (single quick row)
            await using SqliteCommand ic = conn.CreateCommand();
            ic.CommandText = "PRAGMA integrity_check(1);";
            string? integrity = (await ic.ExecuteScalarAsync(cancellationToken))?.ToString();
            if (!string.Equals(integrity, "ok", StringComparison.OrdinalIgnoreCase))
                return new(DatabaseHealthState.Corrupt, _options.DatabasePath, false, 0, $"SQLite integrity check failed: {integrity}");

            // Transactional write test rolled back immediately so valid data is never altered
            await using (SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken))
            {
                await using SqliteCommand wc = conn.CreateCommand();
                wc.Transaction = tx;
                wc.CommandText = "INSERT INTO counters (key, value) VALUES ('__health_probe__', 1) ON CONFLICT(key) DO UPDATE SET value = 1;";
                await wc.ExecuteNonQueryAsync(cancellationToken);
                await tx.RollbackAsync(cancellationToken);
            }

            await using SqliteCommand vc = conn.CreateCommand();
            vc.CommandText = "SELECT COALESCE(MAX(version), 1) FROM schema_migrations;";
            int ver = Convert.ToInt32(await vc.ExecuteScalarAsync(cancellationToken));
            return new(DatabaseHealthState.Healthy, _options.DatabasePath, true, ver, $"Healthy (read/write WAL verified, schema v{ver}).");
        }
        catch (SqliteException sx) when (sx.SqliteErrorCode is 8 or 14)
        {
            return new(DatabaseHealthState.ReadOnlyOrPermissionDenied, _options.DatabasePath, false, 0,
                $"SQLite Error {sx.SqliteErrorCode} (readonly / permission denied): {sx.Message}. Verify AIShieldService owns %ProgramData%\\AIShield\\Database\\security.db and the UI uses %LocalAppData%\\AIShield\\Database\\user.db.");
        }
        catch (SqliteException sx) when (sx.SqliteErrorCode is 11 or 26)
        {
            return new(DatabaseHealthState.Corrupt, _options.DatabasePath, false, 0, $"SQLite database corruption detected (code {sx.SqliteErrorCode}): {sx.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            return new(DatabaseHealthState.ReadOnlyOrPermissionDenied, _options.DatabasePath, false, 0, $"Permission denied accessing {_options.DatabasePath}: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new(DatabaseHealthState.Unavailable, _options.DatabasePath, false, 0, $"Database check failed: {ex.Message}");
        }
    }

    public async Task<(bool Success, string Message)> BackupDatabaseAsync(string destinationPath, CancellationToken cancellationToken = default)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(destinationPath)) return (false, "Invalid backup path.");
            string full = Path.GetFullPath(destinationPath);
            string? dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(full)) File.Delete(full);

            await using SqliteConnection conn = await OpenConnectionAsync(cancellationToken);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "VACUUM INTO $dst;";
            cmd.Parameters.AddWithValue("$dst", full);
            await cmd.ExecuteNonQueryAsync(cancellationToken);
            return (true, $"Database backed up cleanly to {full}.");
        }
        catch (Exception ex) { return (false, $"Backup failed: {ex.Message}"); }
    }
}
