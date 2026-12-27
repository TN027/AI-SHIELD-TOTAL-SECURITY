using System.Text.Json;
using AIShield.Core.Models;
using Microsoft.Data.Sqlite;

namespace AIShield.Infrastructure;

public interface IWaterReminderStore
{
    Task<WaterReminderSettings> LoadSettingsAsync(CancellationToken ct = default);
    Task SaveSettingsAsync(WaterReminderSettings settings, CancellationToken ct = default);
    Task AddIntakeAsync(int amountMl, string source, DateTimeOffset? atUtc = null, CancellationToken ct = default);
    Task<HydrationDailySummary> GetDailySummaryAsync(DateOnly date, CancellationToken ct = default);
    Task<bool> UndoLastEntryAsync(DateOnly date, CancellationToken ct = default);
    Task ResetDayAsync(DateOnly date, CancellationToken ct = default);
}

public interface IPendingNotificationStore
{
    Task EnqueueAsync(PendingUserNotification notif, CancellationToken ct = default);
    Task<IReadOnlyList<PendingUserNotification>> DequeuePendingAsync(int limit = 25, CancellationToken ct = default);
}

public sealed class SqliteWaterReminderStore : IWaterReminderStore
{
    private const string Key = "water_reminder_v1";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly SqliteDatabase _db;

    public SqliteWaterReminderStore(SqliteDatabase db) => _db = db;

    public async Task<WaterReminderSettings> LoadSettingsAsync(CancellationToken ct = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT json_value FROM water_reminder_settings WHERE key = $k LIMIT 1;";
        cmd.Parameters.AddWithValue("$k", Key);
        object? raw = await cmd.ExecuteScalarAsync(ct);
        if (raw is string json && !string.IsNullOrWhiteSpace(json))
            return JsonSerializer.Deserialize<WaterReminderSettings>(json, JsonOpts) ?? new WaterReminderSettings();
        return new WaterReminderSettings();
    }

    public async Task SaveSettingsAsync(WaterReminderSettings settings, CancellationToken ct = default)
    {
        var errs = settings.Validate();
        if (errs.Count > 0) throw new ArgumentException(string.Join(" ", errs));
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO water_reminder_settings (key, json_value, updated_at_utc) VALUES ($k, $v, $t) ON CONFLICT(key) DO UPDATE SET json_value=excluded.json_value, updated_at_utc=excluded.updated_at_utc;";
        cmd.Parameters.AddWithValue("$k", Key);
        cmd.Parameters.AddWithValue("$v", JsonSerializer.Serialize(settings, JsonOpts));
        cmd.Parameters.AddWithValue("$t", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task AddIntakeAsync(int amountMl, string source, DateTimeOffset? atUtc = null, CancellationToken ct = default)
    {
        if (amountMl is < 1 or > 5000) throw new ArgumentOutOfRangeException(nameof(amountMl));
        DateTimeOffset ts = atUtc ?? DateTimeOffset.UtcNow;
        string localDate = ts.ToLocalTime().ToString("yyyy-MM-dd");
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO hydration_logs (id, recorded_at_utc, local_date, amount_ml, source) VALUES ($id, $ts, $d, $a, $s);";
        cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
        cmd.Parameters.AddWithValue("$ts", ts.ToString("O"));
        cmd.Parameters.AddWithValue("$d", localDate);
        cmd.Parameters.AddWithValue("$a", amountMl);
        cmd.Parameters.AddWithValue("$s", string.IsNullOrWhiteSpace(source) ? "Manual" : source);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<HydrationDailySummary> GetDailySummaryAsync(DateOnly date, CancellationToken ct = default)
    {
        WaterReminderSettings s = await LoadSettingsAsync(ct);
        string dateKey = date.ToString("yyyy-MM-dd");
        List<HydrationLogEntry> entries = [];
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, recorded_at_utc, local_date, amount_ml, source FROM hydration_logs WHERE local_date = $d ORDER BY recorded_at_utc DESC;";
        cmd.Parameters.AddWithValue("$d", dateKey);
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            entries.Add(new(r.GetString(0), DateTimeOffset.Parse(r.GetString(1)), r.GetString(2), r.GetInt32(3), r.GetString(4)));
        int total = entries.Sum(e => e.AmountMl);
        double pct = s.DailyGoalMl > 0 ? Math.Round(Math.Min(100.0, total * 100.0 / s.DailyGoalMl), 1) : 0;
        return new(dateKey, total, s.DailyGoalMl, pct, entries);
    }

    public async Task<bool> UndoLastEntryAsync(DateOnly date, CancellationToken ct = default)
    {
        string dateKey = date.ToString("yyyy-MM-dd");
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM hydration_logs WHERE id = (SELECT id FROM hydration_logs WHERE local_date = $d ORDER BY recorded_at_utc DESC LIMIT 1);";
        cmd.Parameters.AddWithValue("$d", dateKey);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task ResetDayAsync(DateOnly date, CancellationToken ct = default)
    {
        string dateKey = date.ToString("yyyy-MM-dd");
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM hydration_logs WHERE local_date = $d;";
        cmd.Parameters.AddWithValue("$d", dateKey);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

public sealed class SqlitePendingNotificationStore : IPendingNotificationStore
{
    private readonly SqliteDatabase _db;
    public SqlitePendingNotificationStore(SqliteDatabase db) => _db = db;

    public async Task EnqueueAsync(PendingUserNotification n, CancellationToken ct = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR IGNORE INTO pending_notifications (id, created_at_utc, kind, title, message, threat_name, engine, target, action_taken, delivered)
            VALUES ($id, $t, $k, $ti, $m, $tn, $en, $tg, $ac, 0);
            """;
        cmd.Parameters.AddWithValue("$id", n.Id);
        cmd.Parameters.AddWithValue("$t", n.CreatedAtUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$k", n.Kind);
        cmd.Parameters.AddWithValue("$ti", n.Title);
        cmd.Parameters.AddWithValue("$m", n.Message);
        cmd.Parameters.AddWithValue("$tn", (object?)n.ThreatName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$en", (object?)n.Engine ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$tg", (object?)n.Target ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ac", (object?)n.ActionTaken ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<PendingUserNotification>> DequeuePendingAsync(int limit = 25, CancellationToken ct = default)
    {
        List<PendingUserNotification> list = [];
        await using SqliteConnection conn = await _db.OpenConnectionAsync(ct);
        await using SqliteCommand sel = conn.CreateCommand();
        sel.CommandText = "SELECT id, created_at_utc, kind, title, message, threat_name, engine, target, action_taken FROM pending_notifications WHERE delivered = 0 ORDER BY created_at_utc ASC LIMIT $l;";
        sel.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 100));
        await using (SqliteDataReader r = await sel.ExecuteReaderAsync(ct))
        {
            while (await r.ReadAsync(ct))
            {
                list.Add(new(
                    r.GetString(0), DateTimeOffset.Parse(r.GetString(1)), r.GetString(2), r.GetString(3), r.GetString(4),
                    r.IsDBNull(5) ? null : r.GetString(5), r.IsDBNull(6) ? null : r.GetString(6),
                    r.IsDBNull(7) ? null : r.GetString(7), r.IsDBNull(8) ? null : r.GetString(8)));
            }
        }
        if (list.Count > 0)
        {
            await using SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using SqliteCommand upd = conn.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE pending_notifications SET delivered = 1 WHERE id = $id;";
            var p = upd.Parameters.Add("$id", SqliteType.Text);
            foreach (var n in list) { p.Value = n.Id; await upd.ExecuteNonQueryAsync(ct); }
            await tx.CommitAsync(ct);
        }
        return list;
    }
}
