using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using Microsoft.Data.Sqlite;

namespace AIShield.Infrastructure;

public sealed class SqliteScanCacheRepository : IScanCacheRepository
{
    private readonly SqliteDatabase _db;
    public SqliteScanCacheRepository(SqliteDatabase db) => _db = db;

    public async Task<Dictionary<string, ScanCacheEntry>> LoadAllAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT file_path, size_bytes, last_write_ticks, sha256, engine_version, definition_version, ai_model_version, verdict, cached_at_utc FROM scan_cache;";
        Dictionary<string, ScanCacheEntry> map = new(StringComparer.OrdinalIgnoreCase);
        await using SqliteDataReader r = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await r.ReadAsync(cancellationToken))
        {
            string path = r.GetString(0);
            map[path] = new ScanCacheEntry(
                path, r.GetInt64(1), r.GetInt64(2), r.GetString(3),
                r.GetString(4), r.GetString(5), r.GetString(6),
                (ThreatVerdict)r.GetInt32(7), DateTimeOffset.Parse(r.GetString(8)));
        }
        return map;
    }

    public async Task UpsertBatchAsync(IReadOnlyCollection<ScanCacheEntry> entries, CancellationToken cancellationToken = default)
    {
        if (entries.Count == 0) return;
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken);
        foreach (ScanCacheEntry e in entries)
        {
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO scan_cache (file_path, size_bytes, last_write_ticks, sha256, engine_version, definition_version, ai_model_version, verdict, cached_at_utc)
                VALUES ($p, $s, $lw, $sha, $ev, $dv, $av, $v, $ca)
                ON CONFLICT(file_path) DO UPDATE SET
                    size_bytes=excluded.size_bytes, last_write_ticks=excluded.last_write_ticks, sha256=excluded.sha256,
                    engine_version=excluded.engine_version, definition_version=excluded.definition_version,
                    ai_model_version=excluded.ai_model_version, verdict=excluded.verdict, cached_at_utc=excluded.cached_at_utc;
                """;
            cmd.Parameters.AddWithValue("$p", e.FilePath);
            cmd.Parameters.AddWithValue("$s", e.SizeBytes);
            cmd.Parameters.AddWithValue("$lw", e.LastWriteUtcTicks);
            cmd.Parameters.AddWithValue("$sha", e.Sha256);
            cmd.Parameters.AddWithValue("$ev", e.EngineVersion);
            cmd.Parameters.AddWithValue("$dv", e.DefinitionVersion);
            cmd.Parameters.AddWithValue("$av", e.AiModelVersion);
            cmd.Parameters.AddWithValue("$v", (int)e.Verdict);
            cmd.Parameters.AddWithValue("$ca", e.CachedAtUtc.ToString("O"));
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }
        await tx.CommitAsync(cancellationToken);
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await _db.OpenConnectionAsync(cancellationToken);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scan_cache;";
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }
}
