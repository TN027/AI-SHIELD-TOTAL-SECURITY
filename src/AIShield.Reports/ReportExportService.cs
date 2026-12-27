using System.Text;
using System.Text.Json;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.Extensions.DependencyInjection;

namespace AIShield.Reports;

/// <summary>
/// Exports authentic AI Shield Total Security reports to RFC-4180 CSV and
/// valid standalone PDF 1.4 documents (zero external paid PDF dependencies),
/// with automatic sensitive-data redaction.
/// </summary>
public sealed class ReportExportService
{
    public string ExportActivityCsv(string filePath, IEnumerable<ActivityLogEntry> entries)
    {
        EnsureParentDir(filePath);
        StringBuilder sb = new();
        sb.AppendLine("TimestampUtc,Category,Severity,Title,Details,RelatedPath");
        foreach (ActivityLogEntry e in entries)
        {
            sb.AppendLine(string.Join(',',
                CsvCell(e.TimestampUtc.ToString("O")),
                CsvCell(e.Category.ToString()),
                CsvCell(e.Severity.ToString()),
                CsvCell(PathGuard.RedactSensitiveText(e.Title)),
                CsvCell(PathGuard.RedactSensitiveText(e.Details)),
                CsvCell(PathGuard.RedactSensitiveText(e.RelatedPath))));
        }

        File.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        return filePath;
    }

    public string ExportSecurityPdf(
        string filePath,
        SecuritySummaryStats summary,
        IReadOnlyList<ScanReport> scans,
        IReadOnlyList<ActivityLogEntry> activities)
    {
        EnsureParentDir(filePath);
        List<string> lines =
        [
            $"{AIShieldPaths.ProductName} v{AIShieldPaths.CurrentVersion} - Security Report",
            AIShieldPaths.Tagline,
            $"Generated: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}",
            "------------------------------------------------------------------------",
            $"Total Scans: {summary.TotalScans}   Threats Detected: {summary.TotalThreatsDetected}   Quarantined/Blocked: {summary.QuarantinedOrBlocked}   Repaired: {summary.SuccessfullyRepairedFiles}",
            "------------------------------------------------------------------------",
            "RECENT SCANS:"
        ];

        foreach (ScanReport s in scans.Take(12))
        {
            lines.Add($"  {s.StartedAtUtc.LocalDateTime:yyyy-MM-dd HH:mm} | {s.ScanType,-14} | {s.Status,-20} | Scanned:{s.FilesScanned} Threats:{s.ThreatsDetected} Skipped:{s.FilesSkipped}");
        }

        lines.Add("------------------------------------------------------------------------");
        lines.Add("RECENT SECURITY ACTIVITY:");
        foreach (ActivityLogEntry a in activities.Take(22))
        {
            string title = Truncate(PathGuard.RedactSensitiveText(a.Title), 36);
            string detail = Truncate(PathGuard.RedactSensitiveText(a.Details), 48);
            lines.Add($"  {a.TimestampUtc.LocalDateTime:MM-dd HH:mm} [{a.Severity,-8}] {title} - {detail}");
        }

        lines.Add("------------------------------------------------------------------------");
        lines.Add("Note: No antivirus guarantees detection of every threat.");

        byte[] pdf = BuildMinimalPdf14(lines);
        File.WriteAllBytes(filePath, pdf);
        return filePath;
    }

    private static byte[] BuildMinimalPdf14(IReadOnlyList<string> lines)
    {
        StringBuilder stream = new();
        stream.AppendLine("BT");
        stream.AppendLine("/F1 10 Tf");
        stream.AppendLine("40 760 Td");
        stream.AppendLine("14 TL");
        foreach (string line in lines.Take(50))
        {
            stream.Append('(').Append(EscapePdfText(line)).AppendLine(") Tj T*");
        }
        stream.AppendLine("ET");
        byte[] contentBytes = Encoding.ASCII.GetBytes(stream.ToString());

        List<string> objects =
        [
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
            $"4 0 obj\n<< /Length {contentBytes.Length} >>\nstream\n{stream}endstream\nendobj\n",
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n"
        ];

        StringBuilder pdf = new();
        pdf.Append("%PDF-1.4\n");
        List<int> offsets = [0];
        foreach (string obj in objects)
        {
            offsets.Add(Encoding.ASCII.GetByteCount(pdf.ToString()));
            pdf.Append(obj);
        }

        int xrefOffset = Encoding.ASCII.GetByteCount(pdf.ToString());
        pdf.Append($"xref\n0 {objects.Count + 1}\n");
        pdf.Append("0000000000 65535 f \n");
        foreach (int off in offsets.Skip(1)) pdf.Append($"{off:D10} 00000 n \n");
        pdf.Append($"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xrefOffset}\n%%EOF\n");
        return Encoding.ASCII.GetBytes(pdf.ToString());
    }

    private static string EscapePdfText(string s)
    {
        StringBuilder sb = new(s.Length);
        foreach (char c in s)
        {
            char safe = c is >= ' ' and <= '~' ? c : '?';
            if (safe is '\\' or '(' or ')') sb.Append('\\');
            sb.Append(safe);
        }
        return sb.ToString();
    }

    private static string CsvCell(string value)
        => "\"" + (value ?? string.Empty).Replace("\"", "\"\"") + "\"";

    private static string Truncate(string s, int max)
        => s.Length <= max ? s : s[..max] + "...";

    private static void EnsureParentDir(string path)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    }
}

public sealed class PrivacyDataService
{
    private readonly ISettingsStore _settings;
    private readonly IActivityRepository _activity;
    private readonly IScanHistoryRepository _scans;
    private readonly IQuarantineRepository _quarantine;
    private readonly ICleanerHistoryRepository _cleaner;

    public PrivacyDataService(
        ISettingsStore settings,
        IActivityRepository activity,
        IScanHistoryRepository scans,
        IQuarantineRepository quarantine,
        ICleanerHistoryRepository cleaner)
    {
        _settings = settings;
        _activity = activity;
        _scans = scans;
        _quarantine = quarantine;
        _cleaner = cleaner;
    }

    public async Task<string> ExportPersonalDataJsonAsync(string filePath, CancellationToken ct = default)
    {
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var bundle = new
        {
            Product = AIShieldPaths.ProductName,
            Version = AIShieldPaths.CurrentVersion,
            ExportedAtUtc = DateTimeOffset.UtcNow,
            Note = "Zero external API keys are used. Internal vault encryption key remains protected by Windows DPAPI.",
            Settings = await _settings.LoadAsync(ct),
            ScanReports = await _scans.GetRecentReportsAsync(100, ct),
            QuarantineMetadata = await _quarantine.GetAllAsync(ct),
            CleanerHistory = await _cleaner.GetRecentAsync(100, ct),
            ActivityLogs = await _activity.GetRecentAsync(500, null, ct)
        };

        await File.WriteAllTextAsync(filePath, JsonSerializer.Serialize(bundle, new JsonSerializerOptions { WriteIndented = true }), ct);
        return filePath;
    }

    public async Task ClearHistoryAsync(CancellationToken ct = default)
    {
        await _activity.ClearAllAsync(ct);
        await _scans.ClearAllAsync(ct);
        await _cleaner.ClearAllAsync(ct);
    }
}

public static class ReportsServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldReports(this IServiceCollection services)
    {
        services.AddSingleton<ReportExportService>();
        services.AddSingleton<PrivacyDataService>();
        return services;
    }
}
