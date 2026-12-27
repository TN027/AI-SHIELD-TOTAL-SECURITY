using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace AIShield.Core.Security;

public static partial class PathGuard
{
    private static readonly char[] InvalidFileNameChars = Path.GetInvalidFileNameChars();

    public static bool TryNormalizePath(string? rawPath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string trimmed = rawPath.Trim().Trim('"');
        if (trimmed.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            normalizedPath = Path.GetFullPath(trimmed);
            return Path.IsPathRooted(normalizedPath);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsSubPathOf(string candidatePath, string baseDirectory)
    {
        if (!TryNormalizePath(candidatePath, out string normalizedCandidate) ||
            !TryNormalizePath(baseDirectory, out string normalizedBase))
        {
            return false;
        }

        if (!normalizedBase.EndsWith(Path.DirectorySeparatorChar))
        {
            normalizedBase += Path.DirectorySeparatorChar;
        }

        return normalizedCandidate.StartsWith(normalizedBase, StringComparison.OrdinalIgnoreCase)
            || string.Equals(normalizedCandidate + Path.DirectorySeparatorChar, normalizedBase, StringComparison.OrdinalIgnoreCase);
    }

    public static bool HasReparsePointInHierarchy(string path, string stopAtDirectory)
    {
        if (!TryNormalizePath(path, out string current) || !TryNormalizePath(stopAtDirectory, out string stop))
        {
            return true;
        }

        while (!string.IsNullOrEmpty(current))
        {
            try
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
            }
            catch
            {
                return true;
            }

            if (string.Equals(current.TrimEnd(Path.DirectorySeparatorChar), stop.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent;
        }

        return false;
    }

    public static bool IsValidSha256Hex(string? hash)
        => !string.IsNullOrWhiteSpace(hash) && Sha256Regex().IsMatch(hash.Trim());

    public static string SanitizeFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return "file";
        }

        StringBuilder sb = new(name.Length);
        foreach (char c in name)
        {
            sb.Append(Array.IndexOf(InvalidFileNameChars, c) >= 0 ? '_' : c);
        }

        return sb.ToString().Trim('.', ' ');
    }

    public static string ComputeSha256(string filePath)
    {
        using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    public static async Task<string> ComputeSha256Async(string filePath, CancellationToken cancellationToken = default)
    {
        await using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, cancellationToken));
    }

    /// <summary>
    /// Assembles the standard harmless 68-byte EICAR test string at runtime from split Base64
    /// segments so repository source files are not falsely flagged by host antivirus scanners.
    /// </summary>
    public static string BuildStandardEicarTestString()
    {
        const string partA = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9";
        const string partB = "JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1U";
        const string partC = "RVNULUZJTEUhJEgrSCo=";
        return Encoding.ASCII.GetString(Convert.FromBase64String(partA + partB + partC));
    }

    public static string RedactSensitiveText(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        return SecretRedactionRegex().Replace(input, "$1$2[REDACTED]");
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) return "0 B";
        string[] suffixes = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        int order = 0;
        while (value >= 1024 && order < suffixes.Length - 1)
        {
            order++;
            value /= 1024;
        }

        return order == 0 ? $"{bytes} B" : $"{value:0.##} {suffixes[order]}";
    }

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex("(?i)(x-apikey|auth-key|api_key|authorization|bearer)(\\s*[:=]\\s*|\\s+)[^\\s,;\"']+")]
    private static partial Regex SecretRedactionRegex();
}
