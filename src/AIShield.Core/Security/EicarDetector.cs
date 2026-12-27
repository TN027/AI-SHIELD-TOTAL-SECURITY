using System.Security.Cryptography;

namespace AIShield.Core.Security;

/// <summary>
/// Content-only detector for the official harmless EICAR antivirus test file specification.
/// Accepts either the exact 68-byte standard sequence OR 69..128 bytes where bytes 68..end
/// are strictly ASCII whitespace (space, tab, CR, LF), matching the official EICAR standard.
/// Never uses filenames or literal EICAR strings in source code.
/// </summary>
public static class EicarDetector
{
    public const int StandardLength = 68;
    public const int MaxSpecLength = 128;
    public const string StandardSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    public static bool IsOfficialEicarContent(ReadOnlySpan<byte> data, out bool hasTrailingWhitespace)
    {
        hasTrailingWhitespace = false;
        if (data.Length < StandardLength || data.Length > MaxSpecLength) return false;

        string prefixSha = Convert.ToHexStringLower(SHA256.HashData(data[..StandardLength]));
        if (!string.Equals(prefixSha, StandardSha256, StringComparison.OrdinalIgnoreCase)) return false;

        for (int i = StandardLength; i < data.Length; i++)
        {
            byte b = data[i];
            if (b is not (0x20 or 0x09 or 0x0D or 0x0A)) return false;
            hasTrailingWhitespace = true;
        }
        return true;
    }

    public static bool IsOfficialEicarFile(string filePath, out bool hasTrailingWhitespace)
    {
        hasTrailingWhitespace = false;
        try
        {
            FileInfo fi = new(filePath);
            if (!fi.Exists || fi.Length < StandardLength || fi.Length > MaxSpecLength) return false;
            byte[] buf = new byte[fi.Length];
            using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int read = 0;
            while (read < buf.Length)
            {
                int n = fs.Read(buf, read, buf.Length - read);
                if (n <= 0) break;
                read += n;
            }
            return read == buf.Length && IsOfficialEicarContent(buf, out hasTrailingWhitespace);
        }
        catch { return false; }
    }
}
