using System.Security.Cryptography;

namespace AIShield.Core.Security;

/// <summary>
/// Strong salted PBKDF2-SHA256 parental PIN hashing with constant-time comparison.
/// </summary>
public static class ParentalPinHasher
{
    private const int Iterations = 100_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    public static (string HashBase64, string SaltBase64) HashPin(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin) || pin.Length < 4 || pin.Length > 16)
            throw new ArgumentException("PIN must be between 4 and 16 characters.", nameof(pin));
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(pin, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public static bool VerifyPin(string pin, string storedHashBase64, string storedSaltBase64)
    {
        if (string.IsNullOrWhiteSpace(pin) || string.IsNullOrWhiteSpace(storedHashBase64) || string.IsNullOrWhiteSpace(storedSaltBase64))
            return false;
        try
        {
            byte[] expected = Convert.FromBase64String(storedHashBase64);
            byte[] salt = Convert.FromBase64String(storedSaltBase64);
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(pin, salt, Iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }
}
