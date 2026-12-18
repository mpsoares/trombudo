using System.Security.Cryptography;

namespace TrombaPortal.Api.Auth;

public static class LocalPasswordPolicy
{
    private const string GeneratedAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    public static bool TryValidate(string? password, out string error)
    {
        if (string.IsNullOrEmpty(password) || password.Length < AuthOptions.MinPasswordLength)
        {
            error = $"Password must be at least {AuthOptions.MinPasswordLength} characters.";
            return false;
        }

        // The hasher is deliberately slow, so an unbounded password would be a cheap way to burn CPU.
        if (password.Length > AuthOptions.MaxPasswordLength)
        {
            error = $"Password must be at most {AuthOptions.MaxPasswordLength} characters.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    /// <summary>A random temporary password for an admin to hand over. It is never stored or logged in clear text.</summary>
    public static string GenerateTemporary(int length = 20) =>
        RandomNumberGenerator.GetString(GeneratedAlphabet, length);
}
