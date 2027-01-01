using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using OtpNet;

namespace TrombaOperator;

public sealed class EmergencyAccess(AccessSettings settings, TimeProvider clock)
{
    public sealed record Credentials(string Password, string Code);
    private readonly SemaphoreSlim gate = new(1);
    private readonly Queue<DateTimeOffset> attempts = new();
    private readonly PasswordHasher<string> hasher = new();
    private long used = -1;
    private string? previousVersion;

    private (string Hash, byte[] Seed, string Version)? Read()
    {
        try
        {
            var hash = File.ReadAllText(settings.PasswordFile).Trim();
            var seed = Base32Encoding.ToBytes(File.ReadAllText(settings.SeedFile).Trim());
            if (seed.Length < 20 || hash.Length == 0) return null;
            var version = Convert.ToHexString(HMACSHA256.HashData(seed, Encoding.UTF8.GetBytes(hash)));
            return (hash, seed, version);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    public bool Current(string version) => Read()?.Version == version;

    public static Task<IResult> LoginAsync(HttpContext ctx, Credentials credentials, EmergencyAccess service) =>
        service.Login(ctx, credentials);

    private async Task<IResult> Login(HttpContext ctx, Credentials input)
    {
        await gate.WaitAsync(ctx.RequestAborted);
        try
        {
            var now = clock.GetUtcNow();
            while (attempts.TryPeek(out var first) && first <= now.AddMinutes(-5)) attempts.Dequeue();
            if (attempts.Count >= 5) return await Reject(ctx, 429);
            attempts.Enqueue(now);
            if (Read() is not { } keys) return await Reject(ctx, 403);
            if (previousVersion != keys.Version)
            {
                if (!await OperatorAccess.Audit(ctx, "EmergencyCredentials", previousVersion == null ? "loaded" : "rotated"))
                    return Results.StatusCode(503);
                previousVersion = keys.Version;
            }
            if (input.Password is not { Length: > 0 and <= 1024 } || input.Code is not { Length: 6 } ||
                !ValidPassword(keys.Hash, input.Password) ||
                !new Totp(keys.Seed).VerifyTotp(now.UtcDateTime, input.Code, out var step, new VerificationWindow(1, 0)) ||
                step <= used)
                return await Reject(ctx, 403);

            used = step;
            var principal = OperatorAccess.Principal("local:emergency", ["Owner"]);
            ((ClaimsIdentity)principal.Identity!).AddClaim(new("emergencyVersion", keys.Version));
            ctx.User = principal;
            if (!await OperatorAccess.Audit(ctx, "Emergency", "accepted")) return Results.StatusCode(503);
            await ctx.SignInAsync(principal, new AuthenticationProperties
            {
                IssuedUtc = now, ExpiresUtc = now.AddMinutes(15), AllowRefresh = false
            });
            return Results.NoContent();
        }
        finally { gate.Release(); }
    }

    private bool ValidPassword(string hash, string password)
    {
        try { return hasher.VerifyHashedPassword("emergency", hash, password) != PasswordVerificationResult.Failed; }
        catch (FormatException) { return false; }
    }

    private static async Task<IResult> Reject(HttpContext ctx, int status) =>
        await OperatorAccess.Audit(ctx, "Emergency", status == 429 ? "limited" : "denied")
            ? Results.Problem(statusCode: status) : Results.StatusCode(503);
}
