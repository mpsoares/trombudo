using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;

namespace TrombaOperator;

// A dedicated random Compose secret, independent of portal and recovery credentials.
public sealed class LocalPassword
{
    public sealed record Input(string Password);
    private readonly Queue<DateTimeOffset> failures = new();
    private readonly byte[] digest;

    private LocalPassword(string file)
    {
        var password = File.ReadAllText(file).Trim();
        if (password.Length < 16) throw new InvalidOperationException("The local password must have at least 16 characters.");
        digest = SHA256.HashData(Encoding.UTF8.GetBytes(password));
    }

    public static AccessSettings Register(WebApplicationBuilder builder)
    {
        var config = builder.Configuration;
        if (config["OPERATOR_MODE"] != "Compose" || !builder.Environment.IsDevelopment()
            || config.GetSection("Access").Exists() || config["POLICY_FOLDER"] is not { Length: > 0 }
            || !int.TryParse(config["Local:Port"], out var port) || port is < 1 or > 65535)
            throw new InvalidOperationException("Local password access requires an isolated Compose Development profile.");
        var file = config["Local:PasswordFile"] ?? throw new InvalidOperationException("Missing local secret.");
        var audit = config["Local:AuditFolder"] ?? throw new InvalidOperationException("Missing local audit volume.");
        var settings = new AccessSettings($"http://127.0.0.1:{port}", "", "", "", null, file, "", audit);
        var services = builder.Services;
        services.AddSingleton(new LocalPassword(file));
        services.AddSingleton(settings);
        services.AddSingleton<IAccessAudit, AccessAudit>();
        services.AddSingleton<FleetBudget>();
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
        {
            options.Cookie.Name = $"TrombaLocalOperator-{port}";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
            options.SlidingExpiration = false;
            options.ExpireTimeSpan = TimeSpan.FromHours(4);
        });
        return settings;
    }

    private int Check(string? password, DateTimeOffset now)
    {
        lock (failures)
        {
            while (failures.TryPeek(out var first) && first <= now.AddMinutes(-1)) failures.Dequeue();
            if (failures.Count >= 5) return 429;
            if (password is { Length: >= 16 and <= 1024 } &&
                CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(Encoding.UTF8.GetBytes(password))))
            {
                failures.Clear();
                return 204;
            }
            failures.Enqueue(now);
            return 401;
        }
    }

    public static async Task<IResult> LoginAsync(HttpContext context, Input input)
    {
        if (context.RequestServices.GetService<LocalPassword>() is not { } service) return Results.NotFound();
        var status = service.Check(input.Password, DateTimeOffset.UtcNow);
        if (status == 204) context.User = OperatorAccess.Principal("local-owner", ["Owner"]);
        if (!await OperatorAccess.Audit(context, "LocalPassword", status == 204 ? "accepted" : "denied"))
            return Results.StatusCode(503);
        if (status == 204)
            await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, context.User);
        return Results.StatusCode(status);
    }
}
