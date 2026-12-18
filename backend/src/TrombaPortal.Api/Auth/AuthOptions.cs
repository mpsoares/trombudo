using Microsoft.Extensions.Options;

namespace TrombaPortal.Api.Auth;

public enum AuthMode
{
    /// <summary>Header-based role bypass for local development. Development environment only.</summary>
    Dev,

    /// <summary>Microsoft Entra ID bearer tokens. No local accounts.</summary>
    EntraId,

    /// <summary>Local accounts with a cookie session. No external identity provider.</summary>
    Local,

    /// <summary>Local accounts and Entra ID side by side.</summary>
    Hybrid
}

public sealed class AuthOptions
{
    public const string SectionName = "Auth";

    public const int MinPasswordLength = 12;
    public const int MaxPasswordLength = 128;

    public bool EnableDevAuth { get; set; }
    public string? BootstrapApiKey { get; set; }
    public EntraIdOptions EntraId { get; set; } = new();

    /// <summary><c>Local | EntraId | Hybrid | Dev</c>. Empty keeps the legacy behaviour: Dev when Development and <see cref="EnableDevAuth"/>, otherwise EntraId.</summary>
    public string? Mode { get; set; }

    public int SessionHours { get; set; } = 12;

    /// <summary>Set the cookie <c>Secure</c> flag. Only switch off for plain-HTTP local development.</summary>
    public bool CookieSecure { get; set; } = true;

    public int LockoutMaxAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 15;

    /// <summary>Used only when no Admin user exists. The account must change this password on first login.</summary>
    public string? BootstrapAdminEmail { get; set; }

    public string? BootstrapAdminPassword { get; set; }

    /// <summary>
    /// Binds the <c>Auth</c> section, then lets the flat environment names (<c>AUTH_MODE</c>, <c>AUTH_SESSION_HOURS</c>, ...) win.
    /// </summary>
    public static AuthOptions Load(IConfiguration configuration)
    {
        var options = new AuthOptions();
        Bind(configuration, options);
        return options;
    }

    public static void Bind(IConfiguration configuration, AuthOptions options)
    {
        configuration.GetSection(SectionName).Bind(options);

        options.Mode = Flat(configuration, "AUTH_MODE") ?? options.Mode;
        options.BootstrapAdminEmail = Flat(configuration, "AUTH_BOOTSTRAP_ADMIN_EMAIL") ?? options.BootstrapAdminEmail;
        options.BootstrapAdminPassword = Flat(configuration, "AUTH_BOOTSTRAP_ADMIN_PASSWORD") ?? options.BootstrapAdminPassword;

        if (int.TryParse(Flat(configuration, "AUTH_SESSION_HOURS"), out var hours)) options.SessionHours = hours;
        if (bool.TryParse(Flat(configuration, "AUTH_COOKIE_SECURE"), out var secure)) options.CookieSecure = secure;
        if (int.TryParse(Flat(configuration, "AUTH_LOCKOUT_MAX_ATTEMPTS"), out var attempts)) options.LockoutMaxAttempts = attempts;
        if (int.TryParse(Flat(configuration, "AUTH_LOCKOUT_MINUTES"), out var minutes)) options.LockoutMinutes = minutes;
    }

    /// <summary>The mode to run in. Throws for an unknown value; <see cref="AuthOptionsValidator"/> reports that at startup.</summary>
    public AuthMode ResolveMode(IHostEnvironment environment)
    {
        if (string.IsNullOrWhiteSpace(Mode))
        {
            return environment.IsDevelopment() && EnableDevAuth ? AuthMode.Dev : AuthMode.EntraId;
        }

        return TryParseMode(Mode, out var mode)
            ? mode
            : throw new InvalidOperationException($"Auth mode '{Mode}' is not valid. Use Local, EntraId, Hybrid or Dev.");
    }

    public static bool TryParseMode(string? value, out AuthMode mode) =>
        Enum.TryParse(value?.Trim(), ignoreCase: true, out mode) && Enum.IsDefined(mode);

    /// <summary>The header bypass only exists in Dev mode and only in the Development environment.</summary>
    public bool IsDevAuthActive(IHostEnvironment environment) =>
        environment.IsDevelopment() && ResolveMode(environment) == AuthMode.Dev;

    public bool IsLocalLoginEnabled(IHostEnvironment environment) =>
        ResolveMode(environment) is AuthMode.Local or AuthMode.Hybrid;

    public bool IsEntraIdEnabled(IHostEnvironment environment) =>
        ResolveMode(environment) is AuthMode.EntraId or AuthMode.Hybrid;

    private static string? Flat(IConfiguration configuration, string key)
    {
        var value = configuration[key];
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}

public sealed class EntraIdOptions
{
    public string Instance { get; set; } = "https://login.microsoftonline.com/";
    public string? TenantId { get; set; }
    public string? ClientId { get; set; }
    public string? Audience { get; set; }
}

/// <summary>Binds <see cref="AuthOptions"/> from the final configuration, so the flat <c>AUTH_*</c> names apply.</summary>
public sealed class AuthOptionsSetup(IConfiguration configuration) : IConfigureOptions<AuthOptions>
{
    public void Configure(AuthOptions options) => AuthOptions.Bind(configuration, options);
}

/// <summary>Fails startup on a configuration that would leave authentication open or unusable.</summary>
public sealed class AuthOptionsValidator(IHostEnvironment environment) : IValidateOptions<AuthOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthOptions options)
    {
        var failures = Check(options, environment);
        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    public static void ThrowIfInvalid(AuthOptions options, IHostEnvironment environment)
    {
        var failures = Check(options, environment);
        if (failures.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" ", failures));
        }
    }

    private static List<string> Check(AuthOptions options, IHostEnvironment environment)
    {
        var failures = new List<string>();

        if (!string.IsNullOrWhiteSpace(options.Mode) && !AuthOptions.TryParseMode(options.Mode, out _))
        {
            failures.Add($"AUTH_MODE '{options.Mode}' is not valid. Use Local, EntraId, Hybrid or Dev.");
        }
        else if (string.Equals(options.Mode?.Trim(), nameof(AuthMode.Dev), StringComparison.OrdinalIgnoreCase)
                 && !environment.IsDevelopment())
        {
            failures.Add($"AUTH_MODE=Dev is only allowed in the Development environment, not {environment.EnvironmentName}.");
        }

        if (options.SessionHours is < 1 or > 24 * 30)
        {
            failures.Add("AUTH_SESSION_HOURS must be between 1 and 720.");
        }

        if (options.LockoutMaxAttempts < 1)
        {
            failures.Add("AUTH_LOCKOUT_MAX_ATTEMPTS must be at least 1.");
        }

        if (options.LockoutMinutes < 1)
        {
            failures.Add("AUTH_LOCKOUT_MINUTES must be at least 1.");
        }

        var hasEmail = !string.IsNullOrWhiteSpace(options.BootstrapAdminEmail);
        var hasPassword = !string.IsNullOrEmpty(options.BootstrapAdminPassword);
        if (hasEmail != hasPassword)
        {
            failures.Add("AUTH_BOOTSTRAP_ADMIN_EMAIL and AUTH_BOOTSTRAP_ADMIN_PASSWORD must be set together.");
        }
        else if (hasPassword && !LocalPasswordPolicy.TryValidate(options.BootstrapAdminPassword!, out var passwordError))
        {
            failures.Add($"AUTH_BOOTSTRAP_ADMIN_PASSWORD is not acceptable: {passwordError}");
        }

        return failures;
    }
}
