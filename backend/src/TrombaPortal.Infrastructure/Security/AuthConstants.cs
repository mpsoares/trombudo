namespace TrombaPortal.Infrastructure.Security;

public static class AuthRoles
{
    public const string Dev = "Dev";
    /// <summary>Decides on licenses only.</summary>
    public const string LicenseAuditor = "LicenseAuditor";
    /// <summary>Decides on vulnerabilities only.</summary>
    public const string AppSecAuditor = "AppSecAuditor";
    /// <summary>Decides on both.</summary>
    public const string Auditor = "Auditor";
    public const string Admin = "Admin";
    public const string Pipeline = "Pipeline";

    public static readonly IReadOnlySet<string> UserRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        Dev,
        LicenseAuditor,
        AppSecAuditor,
        Auditor,
        Admin
    };
}

public static class AuthSchemes
{
    public const string PolicySelector = "TrombaAuth";
    public const string Bearer = "Bearer";
    public const string DevAuth = "DevAuth";
    public const string ApiKey = "ApiKey";

    /// <summary>Cookie session issued by <c>POST /api/v1/auth/login</c> (local accounts).</summary>
    public const string Session = "TrombaSession";
}

public static class AuthPolicies
{
    /// <summary>Any signed-in portal user, even one who still has to change a temporary password.</summary>
    public const string RequireSession = "RequireSession";

    /// <summary>Policy sync: pipeline API keys or signed-in users (who must not still be on a temporary password).</summary>
    public const string RequirePolicyRead = "RequirePolicyRead";
    public const string RequireDev = "RequireDev";
    public const string RequireLicenseAuditor = "RequireLicenseAuditor";
    public const string RequireAppSecAuditor = "RequireAppSecAuditor";
    public const string RequireAiReviewTriage = "RequireAiReviewTriage";

    /// <summary>For endpoints that check the area themselves, with <see cref="AuditorAreas"/>.</summary>
    public const string RequireAnyAuditor = "RequireAnyAuditor";
    public const string RequireAdmin = "RequireAdmin";
    public const string RequirePipeline = "RequirePipeline";
}

public static class AuthHeaders
{
    public const string ApiKey = "X-Api-Key";
    public const string DevRole = "X-Dev-Role";
    public const string DevUser = "X-Dev-User";
}

public static class AuthClaimTypes
{
    public const string ApiKeyId = "tromba:api_key_id";
    public const string ScopedProjectId = "tromba:project_id";
    public const string AuthScheme = "tromba:auth_scheme";
    public const string SecurityStamp = "tromba:security_stamp";
    public const string MustChangePassword = "tromba:must_change_password";
    public const string DisplayName = "tromba:display_name";
}
