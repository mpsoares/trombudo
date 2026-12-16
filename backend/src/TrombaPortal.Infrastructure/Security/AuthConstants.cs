namespace TrombaPortal.Infrastructure.Security;

public static class AuthRoles
{
    public const string Dev = "Dev";
    public const string Auditor = "Auditor";
    public const string Admin = "Admin";
    public const string Pipeline = "Pipeline";

    public static readonly IReadOnlySet<string> UserRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        Dev,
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
}

public static class AuthPolicies
{
    public const string RequireDev = "RequireDev";
    public const string RequireAuditor = "RequireAuditor";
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
}
