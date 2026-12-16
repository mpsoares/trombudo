namespace TrombaPortal.Api.Auth;

public sealed class AuthOptions
{
    public const string SectionName = "Auth";

    public bool EnableDevAuth { get; set; }
    public string? BootstrapApiKey { get; set; }
    public EntraIdOptions EntraId { get; set; } = new();
}

public sealed class EntraIdOptions
{
    public string Instance { get; set; } = "https://login.microsoftonline.com/";
    public string? TenantId { get; set; }
    public string? ClientId { get; set; }
    public string? Audience { get; set; }
}
