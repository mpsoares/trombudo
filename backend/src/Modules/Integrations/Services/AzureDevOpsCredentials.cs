using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class AzureDevOpsCredentials(IDataProtectionProvider provider)
{
    private const string Prefix = "dp:v1:";

    public static bool IsSecure(string? url) =>
        Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0
        && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    private IDataProtector Protector(ProjectAzureDevOpsIntegration config) =>
        provider.CreateProtector("TrombaPortal.AzureDevOps.Pat.v1", config.Id.ToString("N"),
            config.OrganizationUrl.TrimEnd('/'));

    private IDataProtector PrCommentProtector(ProjectAzureDevOpsIntegration config) =>
        provider.CreateProtector("TrombaPortal.AzureDevOps.PrCommentPat.v1", config.Id.ToString("N"),
            config.OrganizationUrl.TrimEnd('/'));

    public string Protect(ProjectAzureDevOpsIntegration config, string token) =>
        Prefix + Protector(config).Protect(token);

    public string ProtectPrComment(ProjectAzureDevOpsIntegration config, string token) =>
        Prefix + PrCommentProtector(config).Protect(token);

    public string? Read(ProjectAzureDevOpsIntegration config)
    {
        if (!IsSecure(config.OrganizationUrl))
            throw new InvalidOperationException("Azure DevOps requires an HTTPS organization URL.");
        if (string.IsNullOrEmpty(config.PersonalAccessToken)) return null;
        if (!config.PersonalAccessToken.StartsWith(Prefix, StringComparison.Ordinal))
            throw new CryptographicException("Unprotected Azure DevOps credential.");
        return Protector(config).Unprotect(config.PersonalAccessToken[Prefix.Length..]);
    }

    public string? ReadPrComment(ProjectAzureDevOpsIntegration config)
    {
        if (!IsSecure(config.OrganizationUrl))
            throw new InvalidOperationException("Azure DevOps requires an HTTPS organization URL.");
        if (string.IsNullOrEmpty(config.PrCommentPersonalAccessToken))
            return Read(config);
        if (!config.PrCommentPersonalAccessToken.StartsWith(Prefix, StringComparison.Ordinal))
            throw new CryptographicException("Unprotected Azure DevOps PR comment credential.");
        return PrCommentProtector(config).Unprotect(config.PrCommentPersonalAccessToken[Prefix.Length..]);
    }

    // Upgrade existing secrets once, without changing incident approval timestamps.
    public async Task ProtectExistingAsync(TrombaDbContext db, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var rows = await db.ProjectAzureDevOpsIntegrations.FromSqlInterpolated($"""
            SELECT * FROM project_azure_devops_integrations
            WHERE "PersonalAccessToken" IS NOT NULL AND "PersonalAccessToken" <> ''
            AND "PersonalAccessToken" NOT LIKE {Prefix + "%"} FOR UPDATE
            """).ToListAsync(ct);
        foreach (var row in rows)
            row.PersonalAccessToken = Protect(row, row.PersonalAccessToken!);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }
}
