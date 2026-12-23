using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Net.Http.Headers;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

internal static class PolicySyncEndpoints
{
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static IEndpointRouteBuilder MapPolicySyncEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/policy", GetPolicyAsync)
            .RequireAuthorization(AuthPolicies.RequirePolicyRead)
            .WithName("GetEffectivePolicy")
            .WithTags("Governance")
            .Produces<EffectivePolicyResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status304NotModified)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> GetPolicyAsync(
        HttpContext httpContext,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        string? project = null,
        CancellationToken ct = default)
    {
        var (projectId, normalizedSlug, error) = await PolicyProjectScope.ResolveAsync(user, db, project, ct);
        if (error is not null) return error;

        var scopeKey = normalizedSlug ?? "__global__";
        if (!policyCache.TryGet<CachedPolicySnapshot>(scopeKey, out var snapshot) || snapshot is null)
        {
            var now = DateTimeOffset.UtcNow;

            var licenseRows = await db.LicensePolicies
                .AsNoTracking()
                .Where(p => p.ProjectId == null || (projectId != null && p.ProjectId == projectId.Value))
                .ToListAsync(ct);

            // Project-specific license rule overrides global rule for the same SPDX ID.
            var mergedLicenses = new Dictionary<string, EffectiveLicenseRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in licenseRows.Where(r => r.ProjectId is null))
            {
                mergedLicenses[row.SpdxId] = new EffectiveLicenseRule(
                    row.SpdxId,
                    row.Decision,
                    Scope: "Global",
                    row.UpdatedAt);
            }
            foreach (var row in licenseRows.Where(r => r.ProjectId is not null))
            {
                mergedLicenses[row.SpdxId] = new EffectiveLicenseRule(
                    row.SpdxId,
                    row.Decision,
                    Scope: "Project",
                    row.UpdatedAt);
            }

            var licenseRules = mergedLicenses.Values
                .OrderBy(r => r.SpdxId, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var suppressionRows = await db.Suppressions
                .AsNoTracking()
                .Where(s =>
                    s.Status == SuppressionStatus.Approved &&
                    s.ExpiresAt > now &&
                    (s.ProjectId == null || (projectId != null && s.ProjectId == projectId.Value)))
                .OrderBy(s => s.TargetType)
                .ThenBy(s => s.TargetValue)
                .ThenBy(s => s.ExpiresAt)
                .ToListAsync(ct);

            var activeSuppressions = suppressionRows
                .Select(s => new EffectiveSuppressionRule(
                    s.Id,
                    s.TargetType,
                    s.TargetValue,
                    s.ReasonType,
                    s.Justification,
                    s.ExpiresAt,
                    Scope: s.ProjectId is null ? "Global" : "Project"))
                .ToList();

            var payload = new EffectivePolicyResponse(
                ProjectSlug: normalizedSlug,
                ProjectId: projectId,
                LicenseRules: licenseRules,
                Suppressions: activeSuppressions);

            var canonicalBytes = JsonSerializer.SerializeToUtf8Bytes(payload, CanonicalJsonOptions);
            var hashHex = Convert.ToHexStringLower(SHA256.HashData(canonicalBytes))[..32];
            var etag = new EntityTagHeaderValue($"\"{hashHex}\"");

            snapshot = new CachedPolicySnapshot(payload, etag);

            var cacheExpiry = now.Add(PolicyCache.DefaultTtl);
            if (activeSuppressions.Count > 0)
            {
                var earliestExpiry = activeSuppressions.Min(s => s.ExpiresAt);
                if (earliestExpiry < cacheExpiry)
                {
                    cacheExpiry = earliestExpiry;
                }
            }

            if (cacheExpiry > now)
            {
                policyCache.Set(scopeKey, snapshot, cacheExpiry);
            }
        }

        httpContext.Response.Headers.ETag = snapshot.ETag.ToString();
        httpContext.Response.Headers.CacheControl = $"private, max-age={(int)PolicyCache.DefaultTtl.TotalSeconds}";

        var ifNoneMatch = httpContext.Request.GetTypedHeaders().IfNoneMatch;
        if (ifNoneMatch is { Count: > 0 } &&
            ifNoneMatch.Any(tag => tag.Equals(EntityTagHeaderValue.Any) || tag.Compare(snapshot.ETag, useStrongComparison: false)))
        {
            return Results.StatusCode(StatusCodes.Status304NotModified);
        }

        return Results.Ok(snapshot.Payload);
    }

    private sealed record CachedPolicySnapshot(EffectivePolicyResponse Payload, EntityTagHeaderValue ETag);
}
