using System.Net.Mail;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>Who the company is. Rules: <c>plan/specs/company-profile.md</c>.</summary>
internal static class CompanyProfileEndpoints
{
    private const string Route = "/api/v1/company-profile";

    internal static void MapCompanyProfile(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(Route, async (TrombaDbContext db, CancellationToken ct) => Results.Ok(ToResponse(await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct))))
            .RequireAuthorization(AuthPolicies.RequireDev).WithTags("Company")
            .WithName("GetCompanyProfile").Produces<CompanyProfileResponse>();
        endpoints.MapPut(Route, SaveAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Company")
            .WithName("SaveCompanyProfile").Produces<CompanyProfileResponse>().ProducesValidationProblem().ProducesProblem(409);
    }

    private static async Task<IResult> SaveAsync(SaveCompanyProfileRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var (name, website, email) = (CraInput.Clean(request.Name), CraInput.Clean(request.Website), CraInput.Clean(request.ContactEmail));
        var errors = new Dictionary<string, string[]>();
        if (name is null or { Length: > 200 }) errors["name"] = ["Enter the company name, with at most 200 characters."];
        if (website is not null && !IsWebAddress(website))
            errors["website"] = ["Enter an address such as https://example.com, without a user name or password and with at most 500 characters."];
        if (email is not null && !IsEmail(email)) errors["contactEmail"] = ["Enter exactly one e-mail address, such as security@example.com."];
        if (website is null && email is null) errors["contactEmail"] = ["Enter a contact e-mail or a website. An SBOM needs one of them."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var profile = await db.CompanyProfiles.FirstOrDefaultAsync(ct);
        var before = profile is null ? null : new { profile.Name, profile.Website, profile.ContactEmail };
        if (profile is null) db.CompanyProfiles.Add(profile = new CompanyProfile());
        var now = DateTimeOffset.UtcNow;
        (profile.Name, profile.Website, profile.ContactEmail, profile.UpdatedBy, profile.UpdatedAtUtc) = (name!, website, email, AuditLogger.GetActor(user), now);
        AuditLogger.AddEntry(db, user, "CompanyProfile.Updated", nameof(CompanyProfile), profile.Id,
            new { before, after = new { profile.Name, profile.Website, profile.ContactEmail } }, now);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(statusCode: 409, title: "Someone else entered the company details", detail: "Reload the page and make your change again.");
        }
        return Results.Ok(ToResponse(profile));
    }

    private static CompanyProfileResponse ToResponse(CompanyProfile? p) => new(p?.Name, p?.Website, p?.ContactEmail, p?.UpdatedBy, p?.UpdatedAtUtc);

    private static bool IsWebAddress(string text) =>
        text.Length <= 500 && !text.Any(char.IsWhiteSpace) && Uri.TryCreate(text, UriKind.Absolute, out var uri)
        && uri.Scheme is "http" or "https" && uri.Host.Length > 0 && uri.UserInfo.Length == 0;

    /// <summary>One plain address: a display name, a comment or a second address makes the parsed one differ from the text.</summary>
    private static bool IsEmail(string text) =>
        text.Length <= 254 && !text.Any(char.IsWhiteSpace) && MailAddress.TryCreate(text, out var mail) && mail.Address == text && mail.Host.Contains('.');
}
