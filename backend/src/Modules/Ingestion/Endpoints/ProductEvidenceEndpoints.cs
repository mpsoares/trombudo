using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>The evidence report of a product. It is here because the PDF code is. Rules: <c>plan/specs/cra.md</c>, section 3.4.</summary>
internal static class ProductEvidenceEndpoints
{
    internal static void MapProductEvidenceEndpoints(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet("/api/v1/products/{id:guid}/evidence", GetAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("GetProductEvidence").WithTags("Compliance")
            .WithSummary("The releases, vulnerabilities, cases and approvals of a product in a period, as pdf, html or json. Both days count, in UTC.")
            .Produces(200, contentType: "application/pdf").ProducesValidationProblem().ProducesProblem(404);

    private static async Task<IResult> GetAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, TrombaPortal.Infrastructure.IRegionalSettings regional, CancellationToken ct, string? from = null, string? to = null, string format = ReportFormats.Pdf)
    {
        var errors = new Dictionary<string, string[]>();
        var (first, last) = (Day(from, "from", errors), Day(to, "to", errors));
        if (errors.Count == 0 && first > last) errors["to"] = ["The period ends before it starts."];
        if (format is not (ReportFormats.Pdf or ReportFormats.Html or ReportFormats.Json)) errors["format"] = ["Use pdf, html or json."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var (actor, now) = (user.Identity?.Name ?? "unknown", DateTimeOffset.UtcNow);
        if (await ProductEvidence.LoadAsync(db, id, first, last, actor, now, ct) is not { } evidence) return Results.Problem(statusCode: 404, title: "Product not found");
        var file = ProductEvidenceReport.Render(evidence, format, regional.Locale);

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = "ProductEvidence.Exported", EntityType = nameof(Product), EntityId = id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { from = first, to = last, format }), Timestamp = now
        });
        await db.SaveChangesAsync(ct);

        var name = string.Join('-', string.Concat(evidence.ProductName.ToLowerInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : ' ')).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return Results.File(file, ReportFormats.FileMetadata(format).ContentType, $"{(name.Length == 0 ? "product" : name)}-evidence-{first:yyyy-MM-dd}-{last:yyyy-MM-dd}.{format}");
    }

    private static DateOnly Day(string? value, string field, Dictionary<string, string[]> errors)
    {
        if (DateOnly.TryParseExact(value, "yyyy-MM-dd", out var day) && day.Year is >= 2000 and < 2200) return day;
        errors[field] = ["Enter a day like 2026-12-31."];
        return default;
    }
}
