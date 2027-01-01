using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class EmailEndpoints
{
    private const int MaxContacts = 20;

    internal static void MapEmail(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/email/status", StatusAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("GetEmailStatus").WithTags("Email").Produces<EmailStatusResponse>();

        var contacts = endpoints.MapGroup("/api/v1/admin/email-contacts").RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Email");
        contacts.MapGet("", ListAsync).WithName("ListEmailContacts").Produces<EmailContactResponse[]>();
        contacts.MapPost("", CreateAsync).WithName("CreateEmailContact").Produces<EmailContactResponse>(201).ProducesValidationProblem().ProducesProblem(409);
        contacts.MapDelete("/{id:guid}", DeleteAsync).WithName("DeleteEmailContact").Produces(204).ProducesProblem(404);
        contacts.MapPost("/{id:guid}/test", TestAsync).WithName("SendTestEmail").Produces(200)
            .ProducesProblem(404).ProducesProblem(409).ProducesProblem(429).ProducesProblem(502);
    }

    private sealed record Counts(int Retrying, int Failed, string? LastError);

    private static async Task<IResult> StatusAsync(ClaimsPrincipal user, EmailSettings settings, TrombaDbContext db, CancellationToken ct)
    {
        var since = DateTimeOffset.UtcNow.AddDays(-30);
        // A row that was sent can hold a note in LastError, so only the others count.
        var counts = await db.Database.SqlQuery<Counts>($"""
            SELECT count(*) FILTER (WHERE "Status" <> 'DeadLetter')::int AS "Retrying",
                   count(*) FILTER (WHERE "Status" = 'DeadLetter')::int AS "Failed",
                   (array_agg("LastError" ORDER BY "CreatedAt" DESC, "Id"))[1] AS "LastError"
            FROM outbox_messages
            WHERE "EventType" = 'EmailReminder' AND "Status" <> 'Sent' AND "LastError" IS NOT NULL AND "CreatedAt" >= {since}
            """).SingleAsync(ct);
        var reviewers = await db.Users.Where(u => u.IsActive && u.Role != UserRole.Dev).Select(u => new { u.Role, u.EmailReviews }).ToListAsync(ct);
        var nobodyIsTold = Enum.GetValues<SuppressionTargetType>().Where(user.CanDecide).Any(type =>
            reviewers.Where(r => r.Role.CanDecide(type)).ToList() is { Count: > 0 } inArea && !inArea.Any(r => r.EmailReviews));
        return Results.Ok(new EmailStatusResponse(settings.State, await db.EmailContacts.CountAsync(ct), counts.Retrying, counts.Failed, counts.LastError, nobodyIsTold));
    }

    private static async Task<IResult> ListAsync(TrombaDbContext db, CancellationToken ct) =>
        Results.Ok(await db.EmailContacts.AsNoTracking().OrderBy(c => c.Name).ThenBy(c => c.Address)
            .Select(c => new EmailContactResponse(c.Id, c.Name, c.Address, c.CreatedAt)).ToArrayAsync(ct));

    private static async Task<IResult> CreateAsync(CreateEmailContactRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = request.Name?.Trim() ?? "";
        if (name.Length is 0 or > 200 || name.Any(char.IsControl)) errors["name"] = ["Enter a name of at most 200 characters."];
        var address = EmailSettings.NormalizeAddress(request.Address);
        if (address is null) errors["address"] = ["Enter exactly one e-mail address, such as security@example.com."];
        if (errors.Count == 0 && await db.EmailContacts.CountAsync(ct) >= MaxContacts)
            errors["address"] = [$"There can be at most {MaxContacts} contacts. Use a shared mailbox for more people."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var contact = new EmailContact { Id = Guid.NewGuid(), Name = name, Address = address!, CreatedAt = DateTimeOffset.UtcNow };
        db.EmailContacts.Add(contact);
        Audit(db, user, "EmailContact.Created", contact.Id);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(statusCode: 409, title: "This address is a contact already");
        }
        return Results.Created($"/api/v1/admin/email-contacts/{contact.Id}", new EmailContactResponse(contact.Id, name, contact.Address, contact.CreatedAt));
    }

    private static async Task<IResult> DeleteAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        if (await db.EmailContacts.FindAsync([id], ct) is not { } contact) return NotFound();
        db.EmailContacts.Remove(contact);
        Audit(db, user, "EmailContact.Deleted", id);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> TestAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, EmailSettings settings, EmailSender sender,
        IMemoryCache cache, TrombaPortal.Infrastructure.IRegionalSettings regional, CancellationToken ct)
    {
        if (await db.EmailContacts.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct) is not { } contact) return NotFound();
        if (settings.State != EmailState.Ready) return Results.Problem(statusCode: 409, title: "E-mail is not set up in this installation");
        var key = $"email-test:{id:N}";
        if (cache.TryGetValue(key, out _)) return Results.Problem(statusCode: 429, title: "Wait a minute before the next test e-mail to this contact");
        cache.Set(key, true, TimeSpan.FromMinutes(1));

        string? error = null;
        try
        {
            var pt = regional.Locale?.Language == "pt-PT";
            await sender.SendAsync(Guid.NewGuid(), contact.Name, contact.Address, pt ? "Tromba Portal: email de teste" : "Tromba Portal: test e-mail", pt ? """
                Este é um teste do Tromba Portal. É um contacto para vulnerabilidades exploradas e prazos legais.

                Não é necessário tomar qualquer medida.
                """ : """
                This is a test of the Tromba Portal. You are a contact for exploited vulnerabilities and legal deadlines.

                There is nothing to do.
                """, ct);
        }
        catch (EmailException ex)
        {
            error = ex.Message;
        }
        Audit(db, user, "EmailContact.TestSent", id, error);
        await db.SaveChangesAsync(ct);
        return error is null ? Results.Ok() : Results.Problem(statusCode: 502, title: "The test e-mail was not sent", detail: $"The test e-mail was not sent: {error}.");
    }

    private static IResult NotFound() => Results.Problem(statusCode: 404, title: "Contact not found");

    // Without the address, which would otherwise stay in the log after the contact is removed.
    private static void Audit(TrombaDbContext db, ClaimsPrincipal user, string action, Guid id, string? error = null) => db.AuditLogs.Add(new AuditLog
    {
        Id = Guid.NewGuid(), Actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown",
        Action = action, EntityType = nameof(EmailContact), EntityId = id.ToString(),
        DetailsJson = JsonSerializer.Serialize(error is null ? new { } : (object)new { error }), Timestamp = DateTimeOffset.UtcNow
    });
}
