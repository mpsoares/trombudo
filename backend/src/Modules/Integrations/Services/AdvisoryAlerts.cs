using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// E-mails about the <c>NewAdvisoryAlert</c> events of an Active Scan: one to every contact about all projects, and one to each
/// project owner about their own. Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.6.
/// </summary>
public sealed class AdvisoryAlerts(TrombaDbContext db, EmailSettings settings, EmailReminders email, ILogger<AdvisoryAlerts> logger)
{
    /// <param name="run">The time of the events of this run.</param>
    /// <returns>The number of e-mail groups: the contacts together are one.</returns>
    public async Task<int> EnqueueAsync(DateTimeOffset run, CancellationToken ct)
    {
        var options = await db.AdvisoryAlertSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        // Alerts wait while the mail server is not set up. Those from before e-mail was switched on are never mailed.
        if (options is not { EmailEnabled: true, UpdatedAtUtc: { } since } || settings.State != EmailState.Ready) return 0;
        if (await db.AdvisoryAlertBatches.MaxAsync(b => (DateTimeOffset?)b.CreatedAt, ct) is { } last && last > since) since = last;

        var alerts = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.EventType == DomainEventTypes.NewAdvisoryAlert && (m.CreatedAt > since || m.CreatedAt >= run))
            .Select(m => new { m.CreatedAt, m.PayloadJson }).ToListAsync(ct);
        if (alerts.Count == 0) return 0;
        var ids = alerts.Select(a => JsonSerializer.Deserialize<JsonElement>(a.PayloadJson).GetProperty("findingId").GetGuid()).Distinct().ToArray();
        var findings = await db.Findings.AsNoTracking().Where(f => ids.Contains(f.Id)).Select(f => new { f.Id, f.Project.OwnerEmail }).ToListAsync(ct);

        var contacts = await db.EmailContacts.AsNoTracking().Select(c => c.Address).ToListAsync(ct);
        var groups = new List<(string? Recipient, Guid[] Findings)>();
        if (contacts.Count > 0) groups.Add((null, [.. findings.Select(f => f.Id)]));
        if (options.NotifyProjectOwnerEmail)
            // An owner who is also a contact gets the e-mail about all projects.
            groups.AddRange(findings.GroupBy(f => EmailSettings.NormalizeAddress(f.OwnerEmail)).Where(g => g.Key is not null && !contacts.Contains(g.Key))
                .Select(g => (g.Key, g.Select(f => f.Id).ToArray())));

        foreach (var (recipient, found) in groups.Where(g => g.Findings.Length > 0))
        {
            var batch = new AdvisoryAlertBatch { Id = Guid.NewGuid(), CreatedAt = alerts.Max(a => a.CreatedAt), RecipientEmail = recipient, FindingIds = found };
            db.AdvisoryAlertBatches.Add(batch);
            var id = batch.Id.ToString("N");
            if (recipient is null) await email.QueueAsync(AdvisoryAlertSource.KindName, id, id, ct);
            else email.QueueForSource(AdvisoryAlertSource.KindName, id);
        }
        // The batches and the e-mails are saved together, so nothing is mailed twice and nothing is lost.
        await db.SaveChangesAsync(ct);
        logger.LogInformation("Advisory alerts: {Alerts} alerts queued for {Groups} groups of recipients.", ids.Length, groups.Count);
        return groups.Count;
    }
}

internal sealed class AdvisoryAlertSource(TrombaDbContext db, IRegionalSettings? regional = null) : IEmailReminderSource
{
    internal const string KindName = "NewAdvisories";

    public string Kind => KindName;

    public async Task<EmailReminder?> FindAsync(string sourceId, CancellationToken ct)
    {
        var id = Guid.ParseExact(sourceId, "N");
        if (await db.AdvisoryAlertBatches.AsNoTracking().FirstOrDefaultAsync(b => b.Id == id, ct) is not { } batch
            || await db.AdvisoryAlertSettings.AsNoTracking().FirstOrDefaultAsync(ct) is not { EmailEnabled: true } options
            || batch.RecipientEmail is not null && !options.NotifyProjectOwnerEmail) return null;

        // Only what is still open, and for an owner only what is still theirs.
        var open = (await db.Findings.AsNoTracking()
                .Where(f => batch.FindingIds.Contains(f.Id) && f.Status == FindingStatus.Open && !f.Project.IsArchived)
                .Select(f => new { f.ProjectId, f.Severity, f.IsKev, f.Project.Origin, f.Project.OwnerEmail }).ToListAsync(ct))
            .Where(f => batch.RecipientEmail is null || EmailSettings.NormalizeAddress(f.OwnerEmail) == batch.RecipientEmail).ToList();
        if (open.Count == 0) return null;

        var pt = regional?.Locale?.Language == "pt-PT";
        int Of(FindingSeverity severity) => open.Count(f => f.Severity == severity);
        var projects = open.Select(f => f.ProjectId).Distinct().Count();
        var vendors = open.Where(f => f.Origin == ProjectOrigin.ThirdParty).Select(f => f.ProjectId).Distinct().Count();
        var kev = open.Count(f => f.IsKev);
        return pt
            ? new("novas vulnerabilidades no seu software", $"""
                Novas vulnerabilidades em componentes já registados, sem uma nova análise.

                Críticas: {Of(FindingSeverity.Critical)}
                Altas: {Of(FindingSeverity.High)}
                Médias: {Of(FindingSeverity.Medium)}
                Baixas: {Of(FindingSeverity.Low)}
                Sem gravidade conhecida: {Of(FindingSeverity.Unknown)}

                Com exploração ativa conhecida: {kev}
                Projetos afetados: {projects} (de fornecedores: {vendors})
                """, "lista", "/findings", batch.RecipientEmail)
            : new("new vulnerabilities in your software", $"""
                New vulnerabilities affect components that are already on record. No new scan was needed to find them.

                Critical: {Of(FindingSeverity.Critical)}
                High: {Of(FindingSeverity.High)}
                Medium: {Of(FindingSeverity.Medium)}
                Low: {Of(FindingSeverity.Low)}
                Severity not known: {Of(FindingSeverity.Unknown)}

                Known to be exploited: {kev}
                Affected projects: {projects} (from vendors: {vendors})
                """, "list", "/findings", batch.RecipientEmail);
    }
}
