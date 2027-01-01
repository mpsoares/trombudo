using System.Globalization;
using System.Linq.Expressions;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Services;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Api;

/// <summary>
/// E-mails to auditors and Admins about suppression requests and licenses that wait for a decision in their area,
/// and to requesters when their suppression requests are decided or their reports finish (after 2 min) or fail.
/// Lives in the API project because it spans accounts, governance, reports, and e-mail.
/// Rules: <c>plan/specs/email-users.md</c>, section 3, and <c>auditor-roles.md</c>, section 3.7.
/// </summary>
public sealed class ReviewEmails(TrombaDbContext db, EmailSettings settings, EmailSender sender, IConfiguration configuration,
    IMemoryCache cache, TimeProvider clock, TrombaPortal.Infrastructure.IRegionalSettings? regional = null) : IUserEmailSender
{
    private const string LicensesChecked = "review-emails-licenses-checked";
    private static readonly TimeSpan RequestInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan LicenseInterval = TimeSpan.FromHours(24);
    private static readonly TimeSpan DecisionInterval = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan ReportMinimumDuration = TimeSpan.FromMinutes(2);

    private enum MailKind { Requests, Licenses, Decisions, Report }

    /// <summary>What the outbox holds: no address and nothing about the content.</summary>
    private sealed record Payload(MailKind Kind, Guid UserId, Guid MailId);

    private sealed record MailContent(string Subject, string Text, string LinkPrompt, string FallbackLine, string Path);

    private static Expression<Func<User, bool>> IsReviewer => u => u.IsActive && u.EmailReviews && u.Role != UserRole.Dev;

    private sealed record Reviewer(Guid Id, UserRole Role);

    public string EventType => DomainEventTypes.UserEmail;

    /// <param name="checkLicenses">Look for undecided licenses even if that was done in the last hour. It reads all packages in use.</param>
    /// <returns>The number of queued e-mails.</returns>
    public async Task<int> EnqueueAsync(bool checkLicenses, CancellationToken ct)
    {
        // Without a way to tell someone, nothing is marked, and it is mailed later.
        if (settings.State != EmailState.Ready) return 0;

        var queued = 0;
        var reviewers = await db.Users.AsNoTracking().Where(IsReviewer).Select(u => new Reviewer(u.Id, u.Role)).ToListAsync(ct);
        if (reviewers.Count > 0)
        {
            queued += await EnqueueRequestsAsync(reviewers, ct);
            if (checkLicenses || !cache.TryGetValue(LicensesChecked, out _))
            {
                queued += await EnqueueLicensesAsync([.. reviewers.Where(r => r.Role.CanDecideLicenses()).Select(r => r.Id)], ct);
                cache.Set(LicensesChecked, true, TimeSpan.FromHours(1));
            }
        }

        queued += await EnqueueDecisionsAsync(ct);
        queued += await EnqueueReportsAsync(ct);
        return queued;
    }

    private async Task<int> EnqueueRequestsAsync(List<Reviewer> reviewers, CancellationToken ct)
    {
        var requests = await Waiting().Where(s => s.ReviewMailId == null).Select(s => new { s.Id, s.TargetType, s.RequestedByUserId }).ToListAsync(ct);
        // One that nobody in its area is told about stays unmarked, so it is mailed once somebody can be told.
        var pairs = (from request in requests
                     from reviewer in reviewers
                     where request.RequestedByUserId != reviewer.Id && reviewer.Role.CanDecide(request.TargetType)
                     select (RequestId: request.Id, ReviewerId: reviewer.Id)).ToList();
        var recipients = pairs.Select(p => p.ReviewerId).Distinct().ToList();
        if (recipients.Count == 0 || await WasMailedAsync(MailKind.Requests, RequestInterval, ct)) return 0;

        var (mailId, ids) = (Guid.NewGuid(), pairs.Select(p => p.RequestId).Distinct().ToArray());
        // The marks and the e-mails are saved together, so nothing is mailed twice and nothing is lost.
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.Suppressions.Where(s => ids.Contains(s.Id)).ExecuteUpdateAsync(s => s.SetProperty(x => x.ReviewMailId, mailId), ct);
        Queue(MailKind.Requests, recipients, mailId);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return recipients.Count;
    }

    private async Task<int> EnqueueLicensesAsync(List<Guid> reviewers, CancellationToken ct)
    {
        var undecided = await UndecidedLicenses.LoadAsync(db, ct);
        var mailed = await db.LicenseReviewMails.ToListAsync(ct);
        db.LicenseReviewMails.RemoveRange(mailed.Where(m => !undecided.Contains(m.Key)));
        var added = undecided.Except(mailed.Select(m => m.Key)).ToList();
        var isDue = added.Count > 0 && reviewers.Count > 0 && !await WasMailedAsync(MailKind.Licenses, LicenseInterval, ct);
        if (isDue)
        {
            var mailId = Guid.NewGuid();
            db.LicenseReviewMails.AddRange(added.Select(key => new LicenseReviewMail { Key = key, MailId = mailId }));
            Queue(MailKind.Licenses, reviewers, mailId);
        }
        await db.SaveChangesAsync(ct);
        return isDue ? reviewers.Count : 0;
    }

    private async Task<int> EnqueueDecisionsAsync(CancellationToken ct)
    {
        var decided = await db.Suppressions.AsNoTracking()
            .Where(s => s.DecisionMailId == null
                && s.RequestedByUserId != null
                && s.RequestedFromBranch == null
                && (s.Status == SuppressionStatus.Approved || s.Status == SuppressionStatus.Rejected))
            .Select(s => new { s.Id, UserId = s.RequestedByUserId!.Value, s.RequestedBy, s.ReviewedBy })
            .ToListAsync(ct);
        if (decided.Count == 0) return 0;

        var userIds = decided.Select(d => d.UserId).Distinct().ToArray();
        var users = await db.Users.AsNoTracking()
            .Where(u => userIds.Contains(u.Id) && u.IsActive && u.EmailDecisions)
            .Select(u => new { u.Id, u.Email })
            .ToDictionaryAsync(u => u.Id, ct);

        var queued = 0;
        var now = clock.GetUtcNow();
        foreach (var group in decided.GroupBy(d => d.UserId))
        {
            if (!users.TryGetValue(group.Key, out var user)) continue;
            var ids = group
                .Where(d => !IsSelfDecided(d.RequestedBy, d.ReviewedBy, user.Email))
                .Select(d => d.Id)
                .ToArray();
            if (ids.Length == 0) continue;

            var userPrefix = UserKey(MailKind.Decisions, user.Id);
            if (await WasMailedPrefixAsync(userPrefix, DecisionInterval, ct)) continue;

            var mailId = Guid.NewGuid();
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            await db.Suppressions.Where(s => ids.Contains(s.Id)).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecisionMailId, mailId), ct);
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.UserEmail,
                DeduplicationKey = $"{userPrefix}{mailId:N}",
                PayloadJson = JsonSerializer.Serialize(new Payload(MailKind.Decisions, user.Id, mailId)),
                CreatedAt = now,
                NextAttemptAt = now
            });
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            queued++;
        }
        return queued;
    }

    private async Task<int> EnqueueReportsAsync(CancellationToken ct)
    {
        var candidates = await db.ReportArtifacts.AsNoTracking()
            .Where(r => r.MailId == null
                && r.RequestedByUserId != null
                && (r.Status == ReportArtifactStatuses.Failed || r.Status == ReportArtifactStatuses.Completed))
            .Select(r => new { r.Id, UserId = r.RequestedByUserId!.Value, r.Status, r.CreatedAtUtc, r.CompletedAtUtc })
            .ToListAsync(ct);

        var eligible = candidates
            .Where(r => r.Status == ReportArtifactStatuses.Failed
                || (r.CompletedAtUtc is { } done && done - r.CreatedAtUtc > ReportMinimumDuration))
            .ToList();
        if (eligible.Count == 0) return 0;

        var userIds = eligible.Select(r => r.UserId).Distinct().ToArray();
        var allowedUsers = (await db.Users.AsNoTracking()
            .Where(u => userIds.Contains(u.Id) && u.IsActive && u.EmailReports)
            .Select(u => u.Id)
            .ToListAsync(ct)).ToHashSet();

        var queued = 0;
        var now = clock.GetUtcNow();
        foreach (var report in eligible)
        {
            if (!allowedUsers.Contains(report.UserId)) continue;
            var mailId = Guid.NewGuid();
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            await db.ReportArtifacts.Where(r => r.Id == report.Id).ExecuteUpdateAsync(r => r.SetProperty(x => x.MailId, mailId), ct);
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.UserEmail,
                DeduplicationKey = $"{Key(MailKind.Report)}{mailId:N}:{report.UserId:N}",
                PayloadJson = JsonSerializer.Serialize(new Payload(MailKind.Report, report.UserId, mailId)),
                CreatedAt = now,
                NextAttemptAt = now
            });
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            queued++;
        }
        return queued;
    }

    public async Task<bool> SendAsync(OutboxMessage message, CancellationToken ct)
    {
        var payload = JsonSerializer.Deserialize<Payload>(message.PayloadJson)!;
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == payload.UserId && u.IsActive, ct);
        if (user is null) return false;

        var content = payload.Kind switch
        {
            MailKind.Requests when user.EmailReviews && user.Role != UserRole.Dev => await RequestsAsync(user, payload.MailId, ct),
            MailKind.Licenses when user.EmailReviews && user.Role.CanDecideLicenses() => await LicensesAsync(payload.MailId, ct),
            MailKind.Decisions when user.EmailDecisions => await DecisionsAsync(user, payload.MailId, ct),
            MailKind.Report when user.EmailReports => await ReportAsync(user, payload.MailId, ct),
            _ => null
        };
        if (content is null) return false;

        var address = EmailSettings.NormalizeAddress(user.Email) ?? throw new EmailException("Address not usable", isPermanent: true);
        var link = PortalAddress.From(configuration) is { } portal
            ? $"{content.LinkPrompt}: {portal}{content.Path}"
            : content.FallbackLine;
        await sender.SendAsync(message.Id, "", address, $"Tromba Portal: {content.Subject}", $"""
            {content.Text}

            {link}

            {(regional?.Locale?.Language == "pt-PT" ? "Inicie sessão no portal para consultar os detalhes. Pode desativar estes avisos em E-mails." : "This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under \"E-mails\" at the top.")}
            """, ct);
        return true;
    }

    private async Task<MailContent?> RequestsAsync(User reviewer, Guid mailId, CancellationToken ct)
    {
        var types = Enum.GetValues<SuppressionTargetType>().Where(t => reviewer.Role.CanDecide(t)).ToArray();
        var waiting = Waiting().Where(s => types.Contains(s.TargetType));
        var added = await waiting.Where(s => s.ReviewMailId == mailId).Select(s => s.RequestedByUserId).ToListAsync(ct);
        if (added.All(requester => requester == reviewer.Id)) return null;
        if (regional?.Locale?.Language == "pt-PT")
            return new("pedidos de supressão para revisão", $"""
                Novos desde o último email: {added.Count}. Total em espera: {await waiting.CountAsync(ct)}.

                Até à aprovação do pedido, o problema permanece aberto e pode bloquear compilações.
                """, "Abrir fila", "Consulte a fila no portal.", "/suppressions");
        return new("suppression requests to review", $"""
            New since the last e-mail: {added.Count}. Waiting in total: {await waiting.CountAsync(ct)}.

            Until a request is approved, its finding stays open and can fail builds.
            """, "Open the queue", "Open the portal to see the queue.", "/suppressions");
    }

    private async Task<MailContent?> LicensesAsync(Guid mailId, CancellationToken ct)
    {
        var keys = await db.LicenseReviewMails.AsNoTracking().Where(m => m.MailId == mailId).Select(m => m.Key).ToListAsync(ct);
        keys = [.. keys.Intersect(await UndecidedLicenses.LoadAsync(db, ct))];
        if (keys.Count == 0) return null;
        var packages = keys.Count(UndecidedLicenses.IsPackage);
        if (regional?.Locale?.Language == "pt-PT")
            return new("licenças para revisão", $"""
                Novos itens sem regra de aprovação ou rejeição desde o último email:

                Licenças: {keys.Count - packages}
                Pacotes sem licença conhecida: {packages}

                As compilações continuam, mas a utilização ainda não foi aprovada.
                """, "Abrir lista", "Consulte a lista no portal.", "/licenses?view=approvals&permission=Pending");
        return new("licenses to review", $"""
            New since the last e-mail, without a rule that approves or denies them:

            Licenses: {keys.Count - packages}
            Packages without a known license: {packages}

            Builds go on, but nobody has decided whether you may use them.
            """, "Open the list", "Open the portal to see the list.", "/licenses?view=approvals&permission=Pending");
    }

    private async Task<MailContent?> DecisionsAsync(User requester, Guid mailId, CancellationToken ct)
    {
        var rows = await db.Suppressions.AsNoTracking()
            .Where(s => s.DecisionMailId == mailId && s.RequestedByUserId == requester.Id && s.RequestedFromBranch == null)
            .Select(s => new { s.Status, s.RequestedBy, s.ReviewedBy })
            .ToListAsync(ct);

        var eligible = rows.Where(s => !IsSelfDecided(s.RequestedBy, s.ReviewedBy, requester.Email)).ToList();
        var approved = eligible.Count(s => s.Status == SuppressionStatus.Approved);
        var rejected = eligible.Count(s => s.Status == SuppressionStatus.Rejected);
        if (approved + rejected == 0) return null;

        if (regional?.Locale?.Language == "pt-PT")
            return new("decisão sobre os seus pedidos de supressão", $"Aprovados: {approved}. Rejeitados: {rejected}.",
                "Consultar motivos", "Consulte os motivos no portal.", "/findings");
        return new("your suppression requests were decided",
            $"Approved: {approved}. Rejected: {rejected}.",
            "Open the portal to see the reasons",
            "Open the portal to see the reasons.",
            "/findings");
    }

    private async Task<MailContent?> ReportAsync(User requester, Guid mailId, CancellationToken ct)
    {
        var report = await db.ReportArtifacts.AsNoTracking()
            .FirstOrDefaultAsync(r => r.MailId == mailId && r.RequestedByUserId == requester.Id, ct);
        if (report is null || report.Status is not (ReportArtifactStatuses.Completed or ReportArtifactStatuses.Failed))
            return null;

        var locale = regional?.Locale;
        var requestedAt = locale?.Timestamp(report.CreatedAtUtc) ?? report.CreatedAtUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        if (locale?.Language == "pt-PT")
        {
            var ready = report.Status == ReportArtifactStatuses.Completed;
            return new(ready ? "relatório disponível" : "falha ao criar o relatório",
                ready ? $"O relatório pedido em {requestedAt} está disponível." : $"Não foi possível criar o relatório pedido em {requestedAt}.",
                "Abrir relatórios", "Consulte os seus relatórios no portal.", "/reports");
        }
        return report.Status == ReportArtifactStatuses.Completed
            ? new("your report is ready",
                $"A report that you requested on {requestedAt} is ready.",
                "Open your reports",
                "Open the portal to see your reports.",
                "/reports")
            : new("your report failed",
                $"A report that you requested on {requestedAt} could not be created.",
                "Open your reports",
                "Open the portal to see your reports.",
                "/reports");
    }

    private static bool IsSelfDecided(string requestedBy, string? reviewedBy, string userEmail) =>
        !string.IsNullOrWhiteSpace(reviewedBy)
        && (string.Equals(reviewedBy, userEmail, StringComparison.OrdinalIgnoreCase)
            || string.Equals(reviewedBy, requestedBy, StringComparison.OrdinalIgnoreCase));

    private IQueryable<Suppression> Waiting()
    {
        var now = clock.GetUtcNow();
        return db.Suppressions.AsNoTracking().Where(s => s.Status == SuppressionStatus.Pending && s.ExpiresAt > now);
    }

    private Task<bool> WasMailedAsync(MailKind kind, TimeSpan interval, CancellationToken ct) =>
        WasMailedPrefixAsync(Key(kind), interval, ct);

    private Task<bool> WasMailedPrefixAsync(string prefix, TimeSpan interval, CancellationToken ct)
    {
        var since = clock.GetUtcNow() - interval;
        return db.OutboxMessages.AnyAsync(m => m.EventType == DomainEventTypes.UserEmail && m.DeduplicationKey!.StartsWith(prefix) && m.CreatedAt > since, ct);
    }

    private void Queue(MailKind kind, List<Guid> users, Guid mailId)
    {
        var now = clock.GetUtcNow();
        db.OutboxMessages.AddRange(users.Select(id => new OutboxMessage
        {
            Id = Guid.NewGuid(), EventType = DomainEventTypes.UserEmail, DeduplicationKey = $"{Key(kind)}{mailId:N}:{id:N}",
            PayloadJson = JsonSerializer.Serialize(new Payload(kind, id, mailId)), CreatedAt = now, NextAttemptAt = now
        }));
    }

    private static string Key(MailKind kind) => $"{DomainEventTypes.UserEmail}:{kind}:";
    private static string UserKey(MailKind kind, Guid userId) => $"{DomainEventTypes.UserEmail}:{kind}:{userId:N}:";
}
