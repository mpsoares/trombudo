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
/// E-mails to auditors and Admins about suppression requests and licenses that wait for a decision in their area. It is in the API project because it
/// needs accounts, governance and e-mail. Rules: <c>plan/specs/email-users.md</c>, section 3, and <c>auditor-roles.md</c>, section 3.7.
/// </summary>
public sealed class ReviewEmails(TrombaDbContext db, EmailSettings settings, EmailSender sender, IConfiguration configuration,
    IMemoryCache cache, TimeProvider clock) : IUserEmailSender
{
    private const string LicensesChecked = "review-emails-licenses-checked";
    private static readonly TimeSpan RequestInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan LicenseInterval = TimeSpan.FromHours(24);

    private enum MailKind { Requests, Licenses }

    /// <summary>What the outbox holds: no address and nothing about the content.</summary>
    private sealed record Payload(MailKind Kind, Guid UserId, Guid MailId);

    private static Expression<Func<User, bool>> IsReviewer => u => u.IsActive && u.EmailReviews && u.Role != UserRole.Dev;

    private sealed record Reviewer(Guid Id, UserRole Role);

    public string EventType => DomainEventTypes.UserEmail;

    /// <param name="checkLicenses">Look for undecided licenses even if that was done in the last hour. It reads all packages in use.</param>
    /// <returns>The number of queued e-mails.</returns>
    public async Task<int> EnqueueAsync(bool checkLicenses, CancellationToken ct)
    {
        // Without a way to tell someone, nothing is marked, and it is mailed later.
        if (settings.State != EmailState.Ready) return 0;
        var reviewers = await db.Users.AsNoTracking().Where(IsReviewer).Select(u => new Reviewer(u.Id, u.Role)).ToListAsync(ct);
        if (reviewers.Count == 0) return 0;

        var queued = await EnqueueRequestsAsync(reviewers, ct);
        if (checkLicenses || !cache.TryGetValue(LicensesChecked, out _))
        {
            queued += await EnqueueLicensesAsync([.. reviewers.Where(r => r.Role.CanDecideLicenses()).Select(r => r.Id)], ct);
            cache.Set(LicensesChecked, true, TimeSpan.FromHours(1));
        }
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

    public async Task<bool> SendAsync(OutboxMessage message, CancellationToken ct)
    {
        var payload = JsonSerializer.Deserialize<Payload>(message.PayloadJson)!;
        var user = await db.Users.AsNoTracking().Where(IsReviewer).FirstOrDefaultAsync(u => u.Id == payload.UserId, ct);
        if (user is null) return false;
        var content = payload.Kind == MailKind.Requests ? await RequestsAsync(user, payload.MailId, ct)
            : user.Role.CanDecideLicenses() ? await LicensesAsync(payload.MailId, ct) : null;
        if (content is not var (subject, text, target, path)) return false;

        var address = EmailSettings.NormalizeAddress(user.Email) ?? throw new EmailException("Address not usable", isPermanent: true);
        var link = PortalAddress.From(configuration) is { } portal ? $"Open the {target}: {portal}{path}" : $"Open the portal to see the {target}.";
        await sender.SendAsync(message.Id, "", address, $"Tromba Portal: {subject}", $"""
            {text}

            {link}

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """, ct);
        return true;
    }

    private async Task<(string Subject, string Text, string Target, string Path)?> RequestsAsync(User reviewer, Guid mailId, CancellationToken ct)
    {
        var types = Enum.GetValues<SuppressionTargetType>().Where(t => reviewer.Role.CanDecide(t)).ToArray();
        var waiting = Waiting().Where(s => types.Contains(s.TargetType));
        var added = await waiting.Where(s => s.ReviewMailId == mailId).Select(s => s.RequestedByUserId).ToListAsync(ct);
        if (added.All(requester => requester == reviewer.Id)) return null;
        return ("suppression requests to review", $"""
            New since the last e-mail: {added.Count}. Waiting in total: {await waiting.CountAsync(ct)}.

            Until a request is approved, its finding stays open and can fail builds.
            """, "queue", "/suppressions");
    }

    private async Task<(string Subject, string Text, string Target, string Path)?> LicensesAsync(Guid mailId, CancellationToken ct)
    {
        var keys = await db.LicenseReviewMails.AsNoTracking().Where(m => m.MailId == mailId).Select(m => m.Key).ToListAsync(ct);
        keys = [.. keys.Intersect(await UndecidedLicenses.LoadAsync(db, ct))];
        if (keys.Count == 0) return null;
        var packages = keys.Count(UndecidedLicenses.IsPackage);
        return ("licenses to review", $"""
            New since the last e-mail, without a rule that approves or denies them:

            Licenses: {keys.Count - packages}
            Packages without a known license: {packages}

            Builds go on, but nobody has decided whether you may use them.
            """, "list", "/licenses?view=approvals&permission=Pending");
    }

    private IQueryable<Suppression> Waiting()
    {
        var now = clock.GetUtcNow();
        return db.Suppressions.AsNoTracking().Where(s => s.Status == SuppressionStatus.Pending && s.ExpiresAt > now);
    }

    private Task<bool> WasMailedAsync(MailKind kind, TimeSpan interval, CancellationToken ct)
    {
        var (prefix, since) = (Key(kind), clock.GetUtcNow() - interval);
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
}
