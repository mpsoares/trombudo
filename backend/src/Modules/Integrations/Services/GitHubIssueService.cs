using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// Creates GitHub issues for people and for queued work. Callers hold the outbound delivery lock and have checked that GitHub
/// is the selected provider. A claim is saved before each POST, so an issue whose response was lost is found again and never repeated.
/// </summary>
public sealed class GitHubIssueService(
    TrombaDbContext db,
    GitHubAppClient client,
    GitHubRepositoryAccess repositories,
    IConfiguration configuration,
    ILogger<GitHubIssueService> logger)
{
    private const string KeyPrefix = "issue:";
    private const int MaxLookupPages = 10;

    public sealed record Issue(string Number, string Url, long RepositoryId);

    private string? Portal => WorkItemText.PortalBaseUrl(configuration);

    // ---- Requests by a person -------------------------------------------------------------------------------------------

    /// <summary>One issue for findings of one project. The caller has checked that they share a project and a destination.</summary>
    public async Task<(Issue Issue, List<Guid> FindingIds)> CreateForFindingsAsync(IntegrationProviderSettings settings, GitHubTarget target,
        List<Finding> findings, string actor, CancellationToken ct)
    {
        if (await AttachRecoveredAsync(settings, findings, actor, ct))
        {
            // What an earlier request created covers at least some of them, so only the rest still needs an issue.
            var recovered = findings.Where(f => f.WorkItemId is not null).ToList();
            findings = findings.Where(f => f.WorkItemId is null).ToList();
            if (findings.Count == 0)
                return (new(recovered[0].WorkItemId!, recovered[0].WorkItemUrl!, recovered[0].WorkItemRepositoryId!.Value), [.. recovered.Select(f => f.Id)]);
        }

        var ids = findings.Select(f => f.Id).ToArray();
        var slas = findings.Zip(await WorkItemText.LoadSlasAsync(db, findings, ct)).ToDictionary(p => p.First.Id, p => p.Second);
        var components = (await WorkItemText.LoadComponentsAsync(db, ids, ct)).ToLookup(c => c.FindingId);
        var issue = await CreateAsync(settings, target, "findings", ids, isPublic => findings.Count == 1
            ? GitHubIssueText.Finding(findings[0], slas.Values, components[findings[0].Id], Portal, isPublic)
            : GitHubIssueText.Shared(findings, slas, components, Portal, isPublic), ct);
        foreach (var finding in findings) Attach(finding, issue, actor);
        await db.SaveChangesAsync(ct);
        return (issue, [.. ids]);
    }

    public async Task<Issue> CreateForAdvisoryAsync(IntegrationProviderSettings settings, GitHubTarget target, SystemAdvisory advisory, string actor, CancellationToken ct)
    {
        var issue = (await RecoverAsync(settings, [advisory.Id], ct)).Select(r => r.Issue).FirstOrDefault()
            ?? await CreateAsync(settings, target, "advisory", [advisory.Id], isPublic => GitHubIssueText.Advisory(advisory, Portal, isPublic), ct);
        advisory.WorkItemId = issue.Number;
        advisory.WorkItemUrl = issue.Url;
        advisory.WorkItemProvider = IntegrationProviders.GitHub;
        advisory.WorkItemRepositoryId = issue.RepositoryId;
        advisory.Status = SystemAdvisoryStatus.TicketCreated;
        advisory.UpdatedBy = actor;
        advisory.UpdatedAt = DateTimeOffset.UtcNow;
        Audit(actor, "SystemAdvisory", advisory.Id, issue, null);
        await db.SaveChangesAsync(ct);
        return issue;
    }

    // ---- Queued work ----------------------------------------------------------------------------------------------------

    public async Task HandleAsync(IntegrationProviderSettings settings, OutboxMessage message, CancellationToken ct)
    {
        switch (message.EventType)
        {
            case DomainEventTypes.IncidentTicket:
                await HandleIncidentAsync(settings, message, ct);
                break;
            case DomainEventTypes.SystemAdvisoryMatched:
                await HandleAdvisoryAsync(settings, message, ct);
                break;
            case DomainEventTypes.AiReviewFindingTicket:
                await HandleAiFindingAsync(settings, message, ct);
                break;
            case DomainEventTypes.NewCriticalFinding or DomainEventTypes.EpssSpike or DomainEventTypes.KnownExploited:
                await HandleFindingAsync(settings, message, ct);
                break;
            default:
                throw new NotSupportedException();
        }
    }

    private async Task HandleFindingAsync(IntegrationProviderSettings settings, OutboxMessage message, CancellationToken ct)
    {
        var findingId = ReadGuid(message, "findingId");
        var finding = await db.Findings.Include(f => f.Project).Include(f => f.Package).FirstOrDefaultAsync(f => f.Id == findingId, ct);
        if (finding is null || finding.ProjectId != message.ProjectId || !string.IsNullOrWhiteSpace(finding.WorkItemId)) return;

        var binding = await BindingAsync(finding.ProjectId, ct);
        if (binding is not { AutoCreateEnabled: true }) throw new PermanentOutboxException("Automatic GitHub issues are switched off for this project.");
        var target = CurrentTarget(IntegrationRouting.IssueTarget(settings, binding), message);
        if (!WorkItemText.Qualifies(finding, message.EventType, binding.AutoCreateMinSeverity, binding.AutoCreateOnKev, binding.AutoCreateEpssThreshold)) return;
        await CreateForFindingsAsync(settings, target, [finding], "system:auto-create", ct);
    }

    private async Task HandleAdvisoryAsync(IntegrationProviderSettings settings, OutboxMessage message, CancellationToken ct)
    {
        var advisoryId = ReadGuid(message, "advisoryId");
        var advisory = await db.SystemAdvisories.FirstOrDefaultAsync(a => a.Id == advisoryId, ct);
        if (advisory is null || !string.IsNullOrWhiteSpace(advisory.WorkItemId)) return;
        await CreateForAdvisoryAsync(settings, CurrentTarget(IntegrationRouting.CentralTarget(settings), message), advisory, "system:watchlist-auto", ct);
    }

    private async Task HandleAiFindingAsync(IntegrationProviderSettings settings, OutboxMessage message, CancellationToken ct)
    {
        var findingId = ReadGuid(message, "findingId");
        var finding = await db.Set<AiReviewFinding>().FirstOrDefaultAsync(f => f.Id == findingId, ct);
        if (finding is null || !string.IsNullOrWhiteSpace(finding.WorkItemId)) return;
        if (finding.TriageStatus != "Confirmed") throw new PermanentOutboxException("The AI finding is no longer confirmed.");

        var target = CurrentTarget(IntegrationRouting.IssueTarget(settings, await BindingAsync(finding.ProjectId, ct)), message);
        var context = await (from r in db.Set<AiReview>().AsNoTracking()
                             join p in db.Projects.AsNoTracking() on r.ProjectId equals p.Id
                             where r.Id == finding.LastReviewId
                             select new GitHubIssueText.ReviewContext(p.Name, p.Slug, r.PullRequestId, r.SourceBranch, r.TargetBranch, r.CommitSha))
            .FirstOrDefaultAsync(ct);
        using var doc = JsonDocument.Parse(message.PayloadJson);
        var actor = doc.RootElement.TryGetProperty("actor", out var name) ? name.GetString() ?? "system:ai-review" : "system:ai-review";

        var issue = (await RecoverAsync(settings, [finding.Id], ct)).Select(r => r.Issue).FirstOrDefault()
            ?? await CreateAsync(settings, target, "ai-finding", [finding.Id], isPublic => GitHubIssueText.AiFinding(finding, context, Portal, isPublic), ct);
        finding.WorkItemId = issue.Number;
        finding.WorkItemUrl = issue.Url;
        finding.WorkItemProvider = IntegrationProviders.GitHub;
        finding.WorkItemRepositoryId = issue.RepositoryId;
        Audit(actor, "AiReviewFinding", finding.Id, issue, finding.ProjectId);
    }

    private async Task HandleIncidentAsync(IntegrationProviderSettings settings, OutboxMessage message, CancellationToken ct)
    {
        var notice = await IncidentService.ReadCurrentNoticeAsync(db, message, ct);
        var binding = await BindingAsync(message.ProjectId!.Value, ct);
        var target = CurrentTarget(IntegrationRouting.IssueTarget(settings, binding), message);
        var findings = await db.Findings.Include(f => f.Project)
            .Where(f => f.ProjectId == message.ProjectId && notice.FindingIds.Contains(f.Id)).ToListAsync(ct);
        if (findings.Any(f => !string.IsNullOrEmpty(f.WorkItemId)))
            throw new PermanentOutboxException("A matching finding already received a ticket after incident approval.");

        // The message is a subject too, because an incident about a package range names no findings.
        Guid[] subjects = [message.Id, .. findings.Select(f => f.Id)];
        var recovered = await RecoverAsync(settings, subjects, ct);
        if (recovered.Any(r => !r.Subjects.Contains(message.Id)))
            throw new PermanentOutboxException("A matching finding already received a ticket after incident approval.");
        var slas = await WorkItemText.LoadSlasAsync(db, findings, ct);
        var issue = recovered.Select(r => r.Issue).FirstOrDefault()
            ?? await CreateAsync(settings, target, "incident", subjects, isPublic => GitHubIssueText.Incident(notice, slas, isPublic), ct);
        foreach (var finding in findings) Link(finding, issue);
        message.PayloadJson = JsonSerializer.Serialize(notice with { WorkItemId = issue.Number, WorkItemUrl = issue.Url });
        Audit("system:outbox", "Incident", message.Id, issue, message.ProjectId);
    }

    private Task<GitHubProjectBinding?> BindingAsync(Guid projectId, CancellationToken ct) =>
        db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == projectId, ct);

    /// <summary>The repository chosen when the work was queued, as long as it is still the one that would be chosen now.</summary>
    private static GitHubTarget CurrentTarget((GitHubTarget? Target, string? Blocked) route, OutboxMessage message)
    {
        if (route.Target is null) throw new PermanentOutboxException(route.Blocked!);
        return route.Target.RepositoryId == IntegrationRouting.ReadInt64(message.PayloadJson, "repositoryId")
            ? route.Target : throw new PermanentOutboxException(IntegrationRouting.DestinationChanged);
    }

    private static Guid ReadGuid(OutboxMessage message, string name)
    {
        using var doc = JsonDocument.Parse(message.PayloadJson);
        return doc.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.TryGetGuid(out var id)
            ? id : throw new PermanentOutboxException("Missing identifier.");
    }

    // ---- Sending --------------------------------------------------------------------------------------------------------

    private async Task<Issue> CreateAsync(IntegrationProviderSettings settings, GitHubTarget target, string operation, Guid[] subjects,
        Func<bool, (string Title, string Body)> render, CancellationToken ct)
    {
        var access = await repositories.OpenForWriteAsync(settings, target, GitHubOperations.Issues, ct);
        var (title, body) = render(access.IsPublic);
        var hash = Hash(settings.CompanyId, target.RepositoryId, operation, subjects);
        var key = KeyPrefix + hash;

        // Committed on its own before the request leaves. Whoever finds this row without a result knows that an issue may exist.
        var claimed = await db.Database.ExecuteSqlAsync($"""
            INSERT INTO github_deliveries ("DeliveryKey", "RepositoryId", "State", "SubjectIds", "UpdatedAt")
            VALUES ({key}, {target.RepositoryId}, {GitHubDeliveryStates.Claimed}, {subjects}, now()) ON CONFLICT DO NOTHING
            """, ct);
        if (claimed == 0) throw Uncertain(access.Repository.FullName);

        long number;
        try
        {
            using var doc = await client.SendAsync(HttpMethod.Post, $"/repos/{access.Repository.FullName}/issues", access.Token,
                new { title, body = $"{body}\n{Marker(hash)}\n" }, ct);
            number = GitHubAppClient.Read(() => doc.RootElement.GetProperty("number").GetInt64());
        }
        catch (GitHubException ex) when (ex.Failure is GitHubFailure.Rejected or GitHubFailure.RateLimited)
        {
            // GitHub answered that it created nothing, so the next attempt may send again.
            await db.Database.ExecuteSqlAsync($"""DELETE FROM github_deliveries WHERE "DeliveryKey" = {key}""", CancellationToken.None);
            throw;
        }
        await MarkSentAsync(key, number);
        logger.LogInformation("Created GitHub issue {Number} in repository {RepositoryId}.", number, target.RepositoryId);
        return ToIssue(access.Repository, number);
    }

    /// <summary>
    /// The issues that earlier, interrupted requests created for any of these subjects. An earlier request without a known result
    /// is looked up in GitHub. When that does not settle it, nothing may be sent until a person did.
    /// </summary>
    private async Task<List<(Guid[] Subjects, Issue Issue)>> RecoverAsync(IntegrationProviderSettings settings, Guid[] subjects, CancellationToken ct)
    {
        var rows = await db.GitHubDeliveries.AsNoTracking()
            .Where(d => d.DeliveryKey.StartsWith(KeyPrefix) && d.SubjectIds.Any(id => subjects.Contains(id)))
            .OrderByDescending(d => d.UpdatedAt).ToListAsync(ct);
        List<(Guid[], Issue)> found = [];
        foreach (var row in rows)
        {
            var access = await repositories.OpenForReadAsync(settings, row.RepositoryId, "issues", ct);
            var number = row.State == GitHubDeliveryStates.Sent ? row.RemoteId : await LookUpAsync(settings, access, row, ct);
            if (number is null) throw Uncertain(access.Repository.FullName);
            found.Add((row.SubjectIds, ToIssue(access.Repository, number.Value)));
        }
        return found;
    }

    private async Task<long?> LookUpAsync(IntegrationProviderSettings settings, GitHubAccess access, GitHubDelivery row, CancellationToken ct)
    {
        var bot = await client.BotLoginAsync(settings, ct);
        var marker = Marker(row.DeliveryKey[KeyPrefix.Length..]);
        // An issue created after the claim was also updated after it. The margin allows for clocks that differ.
        var since = Uri.EscapeDataString(row.UpdatedAt.ToUniversalTime().AddHours(-1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture));
        List<long> matches = [];
        for (var page = 1; page <= MaxLookupPages; page++)
        {
            using var doc = await client.SendAsync(HttpMethod.Get,
                $"/repos/{access.Repository.FullName}/issues?state=all&creator={Uri.EscapeDataString(bot)}&since={since}&per_page=100&page={GitHubAppClient.Text(page)}",
                access.Token, null, ct);
            var rows = GitHubAppClient.Read(() => doc.RootElement.EnumerateArray().ToList());
            matches.AddRange(GitHubAppClient.Read(() => rows
                .Where(i => !i.TryGetProperty("pull_request", out _)
                    && i.GetProperty("user").GetProperty("login").GetString() == bot
                    && i.GetProperty("body").GetString()?.Contains(marker, StringComparison.Ordinal) == true)
                .Select(i => i.GetProperty("number").GetInt64()).ToList()));
            if (rows.Count < 100) break;
            if (page == MaxLookupPages) return null;
        }
        if (matches.Count != 1) return null;
        await MarkSentAsync(row.DeliveryKey, matches[0]);
        return matches[0];
    }

    private Task<int> MarkSentAsync(string key, long number) =>
        // The issue exists now, so its number is kept even when the caller has gone.
        db.Database.ExecuteSqlAsync($"""
            UPDATE github_deliveries SET "State" = {GitHubDeliveryStates.Sent}, "RemoteId" = {number}, "UpdatedAt" = now() WHERE "DeliveryKey" = {key}
            """, CancellationToken.None);

    private async Task<bool> AttachRecoveredAsync(IntegrationProviderSettings settings, List<Finding> findings, string actor, CancellationToken ct)
    {
        var recovered = await RecoverAsync(settings, [.. findings.Select(f => f.Id)], ct);
        foreach (var (subjects, issue) in recovered)
        {
            // Also findings of the earlier request that this one does not name.
            var covered = await db.Findings.Where(f => subjects.Contains(f.Id) && (f.WorkItemId == null || f.WorkItemId == "")).ToListAsync(ct);
            foreach (var finding in covered.Where(f => string.IsNullOrEmpty(f.WorkItemId))) Attach(finding, issue, actor);
        }
        if (recovered.Count > 0) await db.SaveChangesAsync(ct);
        return recovered.Count > 0;
    }

    private void Attach(Finding finding, Issue issue, string actor)
    {
        Link(finding, issue);
        Audit(actor, "Finding", finding.Id, issue, finding.ProjectId);
    }

    private static void Link(Finding finding, Issue issue)
    {
        finding.WorkItemId = issue.Number;
        finding.WorkItemUrl = issue.Url;
        finding.WorkItemProvider = IntegrationProviders.GitHub;
        finding.WorkItemRepositoryId = issue.RepositoryId;
    }

    private void Audit(string actor, string entityType, Guid entityId, Issue issue, Guid? projectId) => db.AuditLogs.Add(new AuditLog
    {
        Id = Guid.NewGuid(), Actor = actor, Action = "GitHub.IssueCreated", EntityType = entityType, EntityId = entityId.ToString(),
        DetailsJson = JsonSerializer.Serialize(new { ProjectId = projectId, issue.RepositoryId, WorkItemId = issue.Number, WorkItemUrl = issue.Url }),
        Timestamp = DateTimeOffset.UtcNow
    });

    private static Issue ToIssue(GitHubRepository repository, long number) =>
        new(GitHubAppClient.Text(number), $"{repository.WebUrl}/issues/{GitHubAppClient.Text(number)}", repository.Id);

    private static string Marker(string hash) => $"<!-- tromba-issue:{hash} -->";

    // A hash, because the marker is also visible in public repositories.
    private static string Hash(Guid companyId, long repositoryId, string operation, Guid[] subjects) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
            [companyId.ToString("N"), GitHubAppClient.Text(repositoryId), operation, .. subjects.Select(s => s.ToString("N")).Order(StringComparer.Ordinal)]))));

    private static GitHubException Uncertain(string repository) => new(GitHubFailure.Uncertain,
        $"An earlier request may already have created an issue in {repository}. An Admin has to check the repository and settle it in Integrations.");
}
