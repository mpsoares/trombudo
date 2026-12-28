using System.Data;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// What the portal can prove about one product. The period only chooses the releases, cases and approvals. What it says about them is as
/// of <see cref="GeneratedAt"/>. Rules: <c>plan/specs/cra.md</c>, section 3.4.
/// </summary>
/// <param name="OtherReleases">Releases outside the period.</param>
/// <param name="OtherCases">Cases outside the period.</param>
/// <param name="NotContained">What an authority may ask for and the portal does not have, or leaves out here.</param>
public sealed record ProductEvidence(Guid ProductId, string ProductName, string Manufacturer, ProductScope Scope, string? ScopeReason, string[] MemberStates,
    string[] Projects, DateOnly From, DateOnly To, DateTimeOffset GeneratedAt, string GeneratedBy, string[] NotContained, EvidenceRelease[] Releases, int OtherReleases,
    EvidenceVulnerability[] Vulnerabilities, EvidenceCase[] Cases, int OtherCases, EvidenceApproval[] Approvals)
{
    private static readonly string[] Missing =
    [
        "The risk assessment, the technical documentation, the declaration of conformity and the CE marking.",
        "Proof that a report reached the authorities. Times and references are what a person entered.",
        "Proof of attacks on the product. The portal knows known vulnerabilities in components, not weaknesses in the company's own code.",
        "Versions of the product that nobody recorded as a release, and vulnerabilities in code that is in no release.",
        "Approvals that were deleted, and changes of the product's own details. Both are only in the audit log.",
        "Approvals of licenses."
    ];

    private sealed record FindingRow(Guid ReleaseId, Guid ProjectId, string Ecosystem, string Name, string PackageVersion, string AdvisoryId, string[] Ids,
        FindingSeverity Severity, bool IsKev, string? FixedVersion, DateTimeOffset FirstSeenAt, bool IsCurrent, bool IsDevOnly);

    private sealed record EventDetails(string? Reason, EvidenceChange[] Changes);

    /// <returns>Null when there is no such product.</returns>
    public static async Task<ProductEvidence?> LoadAsync(TrombaDbContext db, Guid productId, DateOnly from, DateOnly to, string by, DateTimeOffset now, CancellationToken ct)
    {
        // One moment for all queries, so that a change in between does not make the parts disagree.
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        if (await db.Products.AsNoTracking().Include(p => p.Projects).ThenInclude(p => p.Project).FirstOrDefaultAsync(p => p.Id == productId, ct) is not { } product) return null;
        var (start, end) = (Midnight(from), Midnight(to.AddDays(1)));

        // Without the SBOM texts, which can have many megabytes.
        var all = await db.Releases.AsNoTracking().Where(r => r.ProductId == productId).OrderByDescending(r => r.ReleasedOn).ThenByDescending(r => r.CreatedAt).Select(r => new
        {
            Release = r,
            Projects = r.Projects.OrderBy(p => p.Project.Name).Select(p => new EvidenceSbom(p.ProjectId, p.Project.Name, p.CommitSha, p.UploadFileName, p.UploadSha256, p.IsPartial,
                db.ReleasePackages.Count(x => x.ReleaseId == p.ReleaseId && x.ProjectId == p.ProjectId), p.SbomSha256)).ToArray()
        }).ToListAsync(ct);
        var releases = all.Where(r => r.Release.ReleasedOn <= to && r.Release.SupportEndsOn >= from).Select(r => ToEvidence(r.Release, r.Projects)).ToArray();

        var rows = await (from f in db.ReleaseFindings.AsNoTracking()
                          where f.Release.ProductId == productId
                          join x in db.ReleasePackages on new { f.ReleaseId, f.PackageId } equals new { x.ReleaseId, x.PackageId }
                          select new FindingRow(f.ReleaseId, x.ProjectId, f.Package.Ecosystem, f.Package.Name, f.Package.Version, f.AdvisoryId, f.Ids, f.Severity, f.IsKev,
                              f.FixedVersion, f.FirstSeenAt, f.LastSeenAt >= f.Release.CheckedAt, x.IsDev == true)).ToListAsync(ct);
        var vulnerabilities = Group(rows, [.. all.AsEnumerable().Reverse().Select(r => ToEvidence(r.Release, r.Projects))], releases);

        var cases = await db.CraCases.AsNoTracking().Include(c => c.Steps).Where(c => c.ProductId == productId).OrderBy(c => c.OpenedAt).ThenBy(c => c.Number).ToListAsync(ct);
        var inPeriod = cases.Where(c => (c.AwareAt < c.OpenedAt ? c.AwareAt : c.OpenedAt) < end && (c.ClosedAt is null || c.ClosedAt >= start)).ToArray();
        var caseIds = inPeriod.Select(c => c.Id).ToArray();
        var events = (await db.CraCaseEvents.AsNoTracking().Where(e => caseIds.Contains(e.CaseId)).OrderBy(e => e.At).ToListAsync(ct)).ToLookup(e => e.CaseId);

        Guid[] projects = [.. product.Projects.Select(p => p.ProjectId).Union(all.SelectMany(r => r.Projects).Select(p => p.ProjectId))];
        var approvals = await db.Suppressions.AsNoTracking()
            .Where(s => s.Status == SuppressionStatus.Approved && s.TargetType != SuppressionTargetType.License && (s.ProjectId == null || projects.Contains(s.ProjectId.Value))
                && (s.ReviewedAt == null || s.ReviewedAt < end) && s.ExpiresAt >= start)
            .OrderBy(s => s.TargetValue).ThenBy(s => s.ExpiresAt).Select(s => new { Rule = s, Project = s.Project == null ? null : s.Project.Name }).ToListAsync(ct);

        return new(product.Id, product.Name, product.Manufacturer, product.Scope, product.ScopeReason, product.MemberStates,
            [.. product.Projects.Select(p => p.Project.Name).Order(StringComparer.OrdinalIgnoreCase)], from, to, now, by, Missing, releases, all.Count - releases.Length,
            vulnerabilities, [.. inPeriod.Select(c => ToEvidence(c, events[c.Id], now))], cases.Count - inPeriod.Length,
            [.. approvals.Select(a => new EvidenceApproval(a.Rule.TargetType, a.Rule.TargetValue, a.Project, a.Rule.ReasonType, a.Rule.Justification, a.Rule.Requester,
                a.Rule.ReviewedBy, a.Rule.ReviewedAt, a.Rule.ReviewComment, a.Rule.ExpiresAt, a.Rule.ExpiresAt <= now))]);
    }

    /// <param name="ordered">Every release, the oldest first.</param>
    private static EvidenceVulnerability[] Group(List<FindingRow> rows, EvidenceRelease[] ordered, EvidenceRelease[] shown)
    {
        var position = ordered.Select((r, i) => (r.Id, i)).ToDictionary(x => x.Id, x => x.i);
        var names = ordered.SelectMany(r => r.Sboms).DistinctBy(p => p.ProjectId).ToDictionary(p => p.ProjectId, p => p.ProjectName);
        var visible = shown.Select(r => r.Id).ToHashSet();
        // Where each ID was found by the last check. One advisory can have another ID in another release.
        var places = rows.Where(r => r.IsCurrent && ordered[position[r.ReleaseId]].WithdrawnAt is null)
            .SelectMany(r => r.Ids.Append(r.AdvisoryId).Select(id => (Id: id, Row: r))).ToLookup(x => x.Id, x => x.Row, StringComparer.OrdinalIgnoreCase);

        return
        [
            .. rows.Where(r => visible.Contains(r.ReleaseId)).GroupBy(r => (r.AdvisoryId, r.Ecosystem, r.Name)).Select(g =>
            {
                string[] ids = [.. g.SelectMany(r => r.Ids.Append(r.AdvisoryId)).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal)];
                var affected = ids.SelectMany(id => places[id]).ToList();
                var projects = affected.Select(r => r.ProjectId).ToHashSet();
                // Only a release that was checked, was not withdrawn and has no gaps proves something, and only if it contains the same projects.
                var without = affected.Count == 0 ? null : ordered.Skip(affected.Max(r => position[r.ReleaseId]) + 1).FirstOrDefault(r =>
                    r.CheckedAt is not null && r.WithdrawnAt is null && !r.Sboms.Any(p => p.IsPartial) && projects.All(p => r.Sboms.Any(x => x.ProjectId == p)));
                return new EvidenceVulnerability(g.Key.AdvisoryId, ids, g.Key.Ecosystem, g.Key.Name,
                    [.. g.OrderBy(r => position[r.ReleaseId]).ThenBy(r => names[r.ProjectId], StringComparer.OrdinalIgnoreCase).ThenBy(r => r.PackageVersion, StringComparer.Ordinal).Select(r =>
                    {
                        var release = ordered[position[r.ReleaseId]];
                        return new EvidenceFound(release.Version, release.WithdrawnAt is not null, names[r.ProjectId], r.PackageVersion, r.Severity, r.IsKev, r.FixedVersion, r.FirstSeenAt, r.IsCurrent, r.IsDevOnly);
                    })],
                    affected.Count > 0, without is null ? null : new(without.Version, without.ReleasedOn));
            }).OrderByDescending(v => v.IsReported).ThenByDescending(v => v.FoundIn.Any(f => f.IsKev)).ThenByDescending(v => v.FoundIn.Max(f => f.Severity))
                .ThenBy(v => v.PackageName, StringComparer.Ordinal).ThenBy(v => v.AdvisoryId, StringComparer.Ordinal)
        ];
    }

    private static EvidenceRelease ToEvidence(Release r, EvidenceSbom[] sboms) => new(r.Id, r.Version, r.ReleasedOn, r.SupportEndsOn, r.SupportReason, r.IsSubstantialModification,
        Release.KeptUntil(r.ReleasedOn, r.SupportEndsOn), r.WithdrawnAt, r.WithdrawnReason, r.CheckedAt, r.CreatedBy, r.CreatedAt, sboms);

    private static EvidenceCase ToEvidence(CraCase c, IEnumerable<CraCaseEvent> events, DateTimeOffset now)
    {
        var expected = CraClock.Steps(c, now);
        // Steps that were recorded before the decision changed are evidence too, although nothing is due any more.
        var steps = expected.Concat(c.Steps.Where(s => expected.All(e => e.Step != s.Step))
            .Select(s => new CraStepStatus(s.Step, s.DoneAt is null ? CraStepState.NotNeeded : CraStepState.Done, null, null))).OrderBy(s => s.Step);
        return new(c.Number, c.Kind, c.Title, c.AdvisoryId, c.Status, c.Decision, c.DecisionReason, c.DecisionNote, c.AwareAt, c.MeasureAvailableAt, c.OpenedAt, c.ClosedAt,
            [.. c.Fields.OrderBy(f => f.Key, StringComparer.Ordinal).Select(f => new EvidenceField(Enum.TryParse<CraField>(f.Key, out var field) ? CraReport.Label(field) : f.Key, f.Value))],
            [.. steps.Select(s =>
            {
                var recorded = c.Steps.FirstOrDefault(r => r.Step == s.Step);
                return new EvidenceStep(s.Step, s.State, s.Deadline, recorded?.DoneAt, recorded?.Reference, recorded?.NotDoneReason, recorded?.Text);
            })],
            [.. events.Select(e =>
            {
                var details = JsonSerializer.Deserialize<EventDetails>(e.DetailsJson)!;
                return new EvidenceEvent(e.At, e.By, e.Action, details.Reason, details.Changes);
            })]);
    }

    private static DateTimeOffset Midnight(DateOnly date) => new(date.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
}

/// <param name="CheckedAt">When it was last checked for vulnerabilities. Null means that nobody knows, not that there are none.</param>
public sealed record EvidenceRelease(Guid Id, string Version, DateOnly ReleasedOn, DateOnly SupportEndsOn, string? SupportReason, bool IsSubstantialModification, DateOnly KeptUntil,
    DateTimeOffset? WithdrawnAt, string? WithdrawnReason, DateTimeOffset? CheckedAt, string CreatedBy, DateTimeOffset CreatedAt, EvidenceSbom[] Sboms);

/// <param name="IsPartial">The list of packages is known to have gaps.</param>
/// <param name="SbomSha256">Of the SBOM that the portal keeps.</param>
public sealed record EvidenceSbom(Guid ProjectId, string ProjectName, string? CommitSha, string? UploadFileName, string? UploadSha256, bool IsPartial, int Packages, string SbomSha256);

/// <summary>One advisory in one package of the releases in the period.</summary>
/// <param name="IsReported">Whether the last check of a release that was not withdrawn found it.</param>
/// <param name="FirstReleaseWithout">The first release after all affected ones that does not have the advisory. It has the same projects, was checked, was not withdrawn and has no gaps.</param>
public sealed record EvidenceVulnerability(string AdvisoryId, string[] Ids, string Ecosystem, string PackageName, EvidenceFound[] FoundIn, bool IsReported, EvidenceReleaseName? FirstReleaseWithout);

/// <summary>What the checks found in one project of one release.</summary>
/// <param name="FixedVersion">Of the package, not of the product.</param>
/// <param name="IsReported">False when the last check did not find it any more, although the release did not change. A withdrawn release is not checked again.</param>
/// <param name="IsDevOnly">This project uses the package only to build or test. False when that is not known.</param>
public sealed record EvidenceFound(string Release, bool IsWithdrawn, string ProjectName, string PackageVersion, FindingSeverity Severity, bool IsKev, string? FixedVersion,
    DateTimeOffset FirstSeenAt, bool IsReported, bool IsDevOnly);

public sealed record EvidenceReleaseName(string Version, DateOnly ReleasedOn);

public sealed record EvidenceCase(int Number, CraCaseKind Kind, string Title, string? AdvisoryId, CraCaseStatus Status, CraDecision? Decision, CraNotReportableReason? DecisionReason,
    string? DecisionNote, DateTimeOffset? AwareAt, DateTimeOffset? MeasureAvailableAt, DateTimeOffset OpenedAt, DateTimeOffset? ClosedAt, EvidenceField[] Fields,
    EvidenceStep[] Steps, EvidenceEvent[] History);

public sealed record EvidenceField(string Label, string Value);

public sealed record EvidenceStep(CraStep Step, CraStepState State, DateTimeOffset? Deadline, DateTimeOffset? DoneAt, string? Reference, string? NotDoneReason, string? Text);

public sealed record EvidenceEvent(DateTimeOffset At, string By, string Action, string? Reason, EvidenceChange[] Changes);

public sealed record EvidenceChange(string Field, string? From, string? To);

/// <param name="ProjectName">Null for the whole company.</param>
public sealed record EvidenceApproval(SuppressionTargetType TargetType, string Target, string? ProjectName, SuppressionReasonType Reason, string Justification, string RequestedBy,
    string? ApprovedBy, DateTimeOffset? ApprovedAt, string? ApprovalComment, DateTimeOffset ExpiresAt, bool HasEnded);
