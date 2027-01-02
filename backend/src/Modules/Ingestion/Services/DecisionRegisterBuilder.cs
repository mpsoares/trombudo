using TrombaPortal.Infrastructure;
using System.Data;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Ingestion.Services;

public sealed record DecisionRegisterFilters(
    IReadOnlyList<string> Types,
    string State,
    Guid? ProjectId,
    string? ProjectSlug,
    DateOnly? From,
    DateOnly? To);

public sealed record DecisionRegisterRow(
    string Type,
    string Id,
    string Scope,
    string Subject,
    string Decision,
    string DecidedBy,
    DateTimeOffset? DecidedAt,
    string Reason,
    string? Evidence,
    string? LicensesAtReview,
    string State,
    DateTimeOffset? EndedAt,
    string? EndedBy,
    string? EndedHow,
    string? EndReason);

public sealed record DecisionRegisterReport(
    DateTimeOffset GeneratedAt,
    string GeneratedBy,
    int RowCount,
    DecisionRegisterFilters Filters,
    IReadOnlyList<DecisionRegisterRow> Rows);

/// <summary>
/// Builds the complete register of package decisions, license policies, and license identification rules
/// in one REPEATABLE READ transaction (plan/specs/decision-register.md).
/// </summary>
internal static class DecisionRegisterBuilder
{
    public const string NotRecorded = "Not recorded";
    public const string UnreadableDetails = "Details could not be read";

    public const string TypePackageDecision = "PackageDecision";
    public const string TypeLicensePolicy = "LicensePolicy";
    public const string TypeIdentificationRule = "IdentificationRule";

    public const string StateInForce = "InForce";
    public const string StateEnded = "Ended";
    public const string StateAll = "All";

    private static readonly string[] RelevantAuditActions =
    [
        "LicensePolicy.Created",
        "LicensePolicy.Updated",
        "LicensePolicy.Deleted",
        "PackageDecision.Approved",
        "PackageDecision.Denied",
        "PackageDecision.Revoked",
        "LicenseIdentificationRule.Created",
        "LicenseIdentificationRule.Deleted",
        "Project.Created",
        "Project.Deleted"
    ];

    private static readonly JsonSerializerOptions PrettyJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private sealed record InternalRow(Guid? ProjectId, DecisionRegisterRow Row);

    public static async Task<(DecisionRegisterReport? Report, string? NotFoundDetail)> BuildAsync(
        TrombaDbContext db,
        IReadOnlySet<string> types,
        string state,
        Guid? projectId,
        DateOnly? from,
        DateOnly? to,
        string generatedBy,
        DateTimeOffset generatedAt,
        CancellationToken ct)
    {
        List<(Guid Id, string Slug)> projects;
        List<LicensePolicy> livePolicies;
        List<PackageDecision> packageDecisions;
        List<LicenseIdentificationRule> liveRules;
        List<AuditLog> audits;

        // Read all tables in one REPEATABLE READ snapshot so a concurrent decision is either completely in or completely out (§3.3.4).
        await using (var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct))
        {
            projects = await db.Projects
                .AsNoTracking()
                .Select(p => new ValueTuple<Guid, string>(p.Id, p.Slug))
                .ToListAsync(ct);

            if (projectId.HasValue && projects.All(p => p.Item1 != projectId.Value))
            {
                await tx.CommitAsync(ct);
                return (null, $"Project '{projectId.Value}' was not found.");
            }

            livePolicies = await db.LicensePolicies
                .AsNoTracking()
                .Include(p => p.Project)
                .ToListAsync(ct);

            packageDecisions = await db.PackageDecisions
                .AsNoTracking()
                .Include(d => d.Project)
                .ToListAsync(ct);

            liveRules = await db.LicenseIdentificationRules
                .AsNoTracking()
                .ToListAsync(ct);

            audits = await db.AuditLogs
                .AsNoTracking()
                .Where(a => RelevantAuditActions.Contains(a.Action))
                .OrderBy(a => a.Timestamp)
                .ThenBy(a => a.Id)
                .ToListAsync(ct);

            await tx.CommitAsync(ct);
        }

        // Build project slug and project deletion lookups.
        var projectSlugs = new Dictionary<Guid, string>();
        foreach (var (id, slug) in projects)
        {
            projectSlugs[id] = slug;
        }

        var projectDeletions = new Dictionary<Guid, (DateTimeOffset Timestamp, string Actor, string? Slug)>();
        foreach (var audit in audits)
        {
            if (audit.Action is "Project.Created" or "Project.Deleted" && Guid.TryParse(audit.EntityId, out var projId))
            {
                var slug = TryParseObject(audit.DetailsJson, out var root) ? ReadString(root, "slug") : null;
                if (!string.IsNullOrWhiteSpace(slug))
                {
                    projectSlugs.TryAdd(projId, slug);
                }

                if (audit.Action == "Project.Deleted")
                {
                    projectDeletions[projId] = (audit.Timestamp, NonEmptyOrNotRecorded(audit.Actor), slug);
                }
            }
            else if (audit.Action.StartsWith("LicensePolicy.", StringComparison.Ordinal)
                && TryParseObject(audit.DetailsJson, out var root))
            {
                var pid = ReadGuid(root, "projectId");
                var pslug = ReadString(root, "projectSlug");
                if (pid.HasValue && !string.IsNullOrWhiteSpace(pslug))
                {
                    projectSlugs.TryAdd(pid.Value, pslug);
                }
            }
        }

        string ScopeOf(Guid? projId, string? fallbackSlug) =>
            projId is null
                ? "Global"
                : projectSlugs.TryGetValue(projId.Value, out var known) && !string.IsNullOrWhiteSpace(known)
                    ? known
                    : !string.IsNullOrWhiteSpace(fallbackSlug)
                        ? fallbackSlug
                        : NotRecorded;

        var allRows = new List<InternalRow>();

        BuildLicensePolicyRows(livePolicies, audits, projectDeletions, ScopeOf, allRows);
        BuildPackageDecisionRows(packageDecisions, audits, projectDeletions, ScopeOf, allRows);
        BuildIdentificationRuleRows(liveRules, audits, allRows);

        // Apply filters (§5).
        DateTimeOffset? fromStart = from.HasValue
            ? new DateTimeOffset(from.Value.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc))
            : null;
        DateTimeOffset? toEnd = to.HasValue
            ? new DateTimeOffset(to.Value.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc)).AddTicks(-1)
            : null;

        var filtered = allRows
            .Where(item =>
            {
                var r = item.Row;
                if (types.Count > 0 && !types.Contains(r.Type)) return false;
                if (state != StateAll && !string.Equals(r.State, state, StringComparison.Ordinal)) return false;
                if (projectId.HasValue && item.ProjectId.HasValue && item.ProjectId.Value != projectId.Value) return false;
                if (toEnd.HasValue && r.DecidedAt.HasValue && r.DecidedAt.Value > toEnd.Value) return false;
                if (fromStart.HasValue && r.EndedAt.HasValue && r.EndedAt.Value < fromStart.Value) return false;
                return true;
            })
            .Select(x => x.Row)
            .OrderBy(r => r.Type, StringComparer.Ordinal)
            .ThenBy(r => r.Subject, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.Scope, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.DecidedAt ?? DateTimeOffset.MinValue)
            .ThenBy(r => r.Id, StringComparer.Ordinal)
            .ToList();

        var projectSlug = projectId.HasValue ? projectSlugs.GetValueOrDefault(projectId.Value) : null;
        var orderedTypes = types.Count == 0
            ? (IReadOnlyList<string>)[TypeIdentificationRule, TypeLicensePolicy, TypePackageDecision]
            : types.Order(StringComparer.Ordinal).ToList();

        var report = new DecisionRegisterReport(
            GeneratedAt: generatedAt,
            GeneratedBy: NonEmptyOrNotRecorded(generatedBy),
            RowCount: filtered.Count,
            Filters: new DecisionRegisterFilters(orderedTypes, state, projectId, projectSlug, from, to),
            Rows: filtered);

        return (report, null);
    }

    private static void BuildLicensePolicyRows(
        List<LicensePolicy> livePolicies,
        List<AuditLog> audits,
        Dictionary<Guid, (DateTimeOffset Timestamp, string Actor, string? Slug)> projectDeletions,
        Func<Guid?, string?, string> scopeOf,
        List<InternalRow> output)
    {
        var liveById = livePolicies.ToDictionary(p => p.Id);
        var seenLive = new HashSet<Guid>();

        var policyAudits = audits
            .Where(a => a.Action is "LicensePolicy.Created" or "LicensePolicy.Updated" or "LicensePolicy.Deleted")
            .GroupBy(a => a.EntityId, StringComparer.OrdinalIgnoreCase);

        foreach (var group in policyAudits)
        {
            var hasGuid = Guid.TryParse(group.Key, out var policyId);
            var versions = new List<PolicyVersion>();

            void HandleUnreadableAudit(AuditLog badAudit)
            {
                var badActor = NonEmptyOrNotRecorded(badAudit.Actor);
                if (versions.Count > 0 && versions[^1].EndedHow is null)
                {
                    if (badAudit.Action == "LicensePolicy.Updated")
                    {
                        versions[^1].End(badAudit.Timestamp, badActor, "Changed", NotRecorded);
                    }
                    else if (badAudit.Action == "LicensePolicy.Deleted")
                    {
                        versions[^1].End(badAudit.Timestamp, badActor, "Deleted", NotRecorded);
                    }
                }

                output.Add(UnreadableRow(TypeLicensePolicy, badAudit));
            }

            foreach (var audit in group)
            {
                if (!TryParseObject(audit.DetailsJson, out var root))
                {
                    HandleUnreadableAudit(audit);
                    continue;
                }

                var spdxId = ReadString(root, "spdxId");
                var projId = ReadGuid(root, "projectId");
                var projSlug = ReadString(root, "projectSlug");
                var reason = ReadString(root, "reason");
                var actor = NonEmptyOrNotRecorded(audit.Actor);

                if (audit.Action == "LicensePolicy.Created")
                {
                    var decision = ReadString(root, "decision");
                    if (string.IsNullOrWhiteSpace(spdxId) || string.IsNullOrWhiteSpace(decision))
                    {
                        HandleUnreadableAudit(audit);
                        continue;
                    }

                    versions.Add(new PolicyVersion
                    {
                        Id = group.Key,
                        ProjectId = projId,
                        Scope = scopeOf(projId, projSlug),
                        Subject = spdxId,
                        Decision = decision,
                        DecidedBy = actor,
                        DecidedAt = audit.Timestamp,
                        Reason = NonEmptyOrNotRecorded(reason)
                    });
                }
                else if (audit.Action == "LicensePolicy.Updated")
                {
                    var newDecision = ReadString(root, "newDecision") ?? ReadString(root, "decision");
                    var prevDecision = ReadString(root, "previousDecision");
                    if (string.IsNullOrWhiteSpace(spdxId) || string.IsNullOrWhiteSpace(newDecision))
                    {
                        HandleUnreadableAudit(audit);
                        continue;
                    }

                    if (versions.Count > 0 && versions[^1].EndedHow is null)
                    {
                        versions[^1].End(audit.Timestamp, actor, "Changed", NonEmptyOrNotRecorded(reason));
                    }
                    else if (!string.IsNullOrWhiteSpace(prevDecision))
                    {
                        // Policy existed before audit logs and was updated.
                        var prior = new PolicyVersion
                        {
                            Id = group.Key,
                            ProjectId = projId,
                            Scope = scopeOf(projId, projSlug),
                            Subject = spdxId,
                            Decision = prevDecision,
                            DecidedBy = NotRecorded,
                            DecidedAt = null,
                            Reason = NotRecorded
                        };
                        prior.End(audit.Timestamp, actor, "Changed", NonEmptyOrNotRecorded(reason));
                        versions.Add(prior);
                    }

                    versions.Add(new PolicyVersion
                    {
                        Id = group.Key,
                        ProjectId = projId,
                        Scope = scopeOf(projId, projSlug),
                        Subject = spdxId,
                        Decision = newDecision,
                        DecidedBy = actor,
                        DecidedAt = audit.Timestamp,
                        Reason = NonEmptyOrNotRecorded(reason)
                    });
                }
                else if (audit.Action == "LicensePolicy.Deleted")
                {
                    var decision = ReadString(root, "decision");
                    if (versions.Count > 0 && versions[^1].EndedHow is null)
                    {
                        versions[^1].End(audit.Timestamp, actor, "Deleted", NonEmptyOrNotRecorded(reason));
                    }
                    else
                    {
                        if (string.IsNullOrWhiteSpace(spdxId) || string.IsNullOrWhiteSpace(decision))
                        {
                            HandleUnreadableAudit(audit);
                            continue;
                        }

                        var deletedOnly = new PolicyVersion
                        {
                            Id = group.Key,
                            ProjectId = projId,
                            Scope = scopeOf(projId, projSlug),
                            Subject = spdxId,
                            Decision = decision,
                            DecidedBy = NotRecorded,
                            DecidedAt = null,
                            Reason = NotRecorded
                        };
                        deletedOnly.End(audit.Timestamp, actor, "Deleted", NonEmptyOrNotRecorded(reason));
                        versions.Add(deletedOnly);
                    }
                }
            }

            // Reconcile the latest version with the authoritative live table (§3.2 rule 2).
            if (hasGuid && liveById.TryGetValue(policyId, out var live))
            {
                seenLive.Add(policyId);
                if (versions.Count > 0 && versions[^1].EndedHow is null)
                {
                    versions.RemoveAt(versions.Count - 1);
                }

                foreach (var v in versions)
                {
                    output.Add(v.ToInternalRow());
                }

                output.Add(LivePolicyRow(live, scopeOf));
            }
            else
            {
                if (versions.Count > 0 && versions[^1].EndedHow is null)
                {
                    var open = versions[^1];
                    if (open.ProjectId.HasValue && projectDeletions.TryGetValue(open.ProjectId.Value, out var pdel))
                    {
                        open.End(pdel.Timestamp, pdel.Actor, "ProjectDeleted", NotRecorded);
                    }
                    else
                    {
                        open.End(null, NotRecorded, NotRecorded, NotRecorded);
                    }
                }

                foreach (var v in versions)
                {
                    output.Add(v.ToInternalRow());
                }
            }
        }

        // Live policies that have no audit entries at all (e.g., created before auditing or seeded directly).
        foreach (var live in livePolicies)
        {
            if (seenLive.Add(live.Id))
            {
                output.Add(LivePolicyRow(live, scopeOf));
            }
        }
    }

    private static InternalRow LivePolicyRow(LicensePolicy p, Func<Guid?, string?, string> scopeOf) =>
        new(p.ProjectId, new DecisionRegisterRow(
            Type: TypeLicensePolicy,
            Id: p.Id.ToString(),
            Scope: scopeOf(p.ProjectId, p.Project?.Slug),
            Subject: p.SpdxId,
            Decision: p.Decision.ToString(),
            DecidedBy: NonEmptyOrNotRecorded(p.UpdatedBy),
            DecidedAt: p.UpdatedAt,
            Reason: NonEmptyOrNotRecorded(p.Reason),
            Evidence: null,
            LicensesAtReview: null,
            State: StateInForce,
            EndedAt: null,
            EndedBy: null,
            EndedHow: null,
            EndReason: null));

    private static void BuildPackageDecisionRows(
        List<PackageDecision> packageDecisions,
        List<AuditLog> audits,
        Dictionary<Guid, (DateTimeOffset Timestamp, string Actor, string? Slug)> projectDeletions,
        Func<Guid?, string?, string> scopeOf,
        List<InternalRow> output)
    {
        var pkgAudits = audits
            .Where(a => a.Action is "PackageDecision.Approved" or "PackageDecision.Denied" or "PackageDecision.Revoked")
            .ToList();

        // Map replaced and revoked IDs from audit entries (§3.2 rule 4).
        var replacedBy = new Dictionary<Guid, (DateTimeOffset Timestamp, string Actor)>();
        var revokedByAudit = new Dictionary<Guid, (DateTimeOffset Timestamp, string Actor)>();

        foreach (var audit in pkgAudits)
        {
            if (audit.Action is "PackageDecision.Approved" or "PackageDecision.Denied"
                && TryParseObject(audit.DetailsJson, out var root))
            {
                if (ReadGuid(root, "replaces") is { } oldId)
                {
                    replacedBy[oldId] = (audit.Timestamp, NonEmptyOrNotRecorded(audit.Actor));
                }
            }
            else if (audit.Action == "PackageDecision.Revoked" && Guid.TryParse(audit.EntityId, out var revId))
            {
                revokedByAudit[revId] = (audit.Timestamp, NonEmptyOrNotRecorded(audit.Actor));
            }
        }

        var seenIds = new HashSet<Guid>();

        // 1. Every row currently in package_decisions (in force AND ended rows for existing projects).
        foreach (var d in packageDecisions)
        {
            seenIds.Add(d.Id);
            var isEnded = d.RevokedAt.HasValue;
            string? endedHow = null;
            string? endedBy = null;
            string? endReason = null;

            if (isEnded)
            {
                if (replacedBy.TryGetValue(d.Id, out var rep))
                {
                    endedHow = "Replaced";
                    endedBy = !string.IsNullOrWhiteSpace(d.RevokedBy) ? d.RevokedBy : rep.Actor;
                }
                else if (revokedByAudit.TryGetValue(d.Id, out var rev))
                {
                    endedHow = "Revoked";
                    endedBy = !string.IsNullOrWhiteSpace(d.RevokedBy) ? d.RevokedBy : rev.Actor;
                }
                else
                {
                    endedHow = NotRecorded;
                    endedBy = NonEmptyOrNotRecorded(d.RevokedBy);
                }

                endReason = NotRecorded;
            }

            output.Add(new InternalRow(d.ProjectId, new DecisionRegisterRow(
                Type: TypePackageDecision,
                Id: d.Id.ToString(),
                Scope: scopeOf(d.ProjectId, d.Project?.Slug),
                Subject: FormatPackageSubject(d.Ecosystem, d.NamePattern, d.VersionPattern),
                Decision: d.Decision.ToString(),
                DecidedBy: NonEmptyOrNotRecorded(d.ReviewedBy),
                DecidedAt: d.ReviewedAt,
                Reason: NonEmptyOrNotRecorded(d.Notes),
                Evidence: NonEmptyOrNotRecorded(d.EvidenceRef),
                LicensesAtReview: d.LicensesAtReview.Length > 0 ? string.Join(", ", d.LicensesAtReview) : NotRecorded,
                State: isEnded ? StateEnded : StateInForce,
                EndedAt: d.RevokedAt,
                EndedBy: endedBy,
                EndedHow: endedHow,
                EndReason: endReason)));
        }

        // 2. Package decisions that are gone from package_decisions (e.g. cascade-deleted with their project) + unreadable audit rows.
        foreach (var audit in pkgAudits)
        {
            var hasGuid = Guid.TryParse(audit.EntityId, out var id);
            if (hasGuid && seenIds.Contains(id))
            {
                // Still check if an audit entry is unreadable? No, the authoritative table row already exists for valid IDs.
                continue;
            }

            if (audit.Action == "PackageDecision.Revoked")
            {
                // If an Approved/Denied audit exists for this ID it will handle it; skip valid Revoked entries unless orphaned later.
                continue;
            }

            if (hasGuid) seenIds.Add(id);

            if (!TryParseObject(audit.DetailsJson, out var root))
            {
                output.Add(UnreadableRow(TypePackageDecision, audit));
                continue;
            }

            var ecosystem = ReadString(root, "ecosystem");
            var namePattern = ReadString(root, "namePattern");
            var versionPattern = ReadString(root, "versionPattern");
            var decision = ReadString(root, "decision");
            if (string.IsNullOrWhiteSpace(ecosystem) || string.IsNullOrWhiteSpace(namePattern) || string.IsNullOrWhiteSpace(decision))
            {
                output.Add(UnreadableRow(TypePackageDecision, audit));
                continue;
            }

            var projId = ReadGuid(root, "projectId");
            var notes = ReadString(root, "notes");
            var evidence = ReadString(root, "evidenceRef");
            var licenses = ReadStringArray(root, "licensesAtReview");

            DateTimeOffset? endedAt;
            string endedBy;
            string endedHow;

            if (hasGuid && replacedBy.TryGetValue(id, out var rep))
            {
                endedAt = rep.Timestamp;
                endedBy = rep.Actor;
                endedHow = "Replaced";
            }
            else if (hasGuid && revokedByAudit.TryGetValue(id, out var rev))
            {
                endedAt = rev.Timestamp;
                endedBy = rev.Actor;
                endedHow = "Revoked";
            }
            else if (projId.HasValue && projectDeletions.TryGetValue(projId.Value, out var pdel))
            {
                endedAt = pdel.Timestamp;
                endedBy = pdel.Actor;
                endedHow = "ProjectDeleted";
            }
            else
            {
                endedAt = null;
                endedBy = NotRecorded;
                endedHow = NotRecorded;
            }

            output.Add(new InternalRow(projId, new DecisionRegisterRow(
                Type: TypePackageDecision,
                Id: hasGuid ? id.ToString() : audit.EntityId,
                Scope: scopeOf(projId, null),
                Subject: FormatPackageSubject(ecosystem, namePattern, versionPattern),
                Decision: decision,
                DecidedBy: NonEmptyOrNotRecorded(audit.Actor),
                DecidedAt: audit.Timestamp,
                Reason: NonEmptyOrNotRecorded(notes),
                Evidence: NonEmptyOrNotRecorded(evidence),
                LicensesAtReview: licenses.Length > 0 ? string.Join(", ", licenses) : NotRecorded,
                State: StateEnded,
                EndedAt: endedAt,
                EndedBy: endedBy,
                EndedHow: endedHow,
                EndReason: NotRecorded)));
        }

        // 3. Any orphaned PackageDecision.Revoked audit entry whose decision was neither in table nor in Approved/Denied audit.
        foreach (var audit in pkgAudits.Where(a => a.Action == "PackageDecision.Revoked"))
        {
            var hasGuid = Guid.TryParse(audit.EntityId, out var id);
            if (hasGuid && seenIds.Contains(id)) continue;
            if (hasGuid) seenIds.Add(id);

            if (!TryParseObject(audit.DetailsJson, out var root))
            {
                output.Add(UnreadableRow(TypePackageDecision, audit));
                continue;
            }

            var ecosystem = ReadString(root, "ecosystem");
            var namePattern = ReadString(root, "namePattern");
            var versionPattern = ReadString(root, "versionPattern");
            var decision = ReadString(root, "decision");
            if (string.IsNullOrWhiteSpace(ecosystem) || string.IsNullOrWhiteSpace(namePattern) || string.IsNullOrWhiteSpace(decision))
            {
                output.Add(UnreadableRow(TypePackageDecision, audit));
                continue;
            }

            var projId = ReadGuid(root, "projectId");
            var licenses = ReadStringArray(root, "licensesAtReview");
            output.Add(new InternalRow(projId, new DecisionRegisterRow(
                Type: TypePackageDecision,
                Id: hasGuid ? id.ToString() : audit.EntityId,
                Scope: scopeOf(projId, null),
                Subject: FormatPackageSubject(ecosystem, namePattern, versionPattern),
                Decision: decision,
                DecidedBy: NotRecorded,
                DecidedAt: null,
                Reason: NonEmptyOrNotRecorded(ReadString(root, "notes")),
                Evidence: NonEmptyOrNotRecorded(ReadString(root, "evidenceRef")),
                LicensesAtReview: licenses.Length > 0 ? string.Join(", ", licenses) : NotRecorded,
                State: StateEnded,
                EndedAt: audit.Timestamp,
                EndedBy: NonEmptyOrNotRecorded(audit.Actor),
                EndedHow: "Revoked",
                EndReason: NotRecorded)));
        }
    }

    private static void BuildIdentificationRuleRows(
        List<LicenseIdentificationRule> liveRules,
        List<AuditLog> audits,
        List<InternalRow> output)
    {
        var seenIds = new HashSet<Guid>();

        foreach (var r in liveRules)
        {
            seenIds.Add(r.Id);
            output.Add(new InternalRow(null, new DecisionRegisterRow(
                Type: TypeIdentificationRule,
                Id: r.Id.ToString(),
                Scope: "Global",
                Subject: FormatPackageSubject(r.Ecosystem, r.NamePattern, r.VersionPattern),
                Decision: $"Identified as {r.LicenseId}",
                DecidedBy: NonEmptyOrNotRecorded(r.CreatedBy),
                DecidedAt: r.CreatedAt,
                Reason: NonEmptyOrNotRecorded(r.Reason),
                Evidence: NonEmptyOrNotRecorded(r.Reference),
                LicensesAtReview: null,
                State: StateInForce,
                EndedAt: null,
                EndedBy: null,
                EndedHow: null,
                EndReason: null)));
        }

        var ruleAudits = audits
            .Where(a => a.Action is "LicenseIdentificationRule.Created" or "LicenseIdentificationRule.Deleted")
            .GroupBy(a => a.EntityId, StringComparer.OrdinalIgnoreCase);

        foreach (var group in ruleAudits)
        {
            if (Guid.TryParse(group.Key, out var ruleId) && seenIds.Contains(ruleId))
            {
                continue;
            }

            var created = group.FirstOrDefault(a => a.Action == "LicenseIdentificationRule.Created");
            var deleted = group.LastOrDefault(a => a.Action == "LicenseIdentificationRule.Deleted");
            var source = created ?? deleted;
            if (source is null) continue;

            if (!TryParseObject(source.DetailsJson, out var root))
            {
                output.Add(UnreadableRow(TypeIdentificationRule, source));
                continue;
            }

            var ecosystem = ReadString(root, "ecosystem");
            var namePattern = ReadString(root, "namePattern");
            var versionPattern = ReadString(root, "versionPattern");
            var licenseId = ReadString(root, "licenseId");
            if (string.IsNullOrWhiteSpace(ecosystem) || string.IsNullOrWhiteSpace(namePattern) || string.IsNullOrWhiteSpace(licenseId))
            {
                output.Add(UnreadableRow(TypeIdentificationRule, source));
                continue;
            }

            var reason = ReadString(root, "reason");
            var reference = ReadString(root, "reference");
            if ((string.IsNullOrWhiteSpace(reason) || string.IsNullOrWhiteSpace(reference))
                && deleted is not null && !ReferenceEquals(deleted, source)
                && TryParseObject(deleted.DetailsJson, out var delRoot))
            {
                reason ??= ReadString(delRoot, "reason");
                reference ??= ReadString(delRoot, "reference");
            }

            output.Add(new InternalRow(null, new DecisionRegisterRow(
                Type: TypeIdentificationRule,
                Id: group.Key,
                Scope: "Global",
                Subject: FormatPackageSubject(ecosystem, namePattern, versionPattern),
                Decision: $"Identified as {licenseId}",
                DecidedBy: created is not null ? NonEmptyOrNotRecorded(created.Actor) : NotRecorded,
                DecidedAt: created?.Timestamp,
                Reason: NonEmptyOrNotRecorded(reason),
                Evidence: NonEmptyOrNotRecorded(reference),
                LicensesAtReview: null,
                State: StateEnded,
                EndedAt: deleted?.Timestamp,
                EndedBy: deleted is not null ? NonEmptyOrNotRecorded(deleted.Actor) : NotRecorded,
                EndedHow: deleted is not null ? "Deleted" : NotRecorded,
                EndReason: NotRecorded)));
        }
    }

    public static string BuildJson(DecisionRegisterReport report) =>
        JsonSerializer.Serialize(report, PrettyJson);

    public static string BuildCsv(DecisionRegisterReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Type,Id,Scope,Subject,Decision,DecidedBy,DecidedAt,Reason,Evidence,LicensesAtReview,State,EndedAt,EndedBy,EndedHow,EndReason");
        foreach (var r in report.Rows)
        {
            sb.AppendLine(string.Join(",",
                CsvText.Cell(r.Type),
                CsvText.Cell(r.Id),
                CsvText.Cell(r.Scope),
                CsvText.Cell(r.Subject),
                CsvText.Cell(r.Decision),
                CsvText.Cell(r.DecidedBy),
                CsvText.Cell(FormatDecidedTimestamp(r.DecidedAt)),
                CsvText.Cell(r.Reason),
                CsvText.Cell(r.Evidence ?? ""),
                CsvText.Cell(r.LicensesAtReview ?? ""),
                CsvText.Cell(r.State),
                CsvText.Cell(FormatEndedTimestamp(r.State, r.EndedAt)),
                CsvText.Cell(r.EndedBy ?? ""),
                CsvText.Cell(r.EndedHow ?? ""),
                CsvText.Cell(r.EndReason ?? "")));
        }
        return sb.ToString();
    }

    public static string BuildHtml(DecisionRegisterReport report)
    {
        var body = new StringBuilder();
        body.AppendLine("<h1>Register of License and Package Decisions</h1>");
        body.AppendLine($"<p class=\"meta\">Rows: <strong>{report.RowCount}</strong> &middot; Generated: {H(FormatDecidedTimestamp(report.GeneratedAt))} &middot; Generated By: <strong>{H(report.GeneratedBy)}</strong><br/>Filters: {H(DescribeFilters(report.Filters))}</p>");
        body.AppendLine("<p class=\"small\">Includes package decisions, license policies, and license identification rules (in force and ended). Suppressions are exported in the separate Risk-Acceptance &amp; Suppression Register.</p>");

        body.AppendLine("<table><thead><tr>");
        foreach (var col in new[]
        {
            "Type", "Id", "Scope", "Subject", "Decision", "DecidedBy", "DecidedAt",
            "Reason", "Evidence", "LicensesAtReview", "State", "EndedAt", "EndedBy", "EndedHow", "EndReason"
        })
        {
            body.Append($"<th>{col}</th>");
        }
        body.AppendLine("</tr></thead><tbody>");

        foreach (var r in report.Rows)
        {
            body.Append("<tr>");
            body.Append($"<td>{H(r.Type)}</td>");
            body.Append($"<td><code>{H(r.Id)}</code></td>");
            body.Append($"<td>{H(r.Scope)}</td>");
            body.Append($"<td><code>{H(r.Subject)}</code></td>");
            body.Append($"<td>{H(r.Decision)}</td>");
            body.Append($"<td>{H(r.DecidedBy)}</td>");
            body.Append($"<td>{H(FormatDecidedTimestamp(r.DecidedAt))}</td>");
            body.Append($"<td>{H(r.Reason)}</td>");
            body.Append($"<td>{H(r.Evidence ?? "")}</td>");
            body.Append($"<td>{H(r.LicensesAtReview ?? "")}</td>");
            body.Append($"<td>{H(r.State)}</td>");
            body.Append($"<td>{H(FormatEndedTimestamp(r.State, r.EndedAt))}</td>");
            body.Append($"<td>{H(r.EndedBy ?? "")}</td>");
            body.Append($"<td>{H(r.EndedHow ?? "")}</td>");
            body.Append($"<td>{H(r.EndReason ?? "")}</td>");
            body.AppendLine("</tr>");
        }

        body.AppendLine("</tbody></table>");
        return ComplianceReportBuilder.WrapPrintableHtml("Tromba Portal — Register of License and Package Decisions", body.ToString());
    }

    public static string DescribeFilters(DecisionRegisterFilters f)
    {
        var typePart = f.Types.Count == 3 ? "All" : string.Join(", ", f.Types);
        var scopePart = f.ProjectId.HasValue ? (f.ProjectSlug ?? f.ProjectId.Value.ToString()) + " (+ Global)" : "All";
        var fromPart = f.From?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "none";
        var toPart = f.To?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "none";
        return $"type={typePart}; state={f.State}; scope={scopePart}; from={fromPart}; to={toPart}";
    }

    public static string BuildFileName(DecisionRegisterFilters f, DateTimeOffset generatedAt, string ext)
    {
        var parts = new List<string> { "tromba-decision-register" };
        if (f.ProjectSlug is { Length: > 0 } slug)
        {
            parts.Add(SanitizeFilePart(slug));
        }
        if (f.State != StateAll)
        {
            parts.Add(f.State.ToLowerInvariant());
        }
        if (f.Types.Count is > 0 and < 3)
        {
            parts.Add(string.Join("-", f.Types.Select(t => t.ToLowerInvariant())));
        }
        if (f.From.HasValue || f.To.HasValue)
        {
            parts.Add($"{f.From?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "start"}_to_{f.To?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "now"}");
        }
        parts.Add(generatedAt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        return $"{string.Join('-', parts)}.{ext}";
    }

    public static string SanitizeHeaderValue(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        var collapsed = Regex.Replace(value, @"[\x00-\x1F\x7F]+", " ").Trim();
        var sb = new StringBuilder(collapsed.Length);
        foreach (var rune in collapsed.EnumerateRunes())
        {
            if (rune.Value is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)rune.Value);
            }
            else
            {
                sb.Append(Uri.EscapeDataString(rune.ToString()));
            }
        }
        return sb.ToString();
    }

    private static string SanitizeFilePart(string raw)
    {
        var clean = Regex.Replace(raw.Trim().ToLowerInvariant(), @"[^a-z0-9._-]+", "-").Trim('-');
        return clean.Length == 0 ? "project" : clean[..Math.Min(clean.Length, 40)];
    }

    private static string FormatDecidedTimestamp(DateTimeOffset? dt) =>
        dt.HasValue ? dt.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) : NotRecorded;

    private static string FormatEndedTimestamp(string state, DateTimeOffset? dt) =>
        state == StateInForce
            ? ""
            : dt.HasValue
                ? dt.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
                : NotRecorded;

    private static string FormatPackageSubject(string ecosystem, string namePattern, string? versionPattern) =>
        $"{ecosystem}:{namePattern}@{(string.IsNullOrWhiteSpace(versionPattern) ? "*" : versionPattern)}";

    private static string NonEmptyOrNotRecorded(string? value) =>
        string.IsNullOrWhiteSpace(value) ? NotRecorded : value.Trim();

    private static string H(string value) => WebUtility.HtmlEncode(value);

    private static InternalRow UnreadableRow(string type, AuditLog audit) =>
        new(null, new DecisionRegisterRow(
            Type: type,
            Id: string.IsNullOrWhiteSpace(audit.EntityId) ? audit.Id.ToString() : audit.EntityId,
            Scope: NotRecorded,
            Subject: NotRecorded,
            Decision: UnreadableDetails,
            DecidedBy: NonEmptyOrNotRecorded(audit.Actor),
            DecidedAt: audit.Timestamp,
            Reason: UnreadableDetails,
            Evidence: NotRecorded,
            LicensesAtReview: null,
            State: StateEnded,
            EndedAt: null,
            EndedBy: NotRecorded,
            EndedHow: NotRecorded,
            EndReason: NotRecorded));

    private static bool TryParseObject(string? json, out JsonElement root)
    {
        root = default;
        if (string.IsNullOrWhiteSpace(json)) return false;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            root = doc.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryGetProp(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
        {
            if (obj.TryGetProperty(name, out value)) return true;
            foreach (var prop in obj.EnumerateObject())
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }

    private static string? ReadString(JsonElement obj, string name) =>
        TryGetProp(obj, name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()?.Trim()
            : null;

    private static Guid? ReadGuid(JsonElement obj, string name) =>
        ReadString(obj, name) is { Length: > 0 } s && Guid.TryParse(s, out var g) ? g : null;

    private static string[] ReadStringArray(JsonElement obj, string name)
    {
        if (!TryGetProp(obj, name, out var prop) || prop.ValueKind != JsonValueKind.Array) return [];
        var list = new List<string>();
        foreach (var item in prop.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString()?.Trim() is { Length: > 0 } text)
            {
                list.Add(text);
            }
        }
        return [.. list];
    }

    private sealed class PolicyVersion
    {
        public required string Id { get; init; }
        public Guid? ProjectId { get; init; }
        public required string Scope { get; init; }
        public required string Subject { get; init; }
        public required string Decision { get; init; }
        public required string DecidedBy { get; init; }
        public DateTimeOffset? DecidedAt { get; init; }
        public required string Reason { get; init; }
        public DateTimeOffset? EndedAt { get; private set; }
        public string? EndedBy { get; private set; }
        public string? EndedHow { get; private set; }
        public string? EndReason { get; private set; }

        public void End(DateTimeOffset? at, string by, string how, string reason)
        {
            EndedAt = at;
            EndedBy = by;
            EndedHow = how;
            EndReason = reason;
        }

        public InternalRow ToInternalRow() => new(ProjectId, new DecisionRegisterRow(
            Type: TypeLicensePolicy,
            Id: Id,
            Scope: Scope,
            Subject: Subject,
            Decision: Decision,
            DecidedBy: DecidedBy,
            DecidedAt: DecidedAt,
            Reason: Reason,
            Evidence: null,
            LicensesAtReview: null,
            State: EndedHow is null ? StateInForce : StateEnded,
            EndedAt: EndedAt,
            EndedBy: EndedBy,
            EndedHow: EndedHow,
            EndReason: EndReason));
    }
}
