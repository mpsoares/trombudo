using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

public sealed class ScanIngestionService(
    TrombaDbContext db,
    IOptions<IngestionOptions> options,
    ILogger<ScanIngestionService> logger)
{
    public static readonly JsonSerializerOptions SummaryJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public async Task<ScanIngestionResult> IngestAsync(
        CreateScanRequest request,
        Guid? scopedProjectId,
        Guid apiKeyId,
        string actor,
        CancellationToken ct,
        ScanReadNotes? readNotes = null)
    {
        var errors = ValidateRequest(request);
        if (errors.Count > 0)
        {
            return ScanIngestionResult.ValidationFailed(errors);
        }

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                return await IngestOnceAsync(request, scopedProjectId, apiKeyId, actor, readNotes, ct);
            }
            catch (DbUpdateException ex) when (ex.InnerException is PostgresException
                { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "IX_projects_Slug" })
            {
                // Disposing the failed transaction rolled it back. Drop the unsaved project, audit and
                // scan before looking up the winner in a fresh transaction. Retry only this slug race.
                db.ChangeTracker.Clear();
            }
        }

        return ScanIngestionResult.DuplicateProject();
    }

    private async Task<ScanIngestionResult> IngestOnceAsync(
        CreateScanRequest request, Guid? scopedProjectId, Guid apiKeyId, string actor,
        ScanReadNotes? readNotes, CancellationToken ct)
    {
        var warnings = new List<string>(readNotes?.Warnings ?? []);

        // The reader marks values it cannot read as anything safe. Those are left out, never stored under a guessed meaning.
        var findingInputs = (request.Findings ?? []).Where(f => Enum.IsDefined(f.Type)).ToList();
        var skippedFindings = (request.Findings?.Count ?? 0) - findingInputs.Count;
        var localSuppressionInputs = (request.LocalSuppressions ?? []).Where(l => Enum.IsDefined(l.TargetType)).ToList();
        if (skippedFindings > 0)
        {
            warnings.Add($"{skippedFindings} finding(s) with an unrecognised type were left out. Findings this scan did not list are held open until a scan lists them.");
        }
        if (localSuppressionInputs.Count < (request.LocalSuppressions?.Count ?? 0))
        {
            warnings.Add($"{(request.LocalSuppressions?.Count ?? 0) - localSuppressionInputs.Count} local suppression(s) with an unrecognised target type were not imported.");
        }

        var now = DateTimeOffset.UtcNow;
        // A client-supplied timestamp may backfill the past but never run ahead of the server clock:
        // a future value would pin the baseline high-water mark and make every later scan look "late".
        var scannedAt = request.ScannedAt is { } clientScannedAt && clientScannedAt < now ? clientScannedAt : now;
        var slug = request.ProjectSlug.Trim().ToLowerInvariant();
        var branch = request.Branch.Trim();
        var commitSha = request.CommitSha.Trim();
        var projectName = string.IsNullOrWhiteSpace(request.ProjectName) ? null : request.ProjectName.Trim();
        var requestedDefaultBranch = string.IsNullOrWhiteSpace(request.DefaultBranch) ? null : request.DefaultBranch.Trim();
        var repositoryUrl = string.IsNullOrWhiteSpace(request.RepositoryUrl) ? null : request.RepositoryUrl.Trim();

        var dedupedPackages = DeduplicatePackages(request.Packages);
        var dedupedFindings = DeduplicateFindings(findingInputs);
        var assessment = AssessmentEvidence.Normalize(request.Assessment);

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        var project = await db.Projects.FirstOrDefaultAsync(p => p.Slug == slug, ct);

        if (scopedProjectId is not null)
        {
            if (project is null || project.Id != scopedProjectId.Value)
            {
                await tx.RollbackAsync(ct);
                return ScanIngestionResult.Forbidden("This API key is not authorized for the requested project.");
            }
        }

        var isNewProject = project is null;
        if (project is null)
        {
            if (!(request.CreateProject ?? options.Value.ImplicitProjectCreation))
            {
                await tx.RollbackAsync(ct);
                return ScanIngestionResult.ProjectNotFound(slug);
            }

            project = new Project
            {
                Id = Guid.NewGuid(),
                Slug = slug,
                Name = projectName ?? slug,
                DefaultBranch = requestedDefaultBranch ?? "main",
                ProtectedBranches = [requestedDefaultBranch ?? "main"],
                RepositoryUrl = repositoryUrl,
                LastScanAt = scannedAt,
                CreatedAt = now
            };
            db.Projects.Add(project);
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = actor,
                Action = "Project.Created",
                EntityType = nameof(Project),
                EntityId = project.Id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    project.Slug, project.Name, project.DefaultBranch, project.ProtectedBranches,
                    Source = "scan-ingest", ApiKeyId = apiKeyId
                }),
                Timestamp = now
            });
        }
        else
        {
            if (projectName is not null)
            {
                project.Name = projectName;
            }

            // The client only seeds a project's default branch. Changing it, or what is protected, is done in project setup.
            if (requestedDefaultBranch is not null && !string.Equals(requestedDefaultBranch, project.DefaultBranch, StringComparison.Ordinal))
            {
                warnings.Add($"DefaultBranch '{requestedDefaultBranch}' was ignored: this project's default branch is '{project.DefaultBranch}'. Branches are set in project setup.");
            }

            if (repositoryUrl is not null)
            {
                project.RepositoryUrl = repositoryUrl;
            }

            if (project.LastScanAt is null || scannedAt >= project.LastScanAt.Value)
            {
                project.LastScanAt = scannedAt;
            }
        }

        // Only a protected branch may move the baseline, and the newest protected scan (of any protected branch) is the high-water mark.
        var protectedBranches = project.EffectiveProtectedBranches();
        var isProtectedBranch = project.IsProtectedBranch(branch);
        var lastBaselineScan = isNewProject ? null : await db.Scans.AsNoTracking()
            .Where(s => s.ProjectId == project.Id && protectedBranches.Contains(s.Branch))
            .MaxAsync(s => (DateTimeOffset?)s.ScannedAt, ct);
        // Keep late uploads in the scan log without reopening or resolving a newer baseline.
        var shouldUpdateBaseline = isProtectedBranch && (lastBaselineScan == null || scannedAt >= lastBaselineScan);
        if (!isProtectedBranch && lastBaselineScan == null)
        {
            warnings.Add($"This project has no baseline yet and branch '{branch}' is not protected ({string.Join(", ", protectedBranches)}), so the scan was recorded without a dependency list or findings.");
        }

        var scan = new Scan
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            Branch = branch,
            CommitSha = commitSha,
            Source = request.Source,
            ScannedAt = scannedAt,
            SummaryJson = "{}"
        };
        ApplyAssessment(scan, assessment);
        db.Scans.Add(scan);

        // The project carries the assessment behind its current baseline. Only a baseline scan moves it, and a scan that reported
        // nothing resets it to "not reported" rather than leaving an older scan's verdict looking current.
        if (shouldUpdateBaseline)
        {
            project.BaselineAssessmentStatus = assessment?.Status;
            project.BaselineReportView = assessment?.ViewKind;
            project.BaselineScanId = scan.Id;
        }

        // Persist Project & Scan first so foreign keys on ProjectDependencies and Findings are satisfied.
        await db.SaveChangesAsync(ct);

        // Collect every distinct package referenced by SBOM packages or findings and upsert into catalog.
        var packageLicenses = new Dictionary<PackageKey, string?>();
        foreach (var (pkgKey, pkgInfo) in dedupedPackages)
        {
            packageLicenses[pkgKey] = pkgInfo.License;
        }
        foreach (var finding in dedupedFindings.Values)
        {
            packageLicenses.TryAdd(finding.PackageKey, null);
        }

        var packageIdMap = await UpsertPackagesAsync(packageLicenses, ct);

        var licenseTextsOmitted = 0;
        var incomplete = assessment?.Incomplete ?? false;
        // A finding left out of the upload is not a finding the scan showed to be fixed, so it cannot resolve anything either.
        var holdUnlisted = incomplete || skippedFindings > 0;

        // A failed assessment cannot describe the inventory, so the previous dependency list (and everything on it) stays.
        var inventoryKept = shouldUpdateBaseline && (assessment?.KeepsInventory ?? false);
        if (shouldUpdateBaseline && !inventoryKept)
        {
            var texts = SelectLicenseTexts(dedupedPackages);
            licenseTextsOmitted = texts.Omitted;

            await db.ProjectDependencies
                .Where(d => d.ProjectId == project.Id)
                .ExecuteDeleteAsync(ct);

            foreach (var (pkgKey, pkgInfo) in dedupedPackages)
            {
                var dependency = new ProjectDependency
                {
                    ProjectId = project.Id,
                    PackageId = packageIdMap[pkgKey],
                    IsTransitive = pkgInfo.IsTransitive,
                    LastSeenScanId = scan.Id,
                    License = pkgInfo.License
                };
                ApplyLicenseEvidence(dependency, pkgInfo.Evidence);
                ApplyScope(dependency, pkgInfo.Scope);
                if (texts.Links.TryGetValue(pkgKey, out var link))
                {
                    dependency.LicenseTextSha256 = link.License;
                    dependency.NoticeTextSha256 = link.Notice;
                }

                db.ProjectDependencies.Add(dependency);
            }

            await StoreLicenseTextsAsync(texts.Accepted, now, ct);
        }

        var newFindingsCount = 0;
        var resolvedFindingsCount = 0;
        var unconfirmedFindingsCount = 0;

        if (shouldUpdateBaseline)
        {
            var existingFindings = await db.Findings
                .Where(f => f.ProjectId == project.Id)
                .ToListAsync(ct);

            var existingByKey = existingFindings.ToDictionary(f => (f.PackageId, f.ExternalId));
            var incomingKeys = new HashSet<(Guid PackageId, string ExternalId)>();

            foreach (var incoming in dedupedFindings.Values)
            {
                var packageId = packageIdMap[incoming.PackageKey];
                var findingKey = (packageId, incoming.ExternalId);
                incomingKeys.Add(findingKey);

                if (existingByKey.TryGetValue(findingKey, out var existing))
                {
                    existing.Type = incoming.Type;
                    existing.Severity = incoming.Severity;
                    existing.FixedVersion = incoming.FixedVersion;
                    existing.EpssScore = incoming.EpssScore;
                    existing.IsKev = incoming.IsKev;
                    ApplyReachability(existing, incoming.Reachability, commitSha, scannedAt);
                    existing.LastSeenAt = scannedAt;
                    existing.IsUnconfirmed = false;

                    if (incoming.IsSuppressed)
                    {
                        existing.Status = FindingStatus.Suppressed;
                    }
                    else if (existing.Status == FindingStatus.Resolved)
                    {
                        existing.Status = FindingStatus.Open;
                    }
                }
                else
                {
                    var created = new Finding
                    {
                        Id = Guid.NewGuid(),
                        ProjectId = project.Id,
                        PackageId = packageId,
                        Type = incoming.Type,
                        ExternalId = incoming.ExternalId,
                        Severity = incoming.Severity,
                        FixedVersion = incoming.FixedVersion,
                        EpssScore = incoming.EpssScore,
                        IsKev = incoming.IsKev,
                        Status = incoming.IsSuppressed ? FindingStatus.Suppressed : FindingStatus.Open,
                        FirstSeenAt = scannedAt,
                        LastSeenAt = scannedAt
                    };
                    ApplyReachability(created, incoming.Reachability, commitSha, scannedAt);
                    db.Findings.Add(created);
                    newFindingsCount++;
                }
            }

            foreach (var existing in existingFindings)
            {
                if (incomingKeys.Contains((existing.PackageId, existing.ExternalId)))
                {
                    continue;
                }

                if (existing.Status == FindingStatus.Resolved)
                {
                    existing.IsUnconfirmed = false;
                }
                else if (holdUnlisted)
                {
                    // The assessment could not look at everything (or left findings out of this view or out of the upload), so a
                    // finding missing from it has not been shown to be fixed. Keep it open and say so.
                    existing.IsUnconfirmed = true;
                    unconfirmedFindingsCount++;
                }
                else
                {
                    existing.Status = FindingStatus.Resolved;
                    existing.IsUnconfirmed = false;
                    resolvedFindingsCount++;
                }
            }

            // Surface local .tromba/suppressions.yaml rules as Pending suppression requests for Auditor review
            // (deduplicated against existing Pending/Approved suppressions; never auto-approved).
            if (localSuppressionInputs.Count > 0)
            {
                await ImportLocalSuppressionsAsPendingAsync(project, localSuppressionInputs, now, ct);
            }
        }

        var summary = BuildSummary(dedupedPackages, dedupedFindings.Values, newFindingsCount, resolvedFindingsCount, unconfirmedFindingsCount);
        scan.SummaryJson = JsonSerializer.Serialize(summary, SummaryJsonOptions);

        await SlaRecorder.SaveAsync(db, scannedAt, ct);
        await tx.CommitAsync(ct);

        if (isNewProject)
        {
            logger.LogInformation("Project {Slug} created by scan ingest (api key {ApiKeyId}, explicit={Explicit})",
                slug, apiKeyId, request.CreateProject == true);
            if (request.CreateProject is null)
            {
                warnings.Add($"Project '{slug}' was created implicitly because this client did not send createProject. Implicit creation is deprecated and off by default; upgrade the CLI and pass --portal-create-project.");
                logger.LogWarning("Deprecated implicit project creation for {Slug} by api key {ApiKeyId}", slug, apiKeyId);
            }
        }

        var response = new CreateScanResponse(
            ScanId: scan.Id,
            ProjectId: project.Id,
            ProjectSlug: project.Slug,
            Branch: scan.Branch,
            CommitSha: scan.CommitSha,
            Source: scan.Source,
            ScannedAt: scan.ScannedAt,
            DefaultBranchUpdated: shouldUpdateBaseline,
            Summary: summary,
            LicenseTextsOmitted: licenseTextsOmitted,
            Assessment: assessment is null
                ? null
                : new AssessmentOutcome(assessment.Status, assessment.ViewKind, incomplete, inventoryKept, unconfirmedFindingsCount),
            Warnings: warnings,
            ProjectCreated: isNewProject);

        return ScanIngestionResult.Succeeded(response);
    }

    /// <summary>
    /// Each default-branch scan replaces this project's evidence, and a scan without any clears it, so a curation rule that was
    /// fixed or removed cannot keep showing. Nothing else reads these columns.
    /// </summary>
    private static void ApplyAssessment(Scan scan, NormalizedAssessment? assessment)
    {
        scan.AssessmentId = assessment?.Id;
        scan.SourceRevision = assessment?.SourceRevision;
        scan.AssessmentStatus = assessment?.Status;
        scan.ReportViewKind = assessment?.ViewKind;
        scan.ReportViewTotal = assessment?.ViewTotal;
        scan.ReportViewVisible = assessment?.ViewVisible;
        scan.ReportViewFilters = assessment?.ViewFilters;
        scan.ReportViewSplitKey = assessment?.ViewSplitKey;
    }

    /// <summary>
    /// Where the package is used in this project and its lockfile digests. Replaced by each default-branch scan like the rest of
    /// the dependency row. Information only: nothing that scores, alerts or gates reads it.
    /// </summary>
    private static void ApplyScope(ProjectDependency dependency, NormalizedPackageScope? scope)
    {
        dependency.IsDev = scope?.IsDev;
        dependency.IsTestProject = scope?.IsTestProject ?? false;
        dependency.IsExcluded = scope?.Excluded ?? false;
        dependency.ExcludedBy = scope?.ExcludedBy;
        dependency.Hashes = scope?.Hashes;
    }

    private static void ApplyLicenseEvidence(ProjectDependency dependency, NormalizedLicenseEvidence? evidence)
    {
        dependency.LicenseSource = evidence?.LicenseSource;
        dependency.Obligations = evidence?.Obligations;

        var c = evidence?.Curation;
        dependency.CurationStatus = c?.Status;
        dependency.CurationDetectedLicense = c?.DetectedLicense;
        dependency.CurationDetectedSource = c?.DetectedSource;
        dependency.CurationRule = c?.Rule;
        dependency.CurationRuleVersion = c?.RuleVersion;
        dependency.CurationCatalog = c?.Catalog;
        dependency.CurationReplacement = c?.Replacement;
        dependency.CurationWhen = c?.When;
        dependency.CurationReason = c?.Reason;
        dependency.CurationAuthor = c?.Author;
        dependency.CurationReference = c?.Reference;
        dependency.CurationReviewBy = c?.ReviewBy;
        dependency.CurationExpires = c?.Expires;
    }

    private sealed record SelectedLicenseTexts(
        Dictionary<PackageKey, (string? License, string? Notice)> Links,
        Dictionary<string, NormalizedLicenseText> Accepted,
        int Omitted);

    /// <summary>
    /// Decides which uploaded texts will be kept. Texts over the per-text cap, or past the per-upload budget, are left out and
    /// counted so the caller is told. A package only gets a link for a text that was kept, so nothing points at a missing row.
    /// </summary>
    private static SelectedLicenseTexts SelectLicenseTexts(Dictionary<PackageKey, NormalizedPackageInfo> packages)
    {
        var omitted = packages.Values.Sum(p => p.Evidence?.OversizedTexts ?? 0);
        var accepted = new Dictionary<string, NormalizedLicenseText>(StringComparer.Ordinal);
        var links = new Dictionary<PackageKey, (string? License, string? Notice)>();
        var totalBytes = 0;

        bool Accept(NormalizedLicenseText? text)
        {
            if (text is null) return false;
            if (accepted.ContainsKey(text.Sha256)) return true;
            if (totalBytes + text.SizeBytes > LicenseEvidence.MaxTotalTextBytes)
            {
                omitted++;
                return false;
            }

            accepted[text.Sha256] = text;
            totalBytes += text.SizeBytes;
            return true;
        }

        // Key order keeps the choice of what fits the budget the same on every upload of the same scan.
        foreach (var (key, info) in packages.OrderBy(p => p.Key.Ecosystem, StringComparer.Ordinal)
                     .ThenBy(p => p.Key.Name, StringComparer.Ordinal)
                     .ThenBy(p => p.Key.Version, StringComparer.Ordinal))
        {
            if (info.Evidence is not { } evidence || (evidence.LicenseText is null && evidence.NoticeText is null))
            {
                continue;
            }

            var license = Accept(evidence.LicenseText) ? evidence.LicenseText!.Sha256 : null;
            var notice = Accept(evidence.NoticeText) ? evidence.NoticeText!.Sha256 : null;
            if (license is not null || notice is not null)
            {
                links[key] = (license, notice);
            }
        }

        return new SelectedLicenseTexts(links, accepted, omitted);
    }

    /// <summary>
    /// Stores each distinct text once. This only adds content-addressed rows: the portal computed the hash from the content, so a
    /// row can never hold text that does not match its key. The link from a project's package to the text is written on that
    /// project's own dependency row, never on the shared package.
    /// </summary>
    private async Task StoreLicenseTextsAsync(
        Dictionary<string, NormalizedLicenseText> accepted,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (accepted.Count == 0)
        {
            return;
        }

        var texts = accepted.Values.ToList();
        var hashes = texts.Select(t => t.Sha256).ToArray();
        var contents = texts.Select(t => t.Content).ToArray();
        var sizes = texts.Select(t => t.SizeBytes).ToArray();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO license_texts ("Sha256", "Content", "SizeBytes", "CreatedAt")
            SELECT h::char(64), c, s, {now}
            FROM unnest({hashes}, {contents}, {sizes}) AS t(h, c, s)
            ON CONFLICT ("Sha256") DO NOTHING
            """, ct);
    }

    /// <summary>Validation has already rejected unknown kinds and kind/reason conflicts, so this only picks the source.</summary>
    private static SuppressionReasonType ResolveReason(ScanLocalSuppressionInput local)
    {
        if (SuppressionTaxonomy.TryParseReasonType(local.ReasonType, out var reason))
        {
            return reason;
        }

        return SuppressionTaxonomy.TryParseVexKind(local.Kind, out var fromKind) ? fromKind : SuppressionReasonType.Temporary;
    }

    private async Task ImportLocalSuppressionsAsPendingAsync(
        Project project,
        IReadOnlyList<ScanLocalSuppressionInput> localSuppressions,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var existing = await db.Suppressions
            .AsNoTracking()
            .Where(s =>
                (s.ProjectId == project.Id || s.ProjectId == null)
                && (s.Status == SuppressionStatus.Pending || s.Status == SuppressionStatus.Approved)
                && s.ExpiresAt > now)
            .Select(s => new { s.TargetType, s.TargetValue })
            .ToListAsync(ct);

        var existingKeys = existing
            .Select(s => (s.TargetType, s.TargetValue.Trim().ToUpperInvariant()))
            .ToHashSet();

        foreach (var local in localSuppressions)
        {
            var target = local.TargetValue?.Trim();
            var justification = local.Justification?.Trim();
            if (string.IsNullOrWhiteSpace(target)
                || string.IsNullOrWhiteSpace(justification)
                || local.ExpiresAt is null
                || local.ExpiresAt.Value <= now)
            {
                continue;
            }

            if (target.Length > 300) target = target[..300];
            if (justification.Length > 2000) justification = justification[..2000];

            var dedupKey = (local.TargetType, target.ToUpperInvariant());
            if (!existingKeys.Add(dedupKey))
            {
                continue;
            }

            var requestedBy = string.IsNullOrWhiteSpace(local.Author)
                ? "tromba-cli:local-config"
                : local.Author.Trim();
            if (requestedBy.Length > 200) requestedBy = requestedBy[..200];

            var sup = new Suppression
            {
                Id = Guid.NewGuid(),
                ProjectId = project.Id,
                TargetType = local.TargetType,
                TargetValue = target,
                ReasonType = ResolveReason(local),
                Justification = justification,
                Status = SuppressionStatus.Pending,
                ExpiresAt = local.ExpiresAt.Value,
                RequestedBy = requestedBy
            };

            db.Suppressions.Add(sup);
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = requestedBy,
                Action = "Suppression.ImportedFromCli",
                EntityType = "Suppression",
                EntityId = sup.Id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    sup.ProjectId,
                    ProjectSlug = project.Slug,
                    sup.TargetType,
                    sup.TargetValue,
                    sup.ReasonType,
                    sup.Justification,
                    sup.Status,
                    sup.ExpiresAt
                }, SummaryJsonOptions),
                Timestamp = now
            });
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.SuppressionRequested,
                ProjectId = project.Id,
                PayloadJson = JsonSerializer.Serialize(new
                {
                    SuppressionId = sup.Id,
                    sup.ProjectId,
                    ProjectSlug = project.Slug,
                    sup.TargetType,
                    sup.TargetValue,
                    sup.ReasonType,
                    sup.Justification,
                    sup.ExpiresAt,
                    sup.RequestedBy
                }, SummaryJsonOptions),
                CreatedAt = now,
                NextAttemptAt = now
            });
        }
    }

    private async Task<Dictionary<PackageKey, Guid>> UpsertPackagesAsync(
        Dictionary<PackageKey, string?> packageLicenses,
        CancellationToken ct)
    {
        if (packageLicenses.Count == 0)
        {
            return [];
        }

        var keyList = packageLicenses.Keys.ToList();
        var ids = new Guid[keyList.Count];
        var ecosystems = new string[keyList.Count];
        var names = new string[keyList.Count];
        var versions = new string[keyList.Count];
        var licenses = new string?[keyList.Count];

        for (var i = 0; i < keyList.Count; i++)
        {
            ids[i] = Guid.NewGuid();
            ecosystems[i] = keyList[i].Ecosystem;
            names[i] = keyList[i].Name;
            versions[i] = keyList[i].Version;
            licenses[i] = packageLicenses[keyList[i]];
        }

        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO packages ("Id", "Ecosystem", "Name", "Version", "License")
            SELECT id, eco, nm, ver, lic
            FROM unnest({ids}, {ecosystems}, {names}, {versions}, {licenses}) AS t(id, eco, nm, ver, lic)
            ON CONFLICT ("Ecosystem", "Name", "Version") DO UPDATE
            SET "License" = COALESCE(EXCLUDED."License", packages."License")
            """, ct);

        var distinctEcosystems = keyList.Select(k => k.Ecosystem).Distinct().ToArray();
        var distinctNames = keyList.Select(k => k.Name).Distinct().ToArray();

        var existing = await db.Packages
            .AsNoTracking()
            .Where(p => distinctEcosystems.Contains(p.Ecosystem) && distinctNames.Contains(p.Name))
            .Select(p => new { p.Id, p.Ecosystem, p.Name, p.Version })
            .ToListAsync(ct);

        var map = new Dictionary<PackageKey, Guid>(packageLicenses.Count);
        foreach (var pkg in existing)
        {
            var key = new PackageKey(pkg.Ecosystem, pkg.Name, pkg.Version);
            if (packageLicenses.ContainsKey(key))
            {
                map[key] = pkg.Id;
            }
        }

        return map;
    }

    private static Dictionary<PackageKey, NormalizedPackageInfo> DeduplicatePackages(IReadOnlyList<ScanPackageInput>? packages)
    {
        var result = new Dictionary<PackageKey, NormalizedPackageInfo>();
        if (packages is null)
        {
            return result;
        }

        foreach (var pkg in packages)
        {
            var key = PackageKey.Normalize(pkg.Ecosystem, pkg.Name, pkg.Version);
            var license = string.IsNullOrWhiteSpace(pkg.License) ? null : pkg.License.Trim();
            if (license is not null && license.Length > 200)
            {
                license = license[..200];
            }

            if (result.TryGetValue(key, out var existing))
            {
                // If a package appears as both direct and transitive, treat it as direct.
                result[key] = new NormalizedPackageInfo(
                    IsTransitive: existing.IsTransitive && pkg.IsTransitive,
                    License: existing.License ?? license,
                    Evidence: LicenseEvidence.Merge(existing.Evidence, LicenseEvidence.Normalize(pkg)),
                    Scope: AssessmentEvidence.Merge(existing.Scope, AssessmentEvidence.NormalizeScope(pkg)));
            }
            else
            {
                result[key] = new NormalizedPackageInfo(pkg.IsTransitive, license, LicenseEvidence.Normalize(pkg), AssessmentEvidence.NormalizeScope(pkg));
            }
        }

        return result;
    }

    /// <summary>
    /// A baseline scan that brings a verdict replaces the stored one. One that does not (reachability runs apart from scans, see
    /// <c>POST /api/v1/projects/{slug}/reachability</c>) keeps a verdict reached on this same commit and clears any other, because a
    /// verdict from an older commit must not keep showing as current. Nothing else reads these columns.
    /// </summary>
    private static void ApplyReachability(Finding finding, NormalizedReachability? reachability, string revision, DateTimeOffset analyzedAt)
    {
        if (reachability is null)
        {
            ReachabilityRollup.KeepOrClear(finding, revision);
            return;
        }

        ReachabilityRollup.Store(finding, reachability, revision, analyzedAt);
    }

    private static Dictionary<(PackageKey PackageKey, string ExternalId), NormalizedFinding> DeduplicateFindings(
        IReadOnlyList<ScanFindingInput>? findings)
    {
        var result = new Dictionary<(PackageKey PackageKey, string ExternalId), NormalizedFinding>();
        if (findings is null)
        {
            return result;
        }

        foreach (var finding in findings)
        {
            var pkgKey = PackageKey.Normalize(finding.Ecosystem, finding.PackageName, finding.PackageVersion);
            var externalId = finding.ExternalId.Trim();
            var fixedVersion = string.IsNullOrWhiteSpace(finding.FixedVersion) ? null : finding.FixedVersion.Trim();
            var compositeKey = (pkgKey, externalId);

            if (result.TryGetValue(compositeKey, out var existing))
            {
                result[compositeKey] = existing with
                {
                    Severity = finding.Severity > existing.Severity ? finding.Severity : existing.Severity,
                    FixedVersion = existing.FixedVersion ?? fixedVersion,
                    EpssScore = existing.EpssScore is null
                        ? finding.EpssScore
                        : finding.EpssScore is null
                            ? existing.EpssScore
                            : Math.Max(existing.EpssScore.Value, finding.EpssScore.Value),
                    IsKev = existing.IsKev || finding.IsKev,
                    IsSuppressed = existing.IsSuppressed || finding.IsSuppressed,
                    Reachability = ReachabilityRollup.Merge(existing.Reachability, ReachabilityRollup.Normalize(finding.Reachability))
                };
            }
            else
            {
                result[compositeKey] = new NormalizedFinding(
                    pkgKey,
                    finding.Type,
                    externalId,
                    finding.Severity,
                    fixedVersion,
                    finding.EpssScore,
                    finding.IsKev,
                    finding.IsSuppressed,
                    ReachabilityRollup.Normalize(finding.Reachability));
            }
        }

        return result;
    }

    private static ScanSummary BuildSummary(
        Dictionary<PackageKey, NormalizedPackageInfo> packages,
        IEnumerable<NormalizedFinding> findings,
        int newFindings,
        int resolvedFindings,
        int unconfirmedFindings)
    {
        var totalPackages = packages.Count;
        int production = 0, dev = 0, test = 0, excludedPackages = 0;
        foreach (var info in packages.Values)
        {
            switch (AssessmentRules.Classify(info.Scope?.IsDev, info.Scope?.IsTestProject ?? false))
            {
                case DependencyScope.Test: test++; break;
                case DependencyScope.Dev: dev++; break;
                default: production++; break;
            }

            if (info.Scope?.Excluded == true)
            {
                excludedPackages++;
            }
        }

        var transitivePackages = packages.Values.Count(p => p.IsTransitive);
        var directPackages = totalPackages - transitivePackages;

        int total = 0, critical = 0, high = 0, medium = 0, low = 0, unknown = 0, vuln = 0, license = 0;
        foreach (var f in findings)
        {
            total++;
            switch (f.Severity)
            {
                case FindingSeverity.Critical: critical++; break;
                case FindingSeverity.High: high++; break;
                case FindingSeverity.Medium: medium++; break;
                case FindingSeverity.Low: low++; break;
                default: unknown++; break;
            }

            if (f.Type == FindingType.Vulnerability)
            {
                vuln++;
            }
            else
            {
                license++;
            }
        }

        return new ScanSummary(
            TotalPackages: totalPackages,
            DirectPackages: directPackages,
            TransitivePackages: transitivePackages,
            TotalFindings: total,
            CriticalFindings: critical,
            HighFindings: high,
            MediumFindings: medium,
            LowFindings: low,
            UnknownFindings: unknown,
            VulnerabilityFindings: vuln,
            LicenseFindings: license,
            NewFindings: newFindings,
            ResolvedFindings: resolvedFindings,
            UnconfirmedFindings: unconfirmedFindings,
            ProductionPackages: production,
            DevPackages: dev,
            TestPackages: test,
            ExcludedPackages: excludedPackages);
    }

    private static Dictionary<string, string[]> ValidateRequest(CreateScanRequest request)
    {
        var errors = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        void AddError(string key, string message)
        {
            if (!errors.TryGetValue(key, out var list))
            {
                list = [];
                errors[key] = list;
            }
            list.Add(message);
        }

        if (string.IsNullOrWhiteSpace(request.ProjectSlug))
        {
            AddError(nameof(request.ProjectSlug), "ProjectSlug is required.");
        }
        else if (request.ProjectSlug.Trim().Length > 150)
        {
            AddError(nameof(request.ProjectSlug), "ProjectSlug must be 150 characters or fewer.");
        }

        if (request.ProjectName is not null && request.ProjectName.Trim().Length > 200)
        {
            AddError(nameof(request.ProjectName), "ProjectName must be 200 characters or fewer.");
        }

        if (request.DefaultBranch is not null && request.DefaultBranch.Trim().Length > 200)
        {
            AddError(nameof(request.DefaultBranch), "DefaultBranch must be 200 characters or fewer.");
        }

        if (request.RepositoryUrl is not null && request.RepositoryUrl.Trim().Length > 500)
        {
            AddError(nameof(request.RepositoryUrl), "RepositoryUrl must be 500 characters or fewer.");
        }

        if (string.IsNullOrWhiteSpace(request.Branch))
        {
            AddError(nameof(request.Branch), "Branch is required.");
        }
        else if (request.Branch.Trim().Length > 200)
        {
            AddError(nameof(request.Branch), "Branch must be 200 characters or fewer.");
        }

        if (string.IsNullOrWhiteSpace(request.CommitSha))
        {
            AddError(nameof(request.CommitSha), "CommitSha is required.");
        }
        else if (request.CommitSha.Trim().Length > 64)
        {
            AddError(nameof(request.CommitSha), "CommitSha must be 64 characters or fewer.");
        }

        if (request.Packages is not null)
        {
            for (var i = 0; i < request.Packages.Count; i++)
            {
                var pkg = request.Packages[i];
                if (string.IsNullOrWhiteSpace(pkg.Ecosystem) || pkg.Ecosystem.Trim().Length > 50)
                {
                    AddError($"Packages[{i}].Ecosystem", "Ecosystem is required and must be 50 characters or fewer.");
                }
                if (string.IsNullOrWhiteSpace(pkg.Name) || pkg.Name.Trim().Length > 300)
                {
                    AddError($"Packages[{i}].Name", "Name is required and must be 300 characters or fewer.");
                }
                if (string.IsNullOrWhiteSpace(pkg.Version) || pkg.Version.Trim().Length > 150)
                {
                    AddError($"Packages[{i}].Version", "Version is required and must be 150 characters or fewer.");
                }
                foreach (var (field, message) in LicenseEvidence.Validate(pkg))
                {
                    AddError($"Packages[{i}].{field}", message);
                }
                foreach (var (field, message) in AssessmentEvidence.ValidatePackage(pkg))
                {
                    AddError($"Packages[{i}].{field}", message);
                }
            }
        }

        foreach (var (field, message) in AssessmentEvidence.Validate(request.Assessment))
        {
            AddError(field, message);
        }

        if (request.Findings is not null)
        {
            for (var i = 0; i < request.Findings.Count; i++)
            {
                var f = request.Findings[i];
                if (string.IsNullOrWhiteSpace(f.Ecosystem) || f.Ecosystem.Trim().Length > 50)
                {
                    AddError($"Findings[{i}].Ecosystem", "Ecosystem is required and must be 50 characters or fewer.");
                }
                if (string.IsNullOrWhiteSpace(f.PackageName) || f.PackageName.Trim().Length > 300)
                {
                    AddError($"Findings[{i}].PackageName", "PackageName is required and must be 300 characters or fewer.");
                }
                if (string.IsNullOrWhiteSpace(f.PackageVersion) || f.PackageVersion.Trim().Length > 150)
                {
                    AddError($"Findings[{i}].PackageVersion", "PackageVersion is required and must be 150 characters or fewer.");
                }
                if (string.IsNullOrWhiteSpace(f.ExternalId) || f.ExternalId.Trim().Length > 200)
                {
                    AddError($"Findings[{i}].ExternalId", "ExternalId is required and must be 200 characters or fewer.");
                }
                if (f.FixedVersion is not null && f.FixedVersion.Trim().Length > 150)
                {
                    AddError($"Findings[{i}].FixedVersion", "FixedVersion must be 150 characters or fewer.");
                }
                if (f.EpssScore is < 0m or > 1m)
                {
                    AddError($"Findings[{i}].EpssScore", "EpssScore must be between 0 and 1.");
                }
                foreach (var (field, message) in ReachabilityRollup.Validate(f.Reachability))
                {
                    AddError($"Findings[{i}].Reachability.{field}", message);
                }
            }
        }

        if (request.LocalSuppressions is { Count: > 0 })
        {
            for (var i = 0; i < request.LocalSuppressions.Count; i++)
            {
                var local = request.LocalSuppressions[i];

                // The taxonomy is closed and security relevant: an unknown or contradictory reason or kind is a client
                // error, not something to guess at or to import as a stronger claim than the CLI made.
                var hasReason = !string.IsNullOrWhiteSpace(local.ReasonType);
                var reasonOk = SuppressionTaxonomy.TryParseReasonType(local.ReasonType, out var reason);
                if (hasReason && !reasonOk)
                {
                    AddError($"LocalSuppressions[{i}].ReasonType", "ReasonType must be one of: FalsePositive, NotExploitable, Mitigated, Temporary.");
                }

                if (string.IsNullOrWhiteSpace(local.Kind))
                {
                    continue;
                }

                if (!SuppressionTaxonomy.TryParseVexKind(local.Kind, out var fromKind))
                {
                    AddError($"LocalSuppressions[{i}].Kind", "Kind must be one of: false-positive, not-affected, mitigated, risk-accepted.");
                }
                else if (reasonOk && reason != fromKind)
                {
                    AddError($"LocalSuppressions[{i}].Kind", $"Kind '{local.Kind.Trim()}' conflicts with ReasonType '{reason}'. Send one of them, or make them agree.");
                }
            }
        }

        return errors.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.ToArray(), StringComparer.Ordinal);
    }

    private readonly record struct NormalizedPackageInfo(
        bool IsTransitive,
        string? License,
        NormalizedLicenseEvidence? Evidence = null,
        NormalizedPackageScope? Scope = null);

    private sealed record NormalizedFinding(
        PackageKey PackageKey,
        FindingType Type,
        string ExternalId,
        FindingSeverity Severity,
        string? FixedVersion,
        decimal? EpssScore,
        bool IsKev,
        bool IsSuppressed,
        NormalizedReachability? Reachability);
}

public sealed class ScanIngestionResult
{
    public CreateScanResponse? Response { get; private init; }
    public Dictionary<string, string[]>? ValidationErrors { get; private init; }
    public string? ForbiddenDetail { get; private init; }
    public string? MissingProjectSlug { get; private init; }
    public bool ProjectConflict { get; private init; }

    public static ScanIngestionResult ProjectNotFound(string slug) => new() { MissingProjectSlug = slug };

    public static ScanIngestionResult DuplicateProject() => new() { ProjectConflict = true };

    public static ScanIngestionResult Succeeded(CreateScanResponse response) =>
        new() { Response = response };

    public static ScanIngestionResult ValidationFailed(Dictionary<string, string[]> errors) =>
        new() { ValidationErrors = errors };

    public static ScanIngestionResult Forbidden(string detail) =>
        new() { ForbiddenDetail = detail };
}
