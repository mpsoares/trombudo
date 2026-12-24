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
using TrombaPortal.Modules.Ingestion.Sbom;

namespace TrombaPortal.Modules.Ingestion.Services;

public enum FindingsMode
{
    Reported = 0,
    InventoryOnly = 1
}

public sealed record SbomScanMetadata(
    string Format,
    string SpecVersion,
    string Sha256,
    string? FileName,
    string? Generator,
    string? DocumentTimestamp,
    int Components,
    int Imported,
    IReadOnlyDictionary<string, int> Skipped);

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
        Guid? apiKeyId,
        string actor,
        CancellationToken ct,
        ScanReadNotes? readNotes = null,
        FindingsMode findingsMode = FindingsMode.Reported,
        SbomScanMetadata? sbomMetadata = null,
        bool allowImplicitProjectCreation = true,
        string projectCreatedSource = "scan-ingest",
        Guid? targetProjectId = null)
    {
        var errors = ValidateRequest(request, requireProjectSlug: targetProjectId is null, requireBranch: targetProjectId is null);
        if (errors.Count > 0)
        {
            return ScanIngestionResult.ValidationFailed(errors);
        }

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                return await IngestOnceAsync(
                    request, scopedProjectId, apiKeyId, actor, readNotes,
                    findingsMode, sbomMetadata, allowImplicitProjectCreation, projectCreatedSource, targetProjectId, ct);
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
        CreateScanRequest request, Guid? scopedProjectId, Guid? apiKeyId, string actor,
        ScanReadNotes? readNotes, FindingsMode findingsMode, SbomScanMetadata? sbomMetadata,
        bool allowImplicitProjectCreation, string projectCreatedSource, Guid? targetProjectId, CancellationToken ct)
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
        var slug = (request.ProjectSlug ?? string.Empty).Trim().ToLowerInvariant();
        var branch = (request.Branch ?? string.Empty).Trim();
        var commitSha = request.CommitSha.Trim();
        var projectName = string.IsNullOrWhiteSpace(request.ProjectName) ? null : request.ProjectName.Trim();
        var requestedDefaultBranch = string.IsNullOrWhiteSpace(request.DefaultBranch) ? null : request.DefaultBranch.Trim();
        var repositoryUrl = string.IsNullOrWhiteSpace(request.RepositoryUrl) ? null : request.RepositoryUrl.Trim();

        var dedupedPackages = DeduplicatePackages(request.Packages);
        var dedupedFindings = DeduplicateFindings(findingInputs);
        var assessment = AssessmentEvidence.Normalize(request.Assessment);

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        Project? project;
        if (targetProjectId is not null)
        {
            project = await db.Projects.FirstOrDefaultAsync(p => p.Id == targetProjectId.Value, ct);
            if (project is null)
            {
                await tx.RollbackAsync(ct);
                return ScanIngestionResult.ProjectIdNotFound(targetProjectId.Value);
            }
            slug = project.Slug;
            if (string.IsNullOrWhiteSpace(branch))
            {
                branch = project.DefaultBranch;
            }
        }
        else
        {
            project = await db.Projects.FirstOrDefaultAsync(p => p.Slug == slug, ct);
        }

        if (scopedProjectId is not null)
        {
            if (project is null || project.Id != scopedProjectId.Value)
            {
                await tx.RollbackAsync(ct);
                return ScanIngestionResult.Forbidden("This API key is not authorized for the requested project.");
            }
        }

        if (project is not null && sbomMetadata is not null && project.IsArchived)
        {
            await tx.RollbackAsync(ct);
            return ScanIngestionResult.ProjectArchived();
        }

        var isNewProject = project is null;
        if (project is null)
        {
            var canCreate = request.CreateProject ?? (allowImplicitProjectCreation && options.Value.ImplicitProjectCreation);
            if (!canCreate)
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
                    Source = projectCreatedSource, ApiKeyId = apiKeyId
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
        var existingComponents = isNewProject
            ? []
            : await db.ProjectComponents
                .Where(c => c.ProjectId == project.Id)
                .ToListAsync(ct);

        var isComponentAware = request.Components is not null;
        ComponentIngestion.NormalizedComponentPayload? componentPayload = null;
        var hasTrackedComponents = existingComponents.Any(c =>
            c.Status == ComponentStatus.Active && c.Kind != ComponentKind.Unattributed);

        // Rule 3.6 (SBOM-01): refuse SBOM imports on component-tracked projects BEFORE writing anything.
        if (sbomMetadata is not null && hasTrackedComponents)
        {
            await tx.RollbackAsync(ct);
            return ScanIngestionResult.ComponentTrackedProject();
        }

        bool shouldUpdateBaseline;
        var coveredExistingIds = new HashSet<Guid>();
        var uncheckedIds = new HashSet<Guid>();
        var outOfCoverageCount = 0;

        if (isComponentAware)
        {
            componentPayload = ComponentIngestion.NormalizePayload(request);
            warnings.AddRange(componentPayload.Warnings);

            foreach (var existingComp in existingComponents)
            {
                var key = ComponentIngestion.NormalizeKey(existingComp.Path);
                var reported = componentPayload.ComponentsByKey.ContainsKey(key);
                var underRoot = ComponentIngestion.IsUnderScanRoot(existingComp.Path, componentPayload.ScanRoot);
                if (!reported && underRoot && componentPayload.UncheckedKeys.Contains(key))
                {
                    // Found but not checked: out of coverage, so it keeps its packages, its links and its findings.
                    if (existingComp.Status == ComponentStatus.Active)
                    {
                        uncheckedIds.Add(existingComp.Id);
                        outOfCoverageCount++;
                    }
                }
                else if (reported || underRoot)
                {
                    coveredExistingIds.Add(existingComp.Id);
                }
                else if (existingComp.Status == ComponentStatus.Active)
                {
                    outOfCoverageCount++;
                }
            }

            if (uncheckedIds.Count > 0)
            {
                var paths = existingComponents.Where(c => uncheckedIds.Contains(c.Id)).Select(c => c.Path).Order(StringComparer.OrdinalIgnoreCase).ToList();
                warnings.Add($"{paths.Count} component(s) were not checked by this scan, so their packages were kept and their findings held open: {string.Join(", ", paths.Take(5))}{(paths.Count > 5 ? ", ..." : "")}.");
            }

            if (!isProtectedBranch)
            {
                shouldUpdateBaseline = false;
                var hasAnyBaseline = existingComponents.Any(c => c.LastBaselineScanAt != null);
                if (!hasAnyBaseline)
                {
                    warnings.Add($"This project has no baseline yet and branch '{branch}' is not protected ({string.Join(", ", protectedBranches)}), so the scan was recorded without a dependency list or findings.");
                }
            }
            else
            {
                var olderCount = existingComponents.Count(c =>
                    c.Status == ComponentStatus.Active
                    && coveredExistingIds.Contains(c.Id)
                    && c.LastBaselineScanAt is { } baselineAt
                    && scannedAt < baselineAt);

                if (olderCount > 0)
                {
                    shouldUpdateBaseline = false;
                    warnings.Add($"Scan of '{componentPayload.ScanRoot}' is older than the current baseline of {olderCount} component(s) under it; recorded without changing the baseline.");
                }
                else
                {
                    shouldUpdateBaseline = true;
                }
            }
        }
        else if (hasTrackedComponents)
        {
            shouldUpdateBaseline = false;
            warnings.Add("This project is tracked by component; this client did not send components, so the scan was recorded without changing the baseline. Upgrade the Tromba CLI.");
            logger.LogWarning("Legacy scan without components refused baseline update for component-tracked project {Slug}", slug);
        }
        else
        {
            var lastBaselineScan = isNewProject ? null : await db.Scans.AsNoTracking()
                .Where(s => s.ProjectId == project.Id && protectedBranches.Contains(s.Branch))
                .MaxAsync(s => (DateTimeOffset?)s.ScannedAt, ct);
            // Keep late uploads in the scan log without reopening or resolving a newer baseline.
            shouldUpdateBaseline = isProtectedBranch && (lastBaselineScan == null || scannedAt >= lastBaselineScan);
            if (!isProtectedBranch && lastBaselineScan == null)
            {
                warnings.Add($"This project has no baseline yet and branch '{branch}' is not protected ({string.Join(", ", protectedBranches)}), so the scan was recorded without a dependency list or findings.");
            }
        }

        string? persistedScanRoot = isComponentAware
            ? componentPayload!.ScanRoot
            : (request.ScanRoot is not null && ComponentIngestion.TryNormalizePath(request.ScanRoot, allowEmpty: true, out var legacyRoot)
                ? legacyRoot
                : null);

        var scan = new Scan
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            Branch = branch,
            CommitSha = commitSha,
            Source = request.Source,
            ScannedAt = scannedAt,
            SummaryJson = "{}",
            ScanRoot = persistedScanRoot,
            ComponentCount = isComponentAware ? componentPayload!.ComponentsByKey.Count : null,
            ImportFormat = sbomMetadata?.Format,
            ImportSpecVersion = sbomMetadata?.SpecVersion,
            ImportSha256 = sbomMetadata?.Sha256,
            ImportFileName = sbomMetadata?.FileName,
            ImportGenerator = sbomMetadata?.Generator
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

        // Rule 3.2.3 (SBOM-01): reuse existing NuGet catalog name spelling when matching case-insensitively.
        if (sbomMetadata is not null)
        {
            dedupedPackages = await AlignNuGetPackageCasingAsync(dedupedPackages, ct);
        }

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
        await DecideSuppressionsAsync(project.Id, dedupedFindings, dedupedPackages, packageIdMap, now, ct);
        await PackageIdentification.ApplyAsync(db, packageIdMap.Values, ct);

        var licenseTextsOmitted = 0;
        var incomplete = assessment?.Incomplete ?? false;
        // A finding left out of the upload is not a finding the scan showed to be fixed, so it cannot resolve anything either.
        var holdUnlisted = incomplete || skippedFindings > 0;
        // The client did not look these packages up, so a missing vulnerability is not a fix. Licenses are checked all the same.
        var excludedPackageIds = dedupedPackages.Where(p => p.Value.Scope?.Excluded == true).Select(p => packageIdMap[p.Key]).ToHashSet();
        bool NotLookedUp(Finding finding) => finding.Type == FindingType.Vulnerability && excludedPackageIds.Contains(finding.PackageId);

        // A failed assessment cannot describe the inventory, so the previous dependency list (and everything on it) stays.
        var inventoryKept = shouldUpdateBaseline && (assessment?.KeepsInventory ?? false);

        var newFindingsCount = 0;
        var resolvedFindingsCount = 0;
        var unconfirmedFindingsCount = 0;
        ComponentOutcome? componentOutcome = null;

        if (isComponentAware)
        {
            var payload = componentPayload!;
            var createdComponents = 0;
            var reactivatedComponents = 0;
            var removedComponents = 0;

            if (shouldUpdateBaseline)
            {
                var existingComponentsByKey = existingComponents.ToDictionary(
                    c => ComponentIngestion.NormalizeKey(c.Path),
                    StringComparer.Ordinal);
                var coveredAllIds = new HashSet<Guid>(coveredExistingIds);
                var reportedComponentsByKey = new Dictionary<string, ProjectComponent>(StringComparer.Ordinal);

                foreach (var (compKey, incomingComp) in payload.ComponentsByKey)
                {
                    if (existingComponentsByKey.TryGetValue(compKey, out var existingComp))
                    {
                        if (existingComp.Status == ComponentStatus.Removed)
                        {
                            reactivatedComponents++;
                        }

                        existingComp.Path = incomingComp.Path;
                        existingComp.Kind = incomingComp.Kind;
                        existingComp.Ecosystem = incomingComp.Ecosystem;
                        existingComp.Name = incomingComp.Name;
                        existingComp.SolutionPaths = incomingComp.SolutionPaths;
                        existingComp.WorkspaceRoot = incomingComp.WorkspaceRoot;
                        existingComp.SuggestedClassification = incomingComp.SuggestedClassification;
                        existingComp.SuggestedReason = incomingComp.SuggestedReason;
                        existingComp.RecomputeEffectiveClassification();
                        existingComp.Status = ComponentStatus.Active;
                        existingComp.LastSeenAt = scannedAt;
                        existingComp.LastBaselineScanId = scan.Id;
                        existingComp.LastBaselineScanAt = scannedAt;
                        reportedComponentsByKey[compKey] = existingComp;
                        coveredAllIds.Add(existingComp.Id);
                    }
                    else
                    {
                        var created = new ProjectComponent
                        {
                            Id = Guid.NewGuid(),
                            ProjectId = project.Id,
                            Path = incomingComp.Path,
                            Kind = incomingComp.Kind,
                            Ecosystem = incomingComp.Ecosystem,
                            Name = incomingComp.Name,
                            SolutionPaths = incomingComp.SolutionPaths,
                            WorkspaceRoot = incomingComp.WorkspaceRoot,
                            SuggestedClassification = incomingComp.SuggestedClassification,
                            SuggestedReason = incomingComp.SuggestedReason,
                            EffectiveClassification = incomingComp.SuggestedClassification,
                            Status = ComponentStatus.Active,
                            FirstSeenAt = scannedAt,
                            LastSeenAt = scannedAt,
                            LastBaselineScanId = scan.Id,
                            LastBaselineScanAt = scannedAt
                        };
                        db.ProjectComponents.Add(created);
                        existingComponents.Add(created);
                        reportedComponentsByKey[compKey] = created;
                        coveredAllIds.Add(created.Id);
                        createdComponents++;
                    }
                }

                // Any covered component not reported by this scan becomes Removed (including Unattributed on full coverage).
                foreach (var comp in existingComponents)
                {
                    if (!coveredAllIds.Contains(comp.Id)) continue;
                    var key = ComponentIngestion.NormalizeKey(comp.Path);
                    if (payload.ComponentsByKey.ContainsKey(key)) continue;

                    if (comp.Status == ComponentStatus.Active)
                    {
                        comp.Status = ComponentStatus.Removed;
                        removedComponents++;
                    }
                }

                await db.SaveChangesAsync(ct);

                var coveredIdsArray = coveredAllIds.ToArray();
                var activeComponentsById = existingComponents
                    .Where(c => c.Status == ComponentStatus.Active)
                    .ToDictionary(c => c.Id);

                if (!inventoryKept)
                {
                    var texts = SelectLicenseTexts(dedupedPackages);
                    licenseTextsOmitted = texts.Omitted;

                    if (coveredIdsArray.Length > 0)
                    {
                        await db.ComponentDependencies
                            .Where(cd => coveredIdsArray.Contains(cd.ComponentId))
                            .ExecuteDeleteAsync(ct);
                    }

                    // Insert new ComponentDependencies for reported components.
                    var compDepAdded = new HashSet<(Guid ComponentId, Guid PackageId)>();
                    foreach (var (pkgKey, links) in payload.PackageLinks)
                    {
                        var packageId = packageIdMap[pkgKey];
                        foreach (var link in links)
                        {
                            if (!reportedComponentsByKey.TryGetValue(link.ComponentKey, out var comp)) continue;
                            if (!compDepAdded.Add((comp.Id, packageId))) continue;

                            db.ComponentDependencies.Add(new ComponentDependency
                            {
                                ComponentId = comp.Id,
                                PackageId = packageId,
                                IsTransitive = link.IsTransitive,
                                IsDev = link.IsDev,
                                LastSeenScanId = scan.Id
                            });
                        }
                    }

                    await db.SaveChangesAsync(ct);

                    // Rebuild ProjectDependencies as the union over active components (+ unattributed scan packages per rule 3.4.10).
                    var activeComponentIds = activeComponentsById.Keys.ToArray();
                    var activeCompDeps = activeComponentIds.Length == 0
                        ? []
                        : await db.ComponentDependencies
                            .AsNoTracking()
                            .Where(cd => activeComponentIds.Contains(cd.ComponentId))
                            .ToListAsync(ct);

                    var compDepsByPackage = activeCompDeps
                        .GroupBy(cd => cd.PackageId)
                        .ToDictionary(g => g.Key, g => g.ToList());

                    var existingProjectDeps = await db.ProjectDependencies
                        .Where(d => d.ProjectId == project.Id)
                        .ToDictionaryAsync(d => d.PackageId, ct);

                    var scanPackageById = dedupedPackages.ToDictionary(
                        kvp => packageIdMap[kvp.Key],
                        kvp => (Key: kvp.Key, Info: kvp.Value));

                    var desiredPackageIds = new HashSet<Guid>(compDepsByPackage.Keys);
                    foreach (var pkgId in scanPackageById.Keys)
                    {
                        desiredPackageIds.Add(pkgId);
                    }

                    foreach (var (pkgId, dep) in existingProjectDeps)
                    {
                        if (!desiredPackageIds.Contains(pkgId))
                        {
                            db.ProjectDependencies.Remove(dep);
                        }
                    }

                    foreach (var pkgId in desiredPackageIds)
                    {
                        var hasScanInfo = scanPackageById.TryGetValue(pkgId, out var scanPkg);
                        var hasCompDeps = compDepsByPackage.TryGetValue(pkgId, out var pkgCompDeps);

                        if (!existingProjectDeps.TryGetValue(pkgId, out var dep))
                        {
                            dep = new ProjectDependency
                            {
                                ProjectId = project.Id,
                                PackageId = pkgId,
                                LastSeenScanId = scan.Id
                            };
                            db.ProjectDependencies.Add(dep);
                        }

                        if (hasScanInfo)
                        {
                            dep.LastSeenScanId = scan.Id;
                            dep.License = scanPkg.Info.License;
                            ApplyLicenseEvidence(dep, scanPkg.Info.Evidence);
                            ApplyScope(dep, scanPkg.Info.Scope);
                            if (texts.Links.TryGetValue(scanPkg.Key, out var link))
                            {
                                dep.LicenseTextSha256 = link.License;
                                dep.NoticeTextSha256 = link.Notice;
                            }
                            else
                            {
                                dep.LicenseTextSha256 = null;
                                dep.NoticeTextSha256 = null;
                            }
                        }

                        if (hasCompDeps)
                        {
                            dep.IsTransitive = pkgCompDeps!.All(cd => cd.IsTransitive);
                            var (isTest, isDev) = ComponentIngestion.DerivePackageScope(
                                pkgCompDeps!.Select(cd => (activeComponentsById[cd.ComponentId].EffectiveClassification, cd.IsDev)));
                            dep.IsTestProject = isTest;
                            dep.IsDev = isDev;
                        }
                        else if (hasScanInfo)
                        {
                            dep.IsTransitive = scanPkg.Info.IsTransitive;
                        }
                    }

                    await StoreLicenseTextsAsync(texts.Accepted, now, ct);
                }

                // Snapshot existing finding links before replacing covered links.
                var existingFindings = await db.Findings
                    .Where(f => f.ProjectId == project.Id)
                    .ToListAsync(ct);

                var existingFindingIds = existingFindings.Select(f => f.Id).ToArray();
                var existingLinksBefore = existingFindingIds.Length == 0
                    ? []
                    : await db.FindingComponents
                        .AsNoTracking()
                        .Where(fc => existingFindingIds.Contains(fc.FindingId))
                        .ToListAsync(ct);

                var hadAnyLinkBefore = new HashSet<Guid>(existingLinksBefore.Select(fc => fc.FindingId));
                var hadCoveredLinkBefore = new HashSet<Guid>(
                    existingLinksBefore.Where(fc => coveredAllIds.Contains(fc.ComponentId)).Select(fc => fc.FindingId));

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
                        ApplyThreatIntel(existing, incoming);
                        ApplyReachability(existing, incoming.Reachability, commitSha, scannedAt);
                        existing.LastSeenAt = scannedAt;
                        existing.IsUnconfirmed = false;

                        existing.Status = incoming.IsSuppressed ? FindingStatus.Suppressed : FindingStatus.Open;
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
                        existingFindings.Add(created);
                        existingByKey[findingKey] = created;
                        newFindingsCount++;
                    }
                }

                await db.SaveChangesAsync(ct);

                // Replace covered component links and attribute findings from active ComponentDependencies (§3.3.1, §3.4.5).
                var activeIdsForLinks = activeComponentsById.Keys.ToArray();
                var allActiveCompDeps = activeIdsForLinks.Length == 0
                    ? []
                    : await db.ComponentDependencies
                        .AsNoTracking()
                        .Where(cd => activeIdsForLinks.Contains(cd.ComponentId))
                        .ToListAsync(ct);

                var activeDepsByPkg = allActiveCompDeps
                    .GroupBy(cd => cd.PackageId)
                    .ToDictionary(g => g.Key, g => g.ToList());

                var currentLinksByFinding = new Dictionary<Guid, List<(Guid ComponentId, bool IsDirect)>>();

                if (!inventoryKept)
                {
                    if (coveredIdsArray.Length > 0)
                    {
                        await db.FindingComponents
                            .Where(fc => coveredIdsArray.Contains(fc.ComponentId))
                            .ExecuteDeleteAsync(ct);
                    }

                    var remainingLinks = existingFindingIds.Length == 0
                        ? []
                        : await db.FindingComponents
                            .AsNoTracking()
                            .Where(fc => existingFindingIds.Contains(fc.FindingId))
                            .ToListAsync(ct);

                    var existingLinkKeys = new HashSet<(Guid FindingId, Guid ComponentId)>();
                    foreach (var rl in remainingLinks)
                    {
                        existingLinkKeys.Add((rl.FindingId, rl.ComponentId));
                        if (!currentLinksByFinding.TryGetValue(rl.FindingId, out var list))
                        {
                            list = [];
                            currentLinksByFinding[rl.FindingId] = list;
                        }
                        list.Add((rl.ComponentId, rl.IsDirect));
                    }

                    foreach (var finding in existingFindings)
                    {
                        if (!activeDepsByPkg.TryGetValue(finding.PackageId, out var pkgDeps)) continue;

                        foreach (var cd in pkgDeps)
                        {
                            if (!existingLinkKeys.Add((finding.Id, cd.ComponentId))) continue;
                            var isDirect = !cd.IsTransitive;
                            db.FindingComponents.Add(new FindingComponent
                            {
                                FindingId = finding.Id,
                                ComponentId = cd.ComponentId,
                                IsDirect = isDirect
                            });
                            if (!currentLinksByFinding.TryGetValue(finding.Id, out var list))
                            {
                                list = [];
                                currentLinksByFinding[finding.Id] = list;
                            }
                            list.Add((cd.ComponentId, isDirect));
                        }
                    }
                }
                else
                {
                    // Failed assessment keeps covered components' existing links.
                    foreach (var rl in existingLinksBefore)
                    {
                        if (!currentLinksByFinding.TryGetValue(rl.FindingId, out var list))
                        {
                            list = [];
                            currentLinksByFinding[rl.FindingId] = list;
                        }
                        list.Add((rl.ComponentId, rl.IsDirect));
                    }
                }

                // Resolve or hold unlisted findings per rule 3.4.5.
                var isFullCoverage = payload.ScanRoot.Length == 0;
                var held = new List<Finding>();
                var stillDenied = await FindStillDeniedAsync(project.Id, existingFindings, incomingKeys, dedupedPackages, packageIdMap, now, ct);
                foreach (var existing in existingFindings)
                {
                    if (incomingKeys.Contains((existing.PackageId, existing.ExternalId)))
                    {
                        continue;
                    }

                    if (existing.Status == FindingStatus.Resolved)
                    {
                        existing.IsUnconfirmed = false;
                        continue;
                    }

                    var linksNow = currentLinksByFinding.GetValueOrDefault(existing.Id, []);
                    var hasOutsideActiveLink = linksNow.Any(l => !coveredAllIds.Contains(l.ComponentId));
                    var shouldResolveOrHold =
                        (linksNow.Count == 0 && hadCoveredLinkBefore.Contains(existing.Id))
                        || (!hasOutsideActiveLink && hadCoveredLinkBefore.Contains(existing.Id))
                        || (!hadAnyLinkBefore.Contains(existing.Id) && isFullCoverage && !hasOutsideActiveLink);

                    if (!shouldResolveOrHold)
                    {
                        if (linksNow.Any(l => uncheckedIds.Contains(l.ComponentId)))
                        {
                            existing.IsUnconfirmed = true;
                            held.Add(existing);
                            unconfirmedFindingsCount++;
                        }

                        continue;
                    }

                    if (stillDenied.TryGetValue(existing.Id, out var deniedStatus))
                    {
                        existing.Status = deniedStatus;
                        existing.LastSeenAt = scannedAt;
                        existing.IsUnconfirmed = false;
                    }
                    else if (holdUnlisted || NotLookedUp(existing))
                    {
                        existing.IsUnconfirmed = true;
                        held.Add(existing);
                        unconfirmedFindingsCount++;
                    }
                    else
                    {
                        existing.Status = FindingStatus.Resolved;
                        existing.IsUnconfirmed = false;
                        resolvedFindingsCount++;
                    }
                }

                await ReopenUnapprovedAsync(project.Id, held, now, ct);

                // Recompute IsNonProduction and SlaCountedSince for every finding (§3.3.3, §3.3.4, §3.5.3).
                foreach (var finding in existingFindings)
                {
                    var wasExcluded = finding.IsNonProduction && !project.SlaIncludesNonProduction;
                    var linksNow = currentLinksByFinding.GetValueOrDefault(finding.Id, []);
                    var linkedClasses = linksNow
                        .Where(l => activeComponentsById.ContainsKey(l.ComponentId))
                        .Select(l => activeComponentsById[l.ComponentId].EffectiveClassification);

                    finding.IsNonProduction = ComponentIngestion.ComputeIsNonProduction(linkedClasses);
                    var isExcludedNow = finding.IsNonProduction && !project.SlaIncludesNonProduction;

                    if (!isExcludedNow && (finding.SlaCountedSince is null || wasExcluded))
                    {
                        finding.SlaCountedSince = scannedAt;
                    }
                }

                if (localSuppressionInputs.Count > 0)
                {
                    await ImportLocalSuppressionsAsPendingAsync(project, localSuppressionInputs, now, ct);
                }

                logger.LogInformation(
                    "Scan {ScanId} of {Slug} root '{ScanRoot}': {Reported} reported, {Removed} removed, {OutOfCoverage} out of coverage",
                    scan.Id, slug, payload.ScanRoot, payload.ComponentsByKey.Count, removedComponents, outOfCoverageCount);
            }

            componentOutcome = new ComponentOutcome(
                ScanRoot: payload.ScanRoot,
                Reported: payload.ComponentsByKey.Count,
                Created: createdComponents,
                Reactivated: reactivatedComponents,
                Removed: removedComponents,
                OutOfCoverage: outOfCoverageCount,
                BaselineMoved: shouldUpdateBaseline);
        }
        else
        {
            var unattributed = existingComponents.FirstOrDefault(c => c.Kind == ComponentKind.Unattributed);

            // This client cannot say what it scanned. When it reports nothing for an ecosystem the baseline has, it most likely
            // did not look there, so that ecosystem keeps its packages and its findings are held open instead of resolved.
            // An SBOM import states the whole inventory (SBOM-01), so it is not held.
            var keptPackages = new Dictionary<Guid, bool>();
            var heldFindingIds = new HashSet<Guid>();
            string[] keptEcosystems = [];
            if (shouldUpdateBaseline && !inventoryKept && sbomMetadata is null)
            {
                var reportedEcosystems = dedupedPackages.Keys.Select(k => k.Ecosystem).Distinct().ToArray();
                var kept = await db.ProjectDependencies.AsNoTracking()
                    .Where(d => d.ProjectId == project.Id && !reportedEcosystems.Contains(d.Package.Ecosystem))
                    .Select(d => new { d.PackageId, d.IsTransitive, d.Package.Ecosystem })
                    .ToListAsync(ct);
                keptPackages = kept.ToDictionary(k => k.PackageId, k => k.IsTransitive);

                // Read from the findings themselves: a finding's package is not always in the dependency list.
                var held = await db.Findings.AsNoTracking()
                    .Where(f => f.ProjectId == project.Id && f.Status != FindingStatus.Resolved
                        && !reportedEcosystems.Contains(f.Package.Ecosystem))
                    .Select(f => new { f.Id, f.Package.Ecosystem })
                    .ToListAsync(ct);
                heldFindingIds = held.Select(f => f.Id).ToHashSet();

                keptEcosystems = kept.Select(k => k.Ecosystem).Concat(held.Select(f => f.Ecosystem))
                    .Distinct().Order(StringComparer.Ordinal).ToArray();
                if (keptEcosystems.Length > 0)
                {
                    warnings.Add($"This scan reported no {string.Join(" or ", keptEcosystems)} packages, but the baseline covers them: {kept.Count} package(s) were kept, and findings this scan did not list are held open as unconfirmed. Scan the repository root with a current Tromba CLI to update them.");
                    logger.LogWarning("Scan of {Slug} without components reported nothing for {Ecosystems}; kept {Count} baseline packages",
                        slug, string.Join(", ", keptEcosystems), kept.Count);
                }
            }

            if (shouldUpdateBaseline && !inventoryKept)
            {
                var texts = SelectLicenseTexts(dedupedPackages);
                licenseTextsOmitted = texts.Omitted;

                await db.ProjectDependencies
                    .Where(d => d.ProjectId == project.Id && !keptEcosystems.Contains(d.Package.Ecosystem))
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

                if (unattributed is not null)
                {
                    unattributed.Status = ComponentStatus.Active;
                    unattributed.LastSeenAt = scannedAt;
                    unattributed.LastBaselineScanId = scan.Id;
                    unattributed.LastBaselineScanAt = scannedAt;

                    await db.ComponentDependencies
                        .Where(cd => cd.ComponentId == unattributed.Id && !keptEcosystems.Contains(cd.Package.Ecosystem))
                        .ExecuteDeleteAsync(ct);

                    foreach (var (pkgKey, pkgInfo) in dedupedPackages)
                    {
                        db.ComponentDependencies.Add(new ComponentDependency
                        {
                            ComponentId = unattributed.Id,
                            PackageId = packageIdMap[pkgKey],
                            IsTransitive = pkgInfo.IsTransitive,
                            IsDev = pkgInfo.Scope?.IsDev,
                            LastSeenScanId = scan.Id
                        });
                    }
                }
            }

            if (shouldUpdateBaseline)
            {
                var existingFindings = await db.Findings
                    .Where(f => f.ProjectId == project.Id)
                    .ToListAsync(ct);

                if (findingsMode == FindingsMode.InventoryOnly)
                {
                    var importedPackageIds = dedupedPackages.Keys.Select(k => packageIdMap[k]).ToHashSet();
                    foreach (var existing in existingFindings)
                    {
                        if (existing.Status == FindingStatus.Resolved)
                        {
                            existing.IsUnconfirmed = false;
                            continue;
                        }

                        if (!importedPackageIds.Contains(existing.PackageId))
                        {
                            existing.Status = FindingStatus.Resolved;
                            existing.IsUnconfirmed = false;
                            resolvedFindingsCount++;
                        }
                        else
                        {
                            // Rule 3.4.3: retain status, severity, FixedVersion, EPSS, KEV, suppression and LastSeenAt;
                            // keep reachability only when the import's commitSha matches the verdict's revision.
                            ReachabilityRollup.KeepOrClear(existing, commitSha);
                        }
                    }
                }
                else
                {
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
                            ApplyThreatIntel(existing, incoming);
                            ApplyReachability(existing, incoming.Reachability, commitSha, scannedAt);
                            existing.LastSeenAt = scannedAt;
                            existing.IsUnconfirmed = false;
                            existing.SlaCountedSince ??= scannedAt;

                            existing.Status = incoming.IsSuppressed ? FindingStatus.Suppressed : FindingStatus.Open;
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
                                LastSeenAt = scannedAt,
                                IsNonProduction = false,
                                SlaCountedSince = scannedAt
                            };
                            ApplyReachability(created, incoming.Reachability, commitSha, scannedAt);
                            db.Findings.Add(created);
                            existingFindings.Add(created);
                            newFindingsCount++;
                        }
                    }

                    var held = new List<Finding>();
                    var stillDenied = await FindStillDeniedAsync(project.Id, existingFindings, incomingKeys, dedupedPackages, packageIdMap, now, ct);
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
                        else if (stillDenied.TryGetValue(existing.Id, out var deniedStatus))
                        {
                            existing.Status = deniedStatus;
                            existing.LastSeenAt = scannedAt;
                            existing.IsUnconfirmed = false;
                        }
                        else if (holdUnlisted || heldFindingIds.Contains(existing.Id) || NotLookedUp(existing))
                        {
                            // The assessment could not look at everything (or left findings out of this view or out of the upload), so a
                            // finding missing from it has not been shown to be fixed. Keep it open and say so.
                            existing.IsUnconfirmed = true;
                            held.Add(existing);
                            unconfirmedFindingsCount++;
                        }
                        else
                        {
                            existing.Status = FindingStatus.Resolved;
                            existing.IsUnconfirmed = false;
                            resolvedFindingsCount++;
                        }
                    }

                    await ReopenUnapprovedAsync(project.Id, held, now, ct);
                }

                if (unattributed is not null && !inventoryKept)
                {
                    await db.SaveChangesAsync(ct);
                    await db.FindingComponents
                        .Where(fc => fc.ComponentId == unattributed.Id)
                        .ExecuteDeleteAsync(ct);

                    var pkgTransitiveById = dedupedPackages.ToDictionary(
                        kvp => packageIdMap[kvp.Key],
                        kvp => kvp.Value.IsTransitive);

                    foreach (var finding in existingFindings.Where(f => f.Status != FindingStatus.Resolved))
                    {
                        var isDirect = (pkgTransitiveById.TryGetValue(finding.PackageId, out var isTrans)
                            || keptPackages.TryGetValue(finding.PackageId, out isTrans)) && !isTrans;
                        db.FindingComponents.Add(new FindingComponent
                        {
                            FindingId = finding.Id,
                            ComponentId = unattributed.Id,
                            IsDirect = isDirect
                        });
                    }
                }

                // Surface local .tromba/suppressions.yaml rules as Pending suppression requests for Auditor review
                // (deduplicated against existing Pending/Approved suppressions; never auto-approved).
                if (localSuppressionInputs.Count > 0)
                {
                    await ImportLocalSuppressionsAsPendingAsync(project, localSuppressionInputs, now, ct);
                }
            }
        }

        var summary = BuildSummary(dedupedPackages, dedupedFindings.Values, newFindingsCount, resolvedFindingsCount, unconfirmedFindingsCount);
        scan.SummaryJson = JsonSerializer.Serialize(summary, SummaryJsonOptions);

        // Stored for every branch so scans can be compared. The live findings still move with protected branches only (A4).
        if (findingsMode == FindingsMode.Reported)
        {
            db.ScanFindingLists.Add(new ScanFindingList
            {
                ScanId = scan.Id,
                FindingsJson = JsonSerializer.Serialize(dedupedFindings.Values.Select(f => new ScanDiffFinding(
                    f.PackageKey.Ecosystem, f.PackageKey.Name, f.PackageKey.Version, f.Type, f.ExternalId, f.Severity,
                    f.FixedVersion, f.EpssScore, f.IsKev, f.IsSuppressed,
                    ReachabilityRollup.ToContract(f.Reachability?.Status, f.Reachability?.Level, f.Reachability?.Symbols,
                        f.Reachability?.Evidence, f.Reachability?.Reason, commitSha, scannedAt))), SummaryJsonOptions)
            });
        }

        if (sbomMetadata is not null)
        {
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = actor,
                Action = "Scan.SbomImported",
                EntityType = nameof(Scan),
                EntityId = scan.Id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    ProjectSlug = project.Slug,
                    Branch = scan.Branch,
                    CommitSha = scan.CommitSha,
                    BaselineMoved = shouldUpdateBaseline,
                    sbomMetadata.Format,
                    sbomMetadata.SpecVersion,
                    sbomMetadata.Sha256,
                    sbomMetadata.FileName,
                    sbomMetadata.Generator,
                    sbomMetadata.DocumentTimestamp,
                    sbomMetadata.Components,
                    sbomMetadata.Imported,
                    sbomMetadata.Skipped,
                    ResolvedFindings = resolvedFindingsCount,
                    ApiKeyId = apiKeyId
                }),
                Timestamp = now
            });
        }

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
            ProjectCreated: isNewProject,
            Components: componentOutcome);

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

        var rejected = await db.Suppressions
            .AsNoTracking()
            .Where(s => (s.ProjectId == project.Id || s.ProjectId == null) && s.Status == SuppressionStatus.Rejected)
            .Select(s => new { s.TargetType, s.TargetValue, s.Justification, s.ExpiresAt })
            .ToListAsync(ct);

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

            // A rejected rule that has not changed is not a new request.
            if (rejected.Any(s => s.TargetType == local.TargetType && s.TargetValue.Trim().Equals(target, StringComparison.OrdinalIgnoreCase)
                && s.Justification == justification && (s.ExpiresAt - local.ExpiresAt.Value).Duration() < TimeSpan.FromSeconds(1)))
            {
                continue;
            }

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

    private async Task<Dictionary<PackageKey, NormalizedPackageInfo>> AlignNuGetPackageCasingAsync(
        Dictionary<PackageKey, NormalizedPackageInfo> packages,
        CancellationToken ct)
    {
        var nugetLowerNames = packages.Keys
            .Where(k => k.Ecosystem == "nuget")
            .Select(k => k.Name.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        if (nugetLowerNames.Length == 0)
        {
            return packages;
        }

        var existingNames = await db.Packages
            .AsNoTracking()
            .Where(p => p.Ecosystem == "nuget" && nugetLowerNames.Contains(p.Name.ToLower()))
            .Select(p => p.Name)
            .Distinct()
            .ToListAsync(ct);

        if (existingNames.Count == 0)
        {
            return packages;
        }

        var canonicalByLower = existingNames
            .GroupBy(n => n.ToLowerInvariant(), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.OrderBy(n => n, StringComparer.Ordinal).First(), StringComparer.Ordinal);

        var aligned = new Dictionary<PackageKey, NormalizedPackageInfo>(packages.Count);
        foreach (var (key, info) in packages)
        {
            var effectiveKey = key.Ecosystem == "nuget" && canonicalByLower.TryGetValue(key.Name.ToLowerInvariant(), out var canonicalName)
                ? key with { Name = canonicalName }
                : key;

            if (aligned.TryGetValue(effectiveKey, out var existing))
            {
                aligned[effectiveKey] = new NormalizedPackageInfo(
                    IsTransitive: existing.IsTransitive && info.IsTransitive,
                    License: existing.License ?? info.License,
                    Evidence: existing.Evidence ?? info.Evidence,
                    Scope: existing.Scope ?? info.Scope);
            }
            else
            {
                aligned[effectiveKey] = info;
            }
        }

        return aligned;
    }

    /// <summary>
    /// License findings this scan left out although the portal still denies the package and the scan still has it. A CLI that
    /// could not ask the portal knows neither package decisions nor licenses the package does not declare, so their absence
    /// proves nothing. Declared licenses are left to the CLI, which checks them itself. A finding for an earlier reason stays
    /// until a scan reports the new one. Each comes with its status under the suppressions now in force.
    /// </summary>
    /// <summary>
    /// Replaces what the client says about suppressed findings with the portal's own approved, unexpired suppressions. A rule in
    /// the repository is only a request. An approval that ended stops hiding its finding with the next scan.
    /// </summary>
    private async Task DecideSuppressionsAsync(
        Guid projectId, Dictionary<(PackageKey PackageKey, string ExternalId), NormalizedFinding> findings,
        Dictionary<PackageKey, NormalizedPackageInfo> scanned, Dictionary<PackageKey, Guid> packageIdMap,
        DateTimeOffset now, CancellationToken ct)
    {
        var suppressed = await FindApprovedAsync(projectId, findings.Values.Select(f => new SuppressionCandidate(
            packageIdMap[f.PackageKey], f.Type, f.ExternalId, f.Aliases,
            scanned.TryGetValue(f.PackageKey, out var info) ? info.License : null)).ToList(), now, ct);
        foreach (var (key, finding) in findings.ToList())
            findings[key] = finding with { IsSuppressed = suppressed.Contains((packageIdMap[key.PackageKey], key.ExternalId)) };
    }

    /// <summary>
    /// Opens findings this scan could not check when their approval has ended, so that leaving a package out of the scan does not
    /// keep its finding hidden. Stored findings have no aliases: only an approval for the stored ID, the license or the package counts.
    /// </summary>
    private async Task ReopenUnapprovedAsync(Guid projectId, List<Finding> held, DateTimeOffset now, CancellationToken ct)
    {
        var hidden = held.Where(f => f.Status == FindingStatus.Suppressed).ToList();
        var approved = await FindApprovedAsync(projectId,
            hidden.Select(f => new SuppressionCandidate(f.PackageId, f.Type, f.ExternalId, [], null)).ToList(), now, ct);
        foreach (var finding in hidden.Where(f => !approved.Contains((f.PackageId, f.ExternalId)))) finding.Status = FindingStatus.Open;
    }

    /// <summary>
    /// The candidates that an approved, unexpired suppression covers. A license passes only as a whole: accepting one of two
    /// denied licenses that both apply lifts nothing.
    /// </summary>
    private async Task<HashSet<(Guid PackageId, string ExternalId)>> FindApprovedAsync(
        Guid projectId, List<SuppressionCandidate> candidates, DateTimeOffset now, CancellationToken ct)
    {
        if (candidates.Count == 0) return [];

        var approvals = await db.Suppressions.AsNoTracking()
            .Where(r => (r.ProjectId == null || r.ProjectId == projectId) && r.Status == SuppressionStatus.Approved && r.ExpiresAt > now)
            .Select(r => new { r.TargetType, r.TargetValue }).ToListAsync(ct);
        if (approvals.Count == 0) return [];

        HashSet<string> Ids(SuppressionTargetType type) => approvals.Where(r => r.TargetType == type)
            .Select(r => r.TargetValue.Trim()).Where(id => id.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var advisories = Ids(SuppressionTargetType.Cve);
        var licenses = Ids(SuppressionTargetType.License);
        var packageTargets = approvals.Where(r => r.TargetType == SuppressionTargetType.Package)
            .Select(r => SuppressionRuleEvaluator.ParsePackageTarget(r.TargetValue)).Where(t => t.Name.Length > 0)
            .ToLookup(t => t.Name, StringComparer.OrdinalIgnoreCase);

        var packageIds = candidates.Select(c => c.PackageId).Distinct().ToArray();
        var packages = await db.Packages.AsNoTracking().Where(p => packageIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);
        var policies = licenses.Count == 0
            ? []
            : await db.LicensePolicies.AsNoTracking().Where(p => p.ProjectId == null || p.ProjectId == projectId).ToListAsync(ct);
        var rules = LicenseRuleSet.Build(policies, projectId);
        var withoutSuppressed = LicenseRuleSet.Build(policies, projectId);
        foreach (var id in licenses)
        {
            withoutSuppressed.Denied.Remove(LicenseExpressionEvaluator.Canonicalize(id));
            withoutSuppressed.Approved.Add(LicenseExpressionEvaluator.Canonicalize(id));
            withoutSuppressed.ReviewRequired.Remove(id);
        }

        var result = new HashSet<(Guid PackageId, string ExternalId)>();
        foreach (var candidate in candidates)
        {
            var package = packages[candidate.PackageId];
            bool approved;
            if (packageTargets[package.Name].Any(t => SuppressionRuleEvaluator.MatchesPackage(t, package.Ecosystem, package.Name, package.Version)))
            {
                approved = true;
            }
            else if (candidate.Type != FindingType.License)
            {
                approved = advisories.Contains(candidate.ExternalId) || candidate.Aliases.Any(advisories.Contains);
            }
            else if (licenses.Count == 0 || candidate.ExternalId == PackagePermission.DeniedPackageExternalId)
            {
                approved = false;
            }
            else
            {
                var license = EffectiveLicense.Resolve(candidate.License, package.License, package.IdentifiedLicense);
                approved = !withoutSuppressed.Evaluate(license).Violates
                    && (licenses.Contains(candidate.ExternalId) || rules.Evaluate(license).Violates);
            }

            if (approved) result.Add((candidate.PackageId, candidate.ExternalId));
        }

        return result;
    }

    private async Task<Dictionary<Guid, FindingStatus>> FindStillDeniedAsync(
        Guid projectId, List<Finding> existingFindings, HashSet<(Guid PackageId, string ExternalId)> incomingKeys,
        Dictionary<PackageKey, NormalizedPackageInfo> scanned, Dictionary<PackageKey, Guid> packageIdMap,
        DateTimeOffset now, CancellationToken ct)
    {
        var licenses = new Dictionary<Guid, string?>();
        foreach (var (key, info) in scanned) licenses[packageIdMap[key]] = info.License;

        var unlisted = existingFindings.Where(f => f.Type == FindingType.License && f.Status != FindingStatus.Resolved
            && licenses.ContainsKey(f.PackageId) && !incomingKeys.Contains((f.PackageId, f.ExternalId))).ToList();
        if (unlisted.Count == 0) return [];

        var packageIds = unlisted.Select(f => f.PackageId).Distinct().ToArray();
        var packages = await db.Packages.AsNoTracking().Where(p => packageIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);
        var decisions = new PackageDecisionIndex(await db.PackageDecisions.AsNoTracking()
            .Where(d => d.RevokedAt == null && (d.ProjectId == null || d.ProjectId == projectId)).ToListAsync(ct));
        var rules = LicenseRuleSet.Build(await db.LicensePolicies.AsNoTracking()
            .Where(p => p.ProjectId == null || p.ProjectId == projectId).ToListAsync(ct), projectId);

        var suppressions = await db.Suppressions.AsNoTracking()
            .Where(r => (r.ProjectId == null || r.ProjectId == projectId) && r.Status == SuppressionStatus.Approved && r.ExpiresAt > now
                && (r.TargetType == SuppressionTargetType.License || r.TargetType == SuppressionTargetType.Package))
            .Select(r => new { r.TargetType, r.TargetValue }).ToListAsync(ct);
        var reported = incomingKeys.Select(k => (k.PackageId, k.ExternalId.ToUpperInvariant())).ToHashSet();

        var result = new Dictionary<Guid, FindingStatus>();
        foreach (var finding in unlisted)
        {
            var package = packages[finding.PackageId];
            var declared = licenses[finding.PackageId];
            var answer = PackagePermission.Decide(package.Ecosystem, package.Name, package.Version,
                EffectiveLicense.Resolve(declared, package.License, package.IdentifiedLicense), projectId,
                decisions.For(package.Ecosystem, package.Name), rules);
            var byPackage = answer.DecidedBy == PackagePermissionSource.Package;
            if (answer.Decision != PackagePermissionDecision.Denied || !(byPackage || EffectiveLicense.IsMissing(declared))) continue;

            var reason = byPackage ? PackagePermission.DeniedPackageExternalId : answer.LicenseId ?? finding.ExternalId;
            if (reported.Contains((finding.PackageId, reason.ToUpperInvariant()))) continue;

            var suppressed = suppressions.Any(r => r.TargetType == SuppressionTargetType.License
                ? r.TargetValue.Trim().Equals(reason, StringComparison.OrdinalIgnoreCase)
                : SuppressionRuleEvaluator.MatchesPackage(SuppressionRuleEvaluator.ParsePackageTarget(r.TargetValue), package.Ecosystem, package.Name, package.Version));
            result[finding.Id] = suppressed ? FindingStatus.Suppressed : FindingStatus.Open;
        }

        return result;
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

        // A scan that found no license must not erase the known one: approvals depend on it.
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO packages ("Id", "Ecosystem", "Name", "Version", "License")
            SELECT id, eco, nm, ver, lic
            FROM unnest({ids}, {ecosystems}, {names}, {versions}, {licenses}) AS t(id, eco, nm, ver, lic)
            ON CONFLICT ("Ecosystem", "Name", "Version") DO UPDATE
            SET "License" = effective_license(EXCLUDED."License", packages."License", NULL),
                "LicenseSource" = CASE WHEN effective_license(EXCLUDED."License", packages."License", NULL) = packages."License"
                    THEN packages."LicenseSource" END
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
    /// A client that ran without threat intel sends no EPSS score and no KEV flag, the same as one that looked and found none.
    /// So a scan can add or refresh what is known, never clear it (same rule as ActiveScanCoordinator).
    /// </summary>
    private static void ApplyThreatIntel(Finding existing, NormalizedFinding incoming)
    {
        existing.IsKev |= incoming.IsKev;
        existing.EpssScore = incoming.EpssScore ?? existing.EpssScore;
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
            var aliases = (finding.Aliases ?? []).Select(a => a.Trim()).Where(a => a.Length > 0).ToArray();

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
                    IsSuppressed = existing.IsSuppressed && finding.IsSuppressed,
                    // Only what both advisories share, so a suppression of one does not hide the other.
                    Aliases = existing.Aliases.Intersect(aliases, StringComparer.OrdinalIgnoreCase).ToArray(),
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
                    ReachabilityRollup.Normalize(finding.Reachability),
                    aliases);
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

    private static Dictionary<string, string[]> ValidateRequest(
        CreateScanRequest request,
        bool requireProjectSlug = true,
        bool requireBranch = true)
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

        if (requireProjectSlug && string.IsNullOrWhiteSpace(request.ProjectSlug))
        {
            AddError(nameof(request.ProjectSlug), "ProjectSlug is required.");
        }
        else if (request.ProjectSlug is not null && request.ProjectSlug.Trim().Length > 150)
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

        if (requireBranch && string.IsNullOrWhiteSpace(request.Branch))
        {
            AddError(nameof(request.Branch), "Branch is required.");
        }
        else if (request.Branch is not null && request.Branch.Trim().Length > 200)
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

        foreach (var (field, message) in ComponentIngestion.Validate(request))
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
                if (f.Aliases is { } aliases && (aliases.Count > 50 || aliases.Any(a => a is null || a.Trim().Length > 200)))
                {
                    AddError($"Findings[{i}].Aliases", "Aliases cannot exceed 50 entries of 200 characters.");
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
        NormalizedReachability? Reachability,
        string[] Aliases);

    /// <param name="License">The license this scan read for the package, when it saw one.</param>
    private sealed record SuppressionCandidate(Guid PackageId, FindingType Type, string ExternalId, string[] Aliases, string? License);
}

public sealed class ScanIngestionResult
{
    public CreateScanResponse? Response { get; private init; }
    public Dictionary<string, string[]>? ValidationErrors { get; private init; }
    public string? ForbiddenDetail { get; private init; }
    public string? MissingProjectSlug { get; private init; }
    public Guid? MissingProjectId { get; private init; }
    public bool ProjectConflict { get; private init; }
    public bool ArchivedProject { get; private init; }
    public bool ComponentTracked { get; private init; }

    public static ScanIngestionResult ProjectNotFound(string slug) => new() { MissingProjectSlug = slug };

    public static ScanIngestionResult ProjectIdNotFound(Guid id) => new() { MissingProjectId = id };

    public static ScanIngestionResult ProjectArchived() => new() { ArchivedProject = true };

    public static ScanIngestionResult ComponentTrackedProject() => new() { ComponentTracked = true };

    public static ScanIngestionResult DuplicateProject() => new() { ProjectConflict = true };

    public static ScanIngestionResult Succeeded(CreateScanResponse response) =>
        new() { Response = response };

    public static ScanIngestionResult ValidationFailed(Dictionary<string, string[]> errors) =>
        new() { ValidationErrors = errors };

    public static ScanIngestionResult Forbidden(string detail) =>
        new() { ForbiddenDetail = detail };
}
