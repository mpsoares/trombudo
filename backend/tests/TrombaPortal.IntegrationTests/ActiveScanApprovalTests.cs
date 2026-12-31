using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>An active scan respects the approved suppressions, as an uploaded scan does.</summary>
public sealed class ActiveScanApprovalTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private const string Ghsa = "GHSA-aaaa-bbbb-cccc";
    private const string Cve = "CVE-2026-7001";

    protected override void ConfigureServices(IServiceCollection services)
    {
        services.RemoveAll<IVulnerabilityFeedClient>();
        services.AddSingleton<IVulnerabilityFeedClient>(new Feed());
    }

    [Theory]
    [InlineData(SuppressionTargetType.Package, "semver", null)]
    [InlineData(SuppressionTargetType.Cve, Ghsa, null)]
    [InlineData(SuppressionTargetType.Cve, Cve, null)] // An alias of the advisory.
    [InlineData(SuppressionTargetType.Package, "semver", FindingStatus.Resolved)]
    [InlineData(SuppressionTargetType.Cve, Cve, FindingStatus.Resolved)]
    public async Task AFindingUnderAnApproval_IsSuppressed_AndRaisesNoAlert(SuppressionTargetType type, string target, FindingStatus? stored)
    {
        await SeedProjectAsync(stored, new Suppression
        {
            Id = Guid.NewGuid(), TargetType = type, TargetValue = target, ReasonType = SuppressionReasonType.NotExploitable, Justification = "Accepted",
            Status = SuppressionStatus.Approved, ReviewedBy = "a", RequestedBy = "b", ReviewedAt = DateTimeOffset.UtcNow.AddDays(-1), ExpiresAt = DateTimeOffset.UtcNow.AddDays(90)
        });

        await ScanAsync();

        Assert.Equal((FindingStatus.Suppressed, 0), await StateAsync());
        // The check for ended approvals agrees, so the finding is not opened again.
        Assert.Equal(0, await WithDbAsync(db => ApprovedSuppressions.ReopenEndedAsync(db, null, DateTimeOffset.UtcNow, default)));
    }

    [Theory]
    [InlineData(null, 1)]
    [InlineData(FindingStatus.Resolved, 0)]
    public async Task WithoutAnApprovalInEffect_TheFindingIsOpen(FindingStatus? stored, int alerts)
    {
        await SeedProjectAsync(stored, new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Package, TargetValue = "semver", Justification = "Accepted", RequestedBy = "b",
            Status = SuppressionStatus.Approved, ExpiresAt = DateTimeOffset.UtcNow.AddDays(-1)
        });

        await ScanAsync();

        Assert.Equal((FindingStatus.Open, alerts), await StateAsync());
    }

    private async Task SeedProjectAsync(FindingStatus? stored, Suppression suppression)
    {
        var (project, scan) = NewProject("approved");
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "semver", Version = "5.7.1" };
        await SeedAsync(project, scan, package, suppression, new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        if (stored is { } status)
            await SeedAsync(new Finding
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = Ghsa,
                Severity = FindingSeverity.Critical, Status = status, FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
            });
    }

    private async Task ScanAsync()
    {
        using var scope = App.Services.CreateScope();
        Assert.True((await scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(CancellationToken.None)).LockAcquired);
    }

    private Task<(FindingStatus, int)> StateAsync() => WithDbAsync(async db => (
        (await db.Findings.AsNoTracking().SingleAsync()).Status,
        await db.OutboxMessages.CountAsync(m => m.EventType == DomainEventTypes.NewCriticalFinding)));

    private sealed class Feed : IVulnerabilityFeedClient
    {
        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct) =>
            Task.FromResult(packages.ToDictionary(p => p.PackageId,
                IReadOnlyList<FeedAdvisory> (_) => [new FeedAdvisory(Ghsa, FindingSeverity.Critical, "5.7.2", Cve, Ghsa)]));

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) => Task.FromResult(new HashSet<string>());

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct) =>
            Task.FromResult(new Dictionary<string, decimal>());
    }
}
