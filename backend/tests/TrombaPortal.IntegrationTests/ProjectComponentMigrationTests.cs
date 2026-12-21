using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ProjectComponentMigrationTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string _schema = "comp_mig_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        _connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {_schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task AddProjectComponents_BackfillsUnattributedComponentsDependenciesAndNonResolvedFindings()
    {
        var opts = new DbContextOptionsBuilder<TrombaDbContext>()
            .UseNpgsql(_connection)
            .Options;

        await using var db = new TrombaDbContext(opts);
        var migrator = db.GetService<IMigrator>();

        // Migrate up to just before AddProjectComponents.
        await migrator.MigrateAsync("20261221103126_AddPackageHealth");

        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var projWithInventoryId = Guid.NewGuid();
        var projEmptyId = Guid.NewGuid();
        var scanId = Guid.NewGuid();
        var pkgDirectId = Guid.NewGuid();
        var pkgTransId = Guid.NewGuid();
        var openFindingId = Guid.NewGuid();
        var resolvedFindingId = Guid.NewGuid();

        await using (var conn = new NpgsqlConnection(_connection))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand("""
                INSERT INTO projects ("Id","Slug","Name","DefaultBranch","ProtectedBranches","CriticalityTier","TagsJson","IsArchived","CreatedAt","BaselineScanId")
                VALUES
                    (@p1, 'with-inv', 'With Inventory', 'main', ARRAY['main'], 'Tier2', '[]', false, @now, @scan),
                    (@p2, 'empty-proj', 'Empty Project', 'main', ARRAY['main'], 'Tier2', '[]', false, @now, NULL);

                INSERT INTO scans ("Id","ProjectId","Branch","CommitSha","Source","ScannedAt","SummaryJson")
                VALUES (@scan, @p1, 'main', 'abc123', 'CI', @now, '{}');

                INSERT INTO packages ("Id","Ecosystem","Name","Version")
                VALUES
                    (@pkg1, 'nuget', 'Direct.Pkg', '1.0.0'),
                    (@pkg2, 'nuget', 'Trans.Pkg', '2.0.0');

                INSERT INTO project_dependencies ("ProjectId","PackageId","IsTransitive","LastSeenScanId","IsTestProject","IsExcluded")
                VALUES
                    (@p1, @pkg1, false, @scan, false, false),
                    (@p1, @pkg2, true, @scan, false, false);

                INSERT INTO findings ("Id","ProjectId","PackageId","Type","ExternalId","Severity","IsKev","Status","FirstSeenAt","LastSeenAt","IsUnconfirmed")
                VALUES
                    (@fOpen, @p1, @pkg1, 'Vulnerability', 'CVE-2026-0001', 'High', false, 'Open', @now, @now, false),
                    (@fRes, @p1, @pkg2, 'Vulnerability', 'CVE-2026-0002', 'Low', false, 'Resolved', @now, @now, false);
                """, conn);
            cmd.Parameters.AddWithValue("p1", projWithInventoryId);
            cmd.Parameters.AddWithValue("p2", projEmptyId);
            cmd.Parameters.AddWithValue("scan", scanId);
            cmd.Parameters.AddWithValue("pkg1", pkgDirectId);
            cmd.Parameters.AddWithValue("pkg2", pkgTransId);
            cmd.Parameters.AddWithValue("fOpen", openFindingId);
            cmd.Parameters.AddWithValue("fRes", resolvedFindingId);
            cmd.Parameters.AddWithValue("now", now);
            await cmd.ExecuteNonQueryAsync();
        }

        // Apply AddProjectComponents migration.
        await migrator.MigrateAsync();

        var components = await db.ProjectComponents.AsNoTracking().ToListAsync();
        var unattributed = Assert.Single(components);
        Assert.Equal(projWithInventoryId, unattributed.ProjectId);
        Assert.Equal(ComponentKind.Unattributed, unattributed.Kind);
        Assert.Equal(string.Empty, unattributed.Path);
        Assert.Equal(ComponentClassification.Production, unattributed.EffectiveClassification);
        Assert.Equal(ComponentStatus.Active, unattributed.Status);
        Assert.Equal(scanId, unattributed.LastBaselineScanId);
        Assert.Equal(now, unattributed.LastBaselineScanAt);

        // Empty project has no Unattributed component.
        Assert.DoesNotContain(components, c => c.ProjectId == projEmptyId);

        // ComponentDependencies match ProjectDependencies.
        var compDeps = await db.ComponentDependencies.AsNoTracking().Where(cd => cd.ComponentId == unattributed.Id).ToListAsync();
        Assert.Equal(2, compDeps.Count);
        Assert.False(compDeps.Single(d => d.PackageId == pkgDirectId).IsTransitive);
        Assert.True(compDeps.Single(d => d.PackageId == pkgTransId).IsTransitive);

        // Only non-resolved findings are linked; status unchanged; IsNonProduction=false; SlaCountedSince=FirstSeenAt.
        var findingLinks = await db.FindingComponents.AsNoTracking().ToListAsync();
        var link = Assert.Single(findingLinks);
        Assert.Equal(openFindingId, link.FindingId);
        Assert.Equal(unattributed.Id, link.ComponentId);
        Assert.True(link.IsDirect);

        var openFinding = await db.Findings.AsNoTracking().SingleAsync(f => f.Id == openFindingId);
        var resolvedFinding = await db.Findings.AsNoTracking().SingleAsync(f => f.Id == resolvedFindingId);
        Assert.Equal(FindingStatus.Open, openFinding.Status);
        Assert.False(openFinding.IsNonProduction);
        Assert.Equal(now, openFinding.SlaCountedSince);
        Assert.Equal(FindingStatus.Resolved, resolvedFinding.Status);
    }
}
