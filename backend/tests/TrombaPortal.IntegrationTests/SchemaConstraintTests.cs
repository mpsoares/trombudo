using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class SchemaConstraintTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task PackagesUniqueIndex_RejectsDuplicateEcosystemNameVersion()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

        await using var tx = await db.Database.BeginTransactionAsync();

        db.Packages.Add(new Package
        {
            Id = Guid.NewGuid(),
            Ecosystem = "nuget",
            Name = "Test.Dup.Pkg",
            Version = "1.0.0"
        });
        await db.SaveChangesAsync();

        db.Packages.Add(new Package
        {
            Id = Guid.NewGuid(),
            Ecosystem = "nuget",
            Name = "Test.Dup.Pkg",
            Version = "1.0.0"
        });

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        await tx.RollbackAsync();
    }

    [Fact]
    public async Task FindingsUniqueIndex_RejectsDuplicateProjectPackageExternalId()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

        await using var tx = await db.Database.BeginTransactionAsync();

        var project = new Project
        {
            Id = Guid.NewGuid(),
            Slug = $"test-proj-{Guid.NewGuid():N}",
            Name = "Test Project",
            DefaultBranch = "main",
            CreatedAt = DateTimeOffset.UtcNow
        };
        var package = new Package
        {
            Id = Guid.NewGuid(),
            Ecosystem = "npm",
            Name = "lodash-test",
            Version = "4.17.20"
        };
        db.Projects.Add(project);
        db.Packages.Add(package);
        await db.SaveChangesAsync();

        var now = DateTimeOffset.UtcNow;
        db.Findings.Add(new Finding
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            PackageId = package.Id,
            Type = FindingType.Vulnerability,
            ExternalId = "CVE-2025-00001",
            Severity = FindingSeverity.High,
            Status = FindingStatus.Open,
            FirstSeenAt = now,
            LastSeenAt = now
        });
        await db.SaveChangesAsync();

        db.Findings.Add(new Finding
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            PackageId = package.Id,
            Type = FindingType.Vulnerability,
            ExternalId = "CVE-2025-00001",
            Severity = FindingSeverity.High,
            Status = FindingStatus.Open,
            FirstSeenAt = now,
            LastSeenAt = now
        });

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        await tx.RollbackAsync();
    }
}
