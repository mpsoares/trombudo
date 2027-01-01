using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ResourceAdmissionTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private sealed class Policy : IResourcePolicy
    {
        public bool Managed => true;
        public ResourceLimits? Limits { get; set; } = new(Projects: 1, MonthlyUploads: 1, ConcurrentUploads: 1);
        public void Reject(string resource) => throw new QuotaExceededException(resource);
    }

    private readonly Policy policy = new();

    protected override void ConfigureServices(IServiceCollection services) =>
        services.AddSingleton<IResourcePolicy>(policy);

    private async Task<bool> Attempt(Func<TrombaDbContext, Task> action)
    {
        await using var scope = App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        try
        {
            await action(db);
            return true;
        }
        catch (QuotaExceededException) { return false; }
    }

    [Fact]
    public async Task LastProjectSlotAndDowngradeAreNonDestructive()
    {
        Task<bool> Create(string name) => Attempt(async db =>
        {
            db.Projects.Add(new Project { Id = Guid.NewGuid(), Slug = name, Name = name, CreatedAt = DateTimeOffset.UtcNow });
            await db.SaveChangesAsync();
        });
        var results = await Task.WhenAll(Create("first"), Create("second"));
        Assert.Single(results, value => value);
        policy.Limits = new(Projects: 0);
        Assert.False(await Create("third"));
        Assert.True(await Attempt(async db =>
        {
            var existing = await db.Projects.SingleAsync();
            existing.Name = "Edited";
            await db.SaveChangesAsync();
            Assert.Equal("Edited", await db.Projects.Select(x => x.Name).SingleAsync());
        }));
        using var client = Client("Admin");
        var denied = await client.PostAsJsonAsync("/api/v1/projects", new { slug = "blocked", name = "blocked", defaultBranch = "main" });
        Assert.Equal(HttpStatusCode.TooManyRequests, denied.StatusCode);
        Assert.Equal("application/problem+json", denied.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task ReenablingUsersAndIntegrationsRequiresCapacity()
    {
        policy.Limits = new(ActiveUsers: 1, Integrations: 0);
        await using var scope = App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var first = new User { Id = Guid.NewGuid(), Email = "one@example.test", IsActive = true, PasswordHash = "test-only" };
        var second = new User { Id = Guid.NewGuid(), Email = "two@example.test", IsActive = false, PasswordHash = "test-only" };
        db.Users.AddRange(first, second);
        var project = new Project { Id = Guid.NewGuid(), Slug = "project", Name = "Project", CreatedAt = DateTimeOffset.UtcNow };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        second.IsActive = true;
        await Assert.ThrowsAsync<QuotaExceededException>(() => db.SaveChangesAsync());
        second.IsActive = false;
        first.IsActive = false;
        await db.SaveChangesAsync();
        second.IsActive = true;
        await db.SaveChangesAsync();
        db.ProjectTeamsIntegrations.Add(new ProjectTeamsIntegration { ProjectId = project.Id, Enabled = true });
        await Assert.ThrowsAsync<QuotaExceededException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task ManualRunsRespectTheRollingMinimum()
    {
        await using var scope = App.Services.CreateAsyncScope();
        var jobs = scope.ServiceProvider.GetRequiredService<JobRunner>();
        Task<string?> Run() => jobs.RunAsync("ActiveScan", AdvisoryLockKeys.ActiveScan, null,
            _ => Task.FromResult("ran"), _ => 1, default, "Manual", minimumSpacing: TimeSpan.FromMinutes(10));
        Assert.Equal("ran", await Run());
        Assert.Null(await Run());
    }

    [Fact]
    public async Task MonthlyLimitBlocksImplicitProjectAndIgnoresClientDates()
    {
        policy.Limits = new(MonthlyUploads: 1);
        async Task Upload(string slug, int year)
        {
            await using var scope = App.Services.CreateAsyncScope();
            var service = scope.ServiceProvider.GetRequiredService<ScanIngestionService>();
            var request = new CreateScanRequest(slug, slug, "main", null, "main", new string('a', 40),
                ScannedAt: new DateTimeOffset(year, 1, 1, 0, 0, 0, TimeSpan.Zero),
                Packages: [new ScanPackageInput("NuGet", "Example", "1.0.0")], Findings: [], CreateProject: true);
            Assert.NotNull((await service.IngestAsync(request, null, null, "test", default)).Response);
        }
        await Upload("original", 2021);
        await Assert.ThrowsAsync<QuotaExceededException>(() => Upload("extra", 2022));
        await using var check = App.Services.CreateAsyncScope();
        var db = check.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal("original", await db.Projects.Select(x => x.Slug).SingleAsync());
        Assert.Equal(1, await db.Scans.CountAsync());
    }

    [Fact]
    public async Task ConcurrentUploadsAndMonthlyCountersFollowTransactionLifetime()
    {
        await using var scope = App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await using (var tx = await db.Database.BeginTransactionAsync())
        {
            await db.TakeUploadSlotAsync(default);
            Assert.False(await Attempt(async other =>
            {
                await using var blocked = await other.Database.BeginTransactionAsync();
                await other.TakeUploadSlotAsync(default);
            }));
            await db.RecordUploadAsync(default);
            await tx.RollbackAsync();
        }

        Task<bool> Upload() => Attempt(async other =>
        {
            await using var tx = await other.Database.BeginTransactionAsync();
            await other.RecordUploadAsync(default);
            await tx.CommitAsync();
        });
        Assert.Single(await Task.WhenAll(Upload(), Upload()), value => value);
        policy.Limits = new(ConcurrentUploads: 1);
        Assert.True(await Attempt(async other =>
        {
            await using var tx = await other.Database.BeginTransactionAsync();
            await other.TakeUploadSlotAsync(default);
        }));
    }

    [Fact]
    public async Task UsageRequiresItsOwnKeyAndReturnsOnlyCounts()
    {
        var key = Guid.NewGuid().ToString("N");
        await using var managed = App.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Policy:Installation", "local");
            builder.UseSetting("QuotaReadKey", key);
        });
        using var client = managed.CreateClient();
        const string url = "/internal/operator/usage";
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(url)).StatusCode);
        client.DefaultRequestHeaders.Add("X-Quota-Key", key);
        var usage = await client.GetFromJsonAsync<ResourceUsage>(url);
        Assert.Equal("local", usage!.Installation);
        Assert.Equal(0, usage.MonthlyUploads);
    }
}
