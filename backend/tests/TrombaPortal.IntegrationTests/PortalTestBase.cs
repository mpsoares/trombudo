using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A portal on a database schema of its own, with no background jobs running.</summary>
public abstract class PortalTestBase(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string _schema = "portal_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _files = Directory.CreateTempSubdirectory("trombudo-portal-test-");

    protected string Connection { get; private set; } = null!;
    protected WebApplicationFactory<Program> App { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            Connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString()) { SearchPath = _schema, Pooling = false }.ConnectionString;
        }

        await ExecuteAsync($"CREATE SCHEMA {_schema}");
        App = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", Connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _files.FullName);
            builder.UseSetting("Reports:StorageDirectory", Path.Combine(_files.FullName, "reports"));
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines", "UserEmails", "ReportGenerator",
                         "ReportCleanup", "PackageHealthSync", "PackageScoreSync", "LicenseEvaluation", "WatchlistSync" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.ConfigureServices(ConfigureServices);
        });
    }

    public async Task DisposeAsync()
    {
        await App.DisposeAsync();
        await ExecuteAsync($"DROP SCHEMA {_schema} CASCADE");
        _files.Delete(true);
    }

    protected virtual void ConfigureServices(IServiceCollection services)
    {
    }

    protected HttpClient Client(string role)
    {
        var client = App.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "tester@portal.test");
        return client;
    }

    protected async Task<T> WithDbAsync<T>(Func<TrombaDbContext, Task<T>> use)
    {
        using var scope = App.Services.CreateScope();
        return await use(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
    }

    protected Task SeedAsync(params object[] entities) => WithDbAsync(db =>
    {
        db.AddRange(entities);
        return db.SaveChangesAsync();
    });

    protected static (Project Project, Scan Scan) NewProject(string slug, string? name = null)
    {
        var now = DateTimeOffset.UtcNow;
        var project = new Project
        {
            Id = Guid.NewGuid(), Slug = slug, Name = name ?? slug, DefaultBranch = "main", ProtectedBranches = ["main"], CreatedAt = now, LastScanAt = now
        };
        var scan = new Scan { Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "abc123", Source = ScanSource.CI, ScannedAt = now, SummaryJson = "{}" };
        project.BaselineScanId = scan.Id;
        return (project, scan);
    }

    private async Task ExecuteAsync(string command)
    {
        await using var sql = new NpgsqlConnection(Connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(command, sql).ExecuteNonQueryAsync();
    }
}
