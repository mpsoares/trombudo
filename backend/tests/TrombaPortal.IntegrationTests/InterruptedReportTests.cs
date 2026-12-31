using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A report that was being generated when the portal stopped must not stay Running for ever.</summary>
public sealed class InterruptedReportTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task AReportCutOffByAShutdown_IsGeneratedByTheNextRun()
    {
        await SeedReportAsync(ReportArtifactStatuses.Pending);
        using var stopping = new CancellationTokenSource();
        using (var scope = App.Services.CreateScope())
        {
            await using var db = new TrombaDbContext(new DbContextOptionsBuilder<TrombaDbContext>().UseNpgsql(Connection)
                .AddInterceptors(new StopAfterSave(stopping)).Options);
            var service = ActivatorUtilities.CreateInstance<ReportJobService>(scope.ServiceProvider, db);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.GeneratePendingAsync(stopping.Token));
        }

        Assert.Equal(ReportArtifactStatuses.Pending, (await ReadAsync()).Status);
        await GenerateAsync();
        Assert.Equal(ReportArtifactStatuses.Completed, (await ReadAsync()).Status);
    }

    [Fact]
    public async Task AReportLeftRunningByACrash_IsMarkedFailedByTheNextRun()
    {
        await SeedReportAsync(ReportArtifactStatuses.Running);

        await GenerateAsync();

        var report = await ReadAsync();
        Assert.Equal((ReportArtifactStatuses.Failed, "Interrupted"), (report.Status, report.ErrorMessage));
        Assert.NotNull(report.CompletedAtUtc);
    }

    private async Task SeedReportAsync(string status)
    {
        var (project, scan) = NewProject("interrupted");
        await SeedAsync(project, scan, new ReportArtifact
        {
            Id = Guid.NewGuid(), ReportType = ReportTypes.Technical, Format = ReportFormats.Json, Title = "Technical", ProjectId = project.Id,
            ScopeJson = $$"""{"projectId":"{{project.Id}}"}""", Status = status, RequestedBy = "tester",
            CreatedAtUtc = DateTimeOffset.UtcNow.AddHours(-1), ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });
    }

    private async Task GenerateAsync()
    {
        using var scope = App.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ReportJobService>().GeneratePendingAsync(default);
    }

    private Task<ReportArtifact> ReadAsync() => WithDbAsync(db => db.ReportArtifacts.AsNoTracking().SingleAsync());

    /// <summary>The portal starts to stop just after the report was marked Running.</summary>
    private sealed class StopAfterSave(CancellationTokenSource stopping) : SaveChangesInterceptor
    {
        public override ValueTask<int> SavedChangesAsync(SaveChangesCompletedEventData eventData, int result, CancellationToken cancellationToken = default)
        {
            stopping.Cancel();
            return ValueTask.FromResult(result);
        }
    }
}
