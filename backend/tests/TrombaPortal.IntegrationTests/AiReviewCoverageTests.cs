using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AiReviewCoverageTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private static readonly ReviewCoverageInput One = new(1, 0, 0, 0, 0, 1, 0);

    [Fact]
    public async Task CachedResultsKeepThisSubmissionsCoverageAndUnknownLegacyCounts()
    {
        await Enable();
        var config = await Pipeline.GetFromJsonAsync<JsonElement>(PipelineUrl + "/config");
        Assert.True(config.GetProperty("supportsReviewCoverage").GetBoolean());
        var original = await Wait((await Submit(Request() with { Coverage = One })).ReviewId);
        Assert.Equal("Complete", original.CoverageStatus);
        Assert.Equal(1, original.FilesReviewed);

        var mixed = Request() with { FilesSkippedByBudget = 2, Coverage = new(8, 1, 1, 2, 1, 3, 0) };
        var hit = await Wait((await Submit(mixed, HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal("Partial", hit.CoverageStatus);
        Assert.Equal(5, hit.FilesExcluded);
        Assert.Equal(1, hit.FilesReviewed);
        Assert.Equal(0, hit.FindingsCount);
        var detail = await Admin.GetFromJsonAsync<JsonElement>($"/api/v1/ai-reviews/{hit.Id}");
        var result = detail.GetProperty("review");
        Assert.Equal("Partial", result.GetProperty("coverageStatus").GetString());
        Assert.Equal(1, result.GetProperty("filesReviewed").GetInt32());
        Assert.Equal(5, result.GetProperty("filesExcluded").GetInt32());
        var scoped = await Wait((await Submit(Request() with { Coverage = One with { FilesChanged = 2, FilesFiltered = 1 } },
            HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal("Scoped", scoped.CoverageStatus);
        var legacy = await Wait((await Submit(Request(), HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Null(legacy.FilesEligible);
        Assert.Null(legacy.FilesExcluded);
        Assert.Equal(1, legacy.FilesReviewed);
        Assert.Equal("Unknown", legacy.CoverageStatus);
        Assert.Single(Calls);

        // A pre-migration row has no portal count, even if the old client submitted a file.
        var historical = new AiReview { Status = "Completed", FilesSubmitted = 1 };
        Assert.Null(historical.FilesReviewed);
        Assert.Equal("Unknown", historical.CoverageStatus);
        Assert.Null(new AiReview { Status = "Running", FilesIncluded = 1 }.FilesReviewed);
        Assert.Equal(0, new AiReview { Status = "Failed", FilesIncluded = 1 }.FilesReviewed);
    }

    [Fact]
    public async Task SkippedReviewsHaveNoAssessmentOrUsageAndInvalidCoverageIsRejected()
    {
        await Enable();
        var empty = Request() with { Files = [], AddedPackages = null };
        Assert.Equal(HttpStatusCode.BadRequest, (await Pipeline.PostAsJsonAsync(PipelineUrl, empty)).StatusCode);
        var excluded = empty with { Coverage = new(2, 0, 1, 1, 0, 0, 0) };
        var skipped = await Wait((await Submit(excluded, HttpStatusCode.OK)).ReviewId, "Skipped");
        Assert.Equal("NotReviewed", skipped.CoverageStatus);
        Assert.Equal(2, skipped.FilesExcluded);
        Assert.Equal(0, skipped.FilesReviewed);
        var budget = empty with { FilesSkippedByBudget = 1, Coverage = One };
        var tooLarge = await Wait((await Submit(budget, HttpStatusCode.OK)).ReviewId, "Skipped");
        Assert.Equal("no_files_fit_budget", tooLarge.SkipOrErrorReason);
        Assert.Equal(0, tooLarge.FilesReviewed);
        foreach (var invalid in new[]
        {
            One with { FilesChanged = 2 }, One with { FilesFiltered = -1 }, One with { FilesEligible = null },
            One with { AddedPackagesOmitted = -1 }, One with { FilesChanged = 0, FilesFiltered = int.MaxValue, FilesUnavailable = int.MaxValue, FilesNonProduction = 1 }
        })
        {
            var response = await Pipeline.PostAsJsonAsync(PipelineUrl, Request() with { Coverage = invalid });
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("coverage", await response.Content.ReadAsStringAsync());
        }
        Assert.Equal(2, await Db.Set<AiReview>().CountAsync());
        Assert.Empty(await Db.Set<AiUsageLog>().ToListAsync());
        Assert.Empty(Calls);
    }

    [Fact]
    public async Task CountsFinalScopeAndContextTruncationAndSnapshotsOrganizationGuidance()
    {
        await Enable();
        var settings = Settings with { CustomOrgGuidance = "Check exports" };
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", settings)).EnsureSuccessStatusCode();
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true, "HotspotsAndDepsOnly"))).EnsureSuccessStatusCode();
        var request = Request() with
        {
            Files = [Request().Files[0], new("B.cs", "SecurityHotspot", "+change")],
            Coverage = new(2, 0, 0, 0, 0, 2, 0),
            AddedPackages = Enumerable.Range(1, 23).Select(n => new ReviewPackage("nuget", $"pkg{n}", "1")).ToArray()
        };
        var review = await Wait((await Submit(request)).ReviewId);
        Assert.Equal(2, review.FilesSubmitted);
        Assert.Equal(1, review.FilesReviewed);
        Assert.Equal(20, review.ContextEntriesIncluded);
        Assert.Equal(3, review.ContextEntriesOmitted);
        Assert.Equal("Partial", review.CoverageStatus);
        Assert.Equal(1, review.OrgGuidanceVersion);
        Assert.DoesNotContain(Quote, Calls.Single());
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", settings with { MonthlyTokenLimit = 100000 })).EnsureSuccessStatusCode();
        var cached = await Wait((await Submit(request, HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal(1, cached.OrgGuidanceVersion);
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", settings with { CustomOrgGuidance = "Check imports" })).EnsureSuccessStatusCode();
        var next = await Wait((await Submit(request with { Files = [request.Files[1]], Coverage = One })).ReviewId);
        Assert.Equal(2, next.OrgGuidanceVersion);
        Assert.Equal(next.FilesSubmitted, next.FilesReviewed);
        Assert.Equal("Partial", next.CoverageStatus);
        Assert.Equal(1, (await Wait(review.Id)).OrgGuidanceVersion);
    }
}
