using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;
using Usage = TrombaPortal.Modules.Ingestion.Services.UpgradeCampaignProgress.Usage;

namespace TrombaPortal.UnitTests;

public sealed class UpgradeCampaignProgressTests
{
    private static readonly DateOnly Today = new(2026, 12, 17);
    private static readonly Guid A = Guid.NewGuid(), B = Guid.NewGuid(), C = Guid.NewGuid();

    private static Usage Use(Guid project, string slug, string version, string? team = "Core",
        bool transitive = false, ProjectCriticalityTier tier = ProjectCriticalityTier.Tier2) =>
        new(project, slug, team, tier, version, transitive);

    private static (IReadOnlyList<CampaignProjectProgress> Projects, IReadOnlyList<CampaignTeamProgress> Teams) Run(
        string target, DateOnly due, bool active, params Usage[] usages) =>
        UpgradeCampaignProgress.Evaluate(usages, UpgradeCampaignProgress.ParseVersion(target)!, due, Today, active);

    [Theory]
    [InlineData("13.0.3", "13.0.3", true)]
    [InlineData("13.0.4", "13.0.3", true)]
    [InlineData("13.0.1", "13.0.3", false)]
    [InlineData("13.0.3-beta.1", "13.0.3", false)]
    [InlineData("13.0.3", "13.0.3-beta.1", true)]
    [InlineData("13.0.3+build.7", "13.0.3", true)]
    [InlineData("4.17.20", "4.17.21", false)]
    [InlineData("10.0.0", "9.9.9", true)]
    [InlineData("1.0", "1.0.0", true)]
    [InlineData("latest", "1.0.0", false)]
    [InlineData("", "1.0.0", false)]
    public void ComparesVersionsWithSemVerOrdering(string version, string target, bool expected) =>
        Assert.Equal(expected, UpgradeCampaignProgress.MeetsTarget(version, UpgradeCampaignProgress.ParseVersion(target)!));

    [Fact]
    public void LatestPrefersStableAndIgnoresUnparseable()
    {
        Assert.Equal("2.0.0", UpgradeCampaignProgress.Latest(["1.9.0", "2.0.0", "3.0.0-rc.1", "oops"]));
        Assert.Equal("3.0.0-rc.2", UpgradeCampaignProgress.Latest(["3.0.0-rc.1", "3.0.0-rc.2"]));
        Assert.Null(UpgradeCampaignProgress.Latest(["oops"]));
        Assert.Equal(["10.0.0", "9.1.0", "2.0.0-beta", "oops"],
            UpgradeCampaignProgress.SortNewestFirst(["2.0.0-beta", "oops", "9.1.0", "10.0.0", "9.1.0"]));
    }

    [Fact]
    public void Latest_BreaksEquivalentVersionTiesLikeTheBreakdown_RegardlessOfInputOrder()
    {
        string[] versions = ["2.0.0+build.z", "2.0.0+build.a", "2.0.0", "2.1.0-beta.1"];
        Assert.Equal("2.0.0", UpgradeCampaignProgress.Latest(versions));
        Assert.Equal("2.0.0", UpgradeCampaignProgress.Latest(versions.Reverse()));
        Assert.Equal("2.0.0-beta+a", UpgradeCampaignProgress.Latest(["2.0.0-beta+z", "2.0.0-beta+a"]));
    }

    [Fact]
    public void ProjectIsDoneOnlyWhenEveryVersionItUsesMeetsTheTarget()
    {
        var result = Run("2.0.0", Today.AddDays(5), true,
            Use(A, "app", "2.0.0"), Use(A, "app", "2.1.0", transitive: true),
            Use(B, "svc", "2.0.0"), Use(B, "svc", "1.4.0", transitive: true),
            Use(C, "old", "1.0.0"));

        var byProject = result.Projects.ToDictionary(p => p.ProjectSlug);
        Assert.Equal(CampaignProjectStatus.Done, byProject["app"].Status);
        Assert.Equal(CampaignProjectStatus.Behind, byProject["svc"].Status);
        Assert.Equal(["2.0.0", "1.4.0"], byProject["svc"].Versions);
        Assert.Equal(["1.4.0"], byProject["svc"].BehindVersions);
        Assert.Equal((0, 1), (byProject["svc"].DirectBehind, byProject["svc"].TransitiveBehind));
        Assert.Equal((1, 0), (byProject["old"].DirectBehind, byProject["old"].TransitiveBehind));
    }

    [Fact]
    public void BehindProjectsBecomeOverdueOnlyWhenAnActiveCampaignPassesItsDueDate()
    {
        var usages = new[] { Use(A, "done", "2.0.0"), Use(B, "late", "1.0.0") };

        Assert.Equal(CampaignProjectStatus.Behind, Run("2.0.0", Today, true, usages).Projects.Single(p => p.ProjectSlug == "late").Status);
        var overdue = Run("2.0.0", Today.AddDays(-1), true, usages);
        Assert.Equal(CampaignProjectStatus.Overdue, overdue.Projects.Single(p => p.ProjectSlug == "late").Status);
        Assert.Equal(CampaignProjectStatus.Done, overdue.Projects.Single(p => p.ProjectSlug == "done").Status);
        Assert.Equal(CampaignProjectStatus.Behind, Run("2.0.0", Today.AddDays(-1), false, usages).Projects.Single(p => p.ProjectSlug == "late").Status);
        Assert.Equal("late", overdue.Projects[0].ProjectSlug);
    }

    [Fact]
    public void TeamsAggregateCompletionAndGroupUnassignedLast()
    {
        var result = Run("2.0.0", Today.AddDays(5), true,
            Use(A, "a", "2.0.0", team: "Zeta"), Use(B, "b", "1.0.0", team: "zeta"),
            Use(C, "c", "1.0.0", team: null), Use(Guid.NewGuid(), "d", "3.0.0", team: "Alpha"),
            Use(Guid.NewGuid(), "e", "1.0.0", team: "  "));

        Assert.Equal(["Alpha", "Zeta", "Unassigned"], result.Teams.Select(t => t.Team));
        var zeta = result.Teams.Single(t => t.Team == "Zeta");
        Assert.Equal((2, 1, 50), (zeta.Total, zeta.Done, zeta.CompletionPercent));
        Assert.Equal((2, 0, 0), (result.Teams[2].Total, result.Teams[2].Done, result.Teams[2].CompletionPercent));
        Assert.Equal(100, result.Teams[0].CompletionPercent);
    }

    [Fact]
    public void PercentNeverRoundsUpToComplete()
    {
        Assert.Equal(99, UpgradeCampaignProgress.Percent(199, 200));
        Assert.Equal(0, UpgradeCampaignProgress.Percent(0, 0));
        Assert.Equal(100, UpgradeCampaignProgress.Percent(3, 3));
        Assert.Empty(Run("1.0.0", Today, true).Projects);
    }
}
