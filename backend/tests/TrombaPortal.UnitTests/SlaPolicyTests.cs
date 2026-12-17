using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SlaPolicyTests
{
    private static readonly Guid Project = Guid.NewGuid();
    private const ProjectCriticalityTier Tier = ProjectCriticalityTier.Tier1;
    private static readonly SlaPolicy Defaults = new(SlaPolicy.InitialRules());

    [Theory]
    [InlineData(ProjectCriticalityTier.Tier1, 48, 7, 30, 90)]
    [InlineData(ProjectCriticalityTier.Tier2, 72, 14, 45, 120)]
    [InlineData(ProjectCriticalityTier.Tier3, 168, 30, 60, null)]
    [InlineData(ProjectCriticalityTier.Experimental, 168, 30, 60, null)]
    public void SeedMatchesSpecification(ProjectCriticalityTier tier, int kevHours, int criticalDays, int highDays, int? mediumDays)
    {
        Assert.Equal(20, SlaPolicy.InitialRules().Count());
        Assert.All(SlaPolicy.InitialRules(), r => Assert.Equal(80, r.WarningBeforePercent));
        Assert.Equal(kevHours, Defaults.Resolve(Project, tier, FindingSeverity.Unknown, true)!.Hours);
        Assert.Equal(criticalDays * 24, Defaults.Resolve(Project, tier, FindingSeverity.Critical, false)!.Hours);
        Assert.Equal(highDays * 24, Defaults.Resolve(Project, tier, FindingSeverity.High, false)!.Hours);
        Assert.Equal(mediumDays * 24, Defaults.Resolve(Project, tier, FindingSeverity.Medium, false)!.Hours);
        Assert.Null(Defaults.Resolve(Project, tier, FindingSeverity.Low, false)!.Hours);
        Assert.Null(Defaults.Resolve(Project, tier, FindingSeverity.Unknown, false));
    }

    [Fact]
    public void ExplicitNoSlaOverridesTier_AndMissingTierInheritsOrg()
    {
        var org = new SlaRule(SlaCondition.High, 96);
        var tier = new SlaRule(SlaCondition.High, 72, Tier: Tier);
        var project = new SlaRule(SlaCondition.High, null, ProjectId: Project);
        var policy = new SlaPolicy([project, org, tier]);
        var rule = policy.Resolve(Project, Tier, FindingSeverity.High, false);
        Assert.Same(project, rule!.Rule);
        Assert.Null(rule.Hours);
        Assert.Same(tier, policy.Resolve(Guid.NewGuid(), Tier, FindingSeverity.High, false)!.Rule);
        Assert.Same(org, policy.Resolve(Guid.NewGuid(), ProjectCriticalityTier.Tier3, FindingSeverity.High, false)!.Rule);
    }

    [Theory]
    [InlineData(null, 24)]
    [InlineData(ReachabilityStatus.Unknown, 24)]
    [InlineData(ReachabilityStatus.PackageReachable, 24)]
    [InlineData(ReachabilityStatus.Reachable, 24)]
    [InlineData(ReachabilityStatus.Unreachable, 72)]
    public void OnlyAnExplicitUnreachableVerdictCanExtendTheWindow(ReachabilityStatus? reachability, int hours)
    {
        var policy = new SlaPolicy([new(SlaCondition.High, 24,
            Unreachable: UnreachableBehavior.Extend, UnreachableHours: 72)]);
        Assert.Equal(hours, policy.Resolve(Project, Tier, FindingSeverity.High, false, reachability)!.Hours);
    }

    [Fact]
    public void KevHasItsOwnScopePrecedence_AndCannotBeExempted()
    {
        var policy = new SlaPolicy([
            new(SlaCondition.High, 72, Project, Unreachable: UnreachableBehavior.Exclude),
            new(SlaCondition.Kev, 48, Tier: Tier)
        ]);
        Assert.Null(policy.Resolve(Project, Tier, FindingSeverity.High, false, ReachabilityStatus.Unreachable)!.Hours);
        Assert.Equal(48, policy.Resolve(Project, Tier, FindingSeverity.High, true, ReachabilityStatus.Unreachable)!.Hours);
        Assert.Equal(720, Defaults.Resolve(Project, Tier, FindingSeverity.High, false, ReachabilityStatus.Unreachable)!.Hours);
        Assert.Throws<InvalidOperationException>(() => new SlaPolicy([]).Resolve(Project, Tier, FindingSeverity.High, true));
    }

    [Fact]
    public void RejectsConflictingScopesOrInvalidDeadlines()
    {
        var high = new SlaRule(SlaCondition.High, 24);
        Assert.Throws<ArgumentException>(() => new SlaPolicy([high, high]));
        foreach (var invalid in new[]
        {
            high with { ProjectId = Project, Tier = Tier },
            high with { Tier = (ProjectCriticalityTier)99 },
            high with { RemediationHours = 0 },
            high with { WarningBeforePercent = 0 },
            high with { WarningBeforePercent = 101 },
            high with { Unreachable = UnreachableBehavior.Extend },
            high with { Unreachable = UnreachableBehavior.Extend, UnreachableHours = 24 },
            high with { Unreachable = UnreachableBehavior.Extend, UnreachableHours = 12 },
            high with { UnreachableHours = 72 },
            new(SlaCondition.Kev, null),
            new(SlaCondition.Kev, 48, Unreachable: UnreachableBehavior.Exclude),
            new(SlaCondition.Kev, 48, Unreachable: UnreachableBehavior.Extend, UnreachableHours: 72)
        })
            Assert.Throws<ArgumentException>(() => new SlaPolicy([invalid]));
    }
}
