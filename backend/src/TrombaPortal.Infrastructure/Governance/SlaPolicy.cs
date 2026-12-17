using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

public enum SlaCondition { Kev, Critical, High, Medium, Low }
public enum UnreachableBehavior { Default, Extend, Exclude }

/// <summary>Null hours explicitly disables the SLA. An absent rule inherits from the next scope.</summary>
public sealed record SlaRule(
    SlaCondition Condition,
    int? RemediationHours,
    Guid? ProjectId = null,
    ProjectCriticalityTier? Tier = null,
    int WarningBeforePercent = 80,
    UnreachableBehavior Unreachable = UnreachableBehavior.Default,
    int? UnreachableHours = null)
{
    internal void Validate()
    {
        if (!Enum.IsDefined(Condition) || !Enum.IsDefined(Unreachable) ||
            (Tier.HasValue && !Enum.IsDefined(Tier.Value)))
            throw new ArgumentException("Unknown SLA condition, tier or reachability behavior.");
        if (ProjectId == Guid.Empty || (ProjectId.HasValue && Tier.HasValue))
            throw new ArgumentException("A rule must apply to one scope.");
        if (RemediationHours is <= 0 || WarningBeforePercent is < 1 or > 100)
            throw new ArgumentException("Use positive hours and a warning threshold from 1 to 100 percent.");
        if (Condition == SlaCondition.Kev && (RemediationHours is null || Unreachable != UnreachableBehavior.Default))
            throw new ArgumentException("KEV requires a deadline with no reachability adjustment.");
        if (Unreachable == UnreachableBehavior.Extend)
        {
            if (RemediationHours is null || UnreachableHours is null || UnreachableHours <= RemediationHours)
                throw new ArgumentException("An unreachable window must be longer than the ordinary window.");
        }
        else if (UnreachableHours is not null)
            throw new ArgumentException("Only an extension can specify unreachable hours.");
    }
}

public sealed record AppliedSla
{
    public SlaRule Rule { get; }
    public int? Hours { get; }

    [System.Text.Json.Serialization.JsonConstructor]
    internal AppliedSla(SlaRule rule, int? hours) => (Rule, Hours) = (rule, hours);
}

/// <summary>Build once per policy snapshot. The reported rule retains its scope for the finding drawer.</summary>
public sealed class SlaPolicy
{
    private readonly Dictionary<(Guid? Project, ProjectCriticalityTier? Tier, SlaCondition Condition), SlaRule> rules = [];

    public SlaPolicy(IEnumerable<SlaRule> rules)
    {
        foreach (var rule in rules)
        {
            rule.Validate();
            if (!this.rules.TryAdd((rule.ProjectId, rule.Tier, rule.Condition), rule))
                throw new ArgumentException("Duplicate SLA rule for the same scope and condition.", nameof(rules));
        }
    }

    public AppliedSla? Resolve(Guid projectId, ProjectCriticalityTier tier, FindingSeverity severity,
        bool isKev, ReachabilityStatus? reachability = null)
    {
        SlaCondition? condition = isKev ? SlaCondition.Kev : severity switch
        {
            FindingSeverity.Critical => SlaCondition.Critical,
            FindingSeverity.High => SlaCondition.High,
            FindingSeverity.Medium => SlaCondition.Medium,
            FindingSeverity.Low => SlaCondition.Low,
            _ => null
        };
        if (condition is null) return null;

        var rule = rules.GetValueOrDefault((projectId, null, condition.Value))
            ?? rules.GetValueOrDefault((null, tier, condition.Value))
            ?? rules.GetValueOrDefault((null, null, condition.Value));
        if (rule is null)
        {
            // An incomplete policy snapshot must never exempt a KEV.
            if (isKev) throw new InvalidOperationException($"Missing KEV deadline for {tier}.");
            return null;
        }

        var hours = !isKev && reachability == ReachabilityStatus.Unreachable ? rule.Unreachable switch
        {
            UnreachableBehavior.Exclude => null,
            UnreachableBehavior.Extend => rule.UnreachableHours,
            _ => rule.RemediationHours
        } : rule.RemediationHours;
        return new AppliedSla(rule, hours);
    }

    public static IEnumerable<SlaRule> InitialRules()
    {
        foreach (var tier in Enum.GetValues<ProjectCriticalityTier>())
        {
            (int kevHours, int criticalDays, int highDays, int? mediumDays) = tier switch
            {
                ProjectCriticalityTier.Tier1 => (48, 7, 30, 90),
                ProjectCriticalityTier.Tier2 => (72, 14, 45, 120),
                ProjectCriticalityTier.Tier3 or ProjectCriticalityTier.Experimental => (168, 30, 60, (int?)null),
                _ => throw new ArgumentOutOfRangeException(nameof(tier))
            };
            yield return new(SlaCondition.Kev, kevHours, Tier: tier);
            yield return new(SlaCondition.Critical, criticalDays * 24, Tier: tier);
            yield return new(SlaCondition.High, highDays * 24, Tier: tier);
            yield return new(SlaCondition.Medium, mediumDays * 24, Tier: tier);
            yield return new(SlaCondition.Low, null, Tier: tier);
        }
    }
}
