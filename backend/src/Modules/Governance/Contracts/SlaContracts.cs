using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Contracts;

public sealed record SlaRuleRow(
    SlaCondition Condition, SlaRule? Local, SlaRule? Inherited, string? UpdatedBy, DateTimeOffset? UpdatedAt);

public sealed record SlaPolicyView(
    Guid? ProjectId, ProjectCriticalityTier? Tier, string Revision, SlaRuleRow[] Rules);

public sealed record SlaRuleEdit(
    [property: JsonRequired] SlaCondition Condition,
    [property: JsonRequired] bool Inherit,
    [property: JsonRequired] int? RemediationHours,
    [property: JsonRequired] int WarningBeforePercent,
    [property: JsonRequired] UnreachableBehavior Unreachable,
    int? UnreachableHours = null);

public sealed record UpdateSlaPolicy(
    Guid? ProjectId, ProjectCriticalityTier? Tier, string Revision, SlaRuleEdit[] Rules);
