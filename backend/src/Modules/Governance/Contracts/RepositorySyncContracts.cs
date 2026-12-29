using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Contracts;

/// <param name="Submit">True requests the rules the portal does not know. False only asks what was decided.</param>
public sealed record RepositorySyncRequest(string? Branch, bool Submit, IReadOnlyList<RepositorySyncRule>? Rules);

/// <param name="TargetType">Cve, Package or License. Text, so that an unknown one gets an answer that names the rule.</param>
public sealed record RepositorySyncRule(
    string? TargetType,
    string? TargetValue,
    string? Justification,
    DateTimeOffset? ExpiresAt,
    string? Author = null,
    string? ReasonType = null,
    string? Kind = null);

/// <param name="TargetValue">What a request for the rule names. It can be another ID of the same advisory.</param>
public sealed record RepositorySyncRuleState(string TargetValue, RepositoryRuleState State);

public sealed record RepositorySyncPackageDecision(
    string Ecosystem, string NamePattern, string? VersionPattern, PackageDecisionKind Decision, string Scope);

public sealed record RepositorySyncLicenseIdentification(string Ecosystem, string NamePattern, string? VersionPattern, string LicenseId);

/// <param name="Requested">How many requests this call added.</param>
/// <param name="Rules">One per rule sent, in the same order, after any request was added.</param>
public sealed record RepositorySyncResponse(
    string ProjectSlug,
    int Requested,
    IReadOnlyList<RepositorySyncRuleState> Rules,
    IReadOnlyList<RepositorySyncPackageDecision> PackageDecisions,
    IReadOnlyList<RepositorySyncLicenseIdentification> LicenseIdentifications);
