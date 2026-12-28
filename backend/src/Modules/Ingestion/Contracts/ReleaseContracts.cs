using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

/// <summary>The part <c>release</c> of the form. Files are parts named after the ID of their project.</summary>
/// <param name="SupportReason">Needed when the support ends less than five years after the release.</param>
/// <param name="AcceptPartial">Needed when the packages of a project are known to have gaps.</param>
/// <param name="Projects">Every project of the product, once.</param>
public sealed record CreateReleaseRequest(string? Version, DateOnly? ReleasedOn, DateOnly? SupportEndsOn, string? SupportReason,
    bool IsSubstantialModification = false, bool AcceptPartial = false, ReleaseProjectInput[]? Projects = null);

/// <param name="ScanId">The baseline that the person saw. Null when an SBOM is uploaded for the project.</param>
public sealed record ReleaseProjectInput(Guid ProjectId, Guid? ScanId = null);

/// <param name="ScanId">Null for an uploaded SBOM.</param>
/// <param name="IsPartial">The list of packages is known to have gaps.</param>
/// <param name="SbomSha256">Of the file that the portal gives out.</param>
public sealed record ReleaseProjectResponse(Guid ProjectId, string Name, Guid? ScanId, string? CommitSha, string? UploadFileName, string? UploadSha256,
    bool IsPartial, int Packages, string SbomSha256);

/// <param name="CheckedAt">When the portal last looked for vulnerabilities in it. Null before the first time.</param>
/// <param name="Vulnerabilities">Different advisories that the last check found in packages the product runs with. One that is not known to be for development counts here.</param>
/// <param name="DevOnlyVulnerabilities">Further ones, only in packages that build or test the product.</param>
/// <param name="Exploited">Those of both that are known to be exploited.</param>
/// <param name="KeptUntil">Ten years after the release, or the end of the support if that is later.</param>
public sealed record ReleaseResponse(Guid Id, Guid ProductId, string Version, DateOnly ReleasedOn, DateOnly SupportEndsOn, string? SupportReason,
    bool IsSubstantialModification, DateOnly KeptUntil, DateTimeOffset? WithdrawnAt, string? WithdrawnReason, string CreatedBy, DateTimeOffset CreatedAt,
    DateTimeOffset? CheckedAt, int Vulnerabilities, int DevOnlyVulnerabilities, int Exploited, ReleaseProjectResponse[] Projects);

/// <param name="Projects">The projects whose part of the release has the package.</param>
/// <param name="IsCurrent">False when the last check did not find it any more, for example because the advisory was corrected.</param>
/// <param name="IsDevOnly">Every project of the release uses the package only to build or test.</param>
public sealed record ReleaseFindingResponse(string AdvisoryId, string Ecosystem, string PackageName, string PackageVersion, FindingSeverity Severity,
    bool IsKev, string? FixedVersion, DateTimeOffset FirstSeenAt, bool IsCurrent, bool IsDevOnly, string[] Projects);

/// <param name="Warnings">What was left out of the uploaded files.</param>
public sealed record CreateReleaseResponse(ReleaseResponse Release, string[] Warnings);

public sealed record WithdrawReleaseRequest(string? Reason);
