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

/// <param name="KeptUntil">Ten years after the release, or the end of the support if that is later.</param>
public sealed record ReleaseResponse(Guid Id, Guid ProductId, string Version, DateOnly ReleasedOn, DateOnly SupportEndsOn, string? SupportReason,
    bool IsSubstantialModification, DateOnly KeptUntil, DateTimeOffset? WithdrawnAt, string? WithdrawnReason, string CreatedBy, DateTimeOffset CreatedAt,
    ReleaseProjectResponse[] Projects);

/// <param name="Warnings">What was left out of the uploaded files.</param>
public sealed record CreateReleaseResponse(ReleaseResponse Release, string[] Warnings);

public sealed record WithdrawReleaseRequest(string? Reason);
