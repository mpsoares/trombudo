namespace TrombaPortal.Modules.Governance.Contracts;

/// <summary>Everything is null until an Admin enters the details.</summary>
public sealed record CompanyProfileResponse(string? Name, string? Website, string? ContactEmail, string? UpdatedBy, DateTimeOffset? UpdatedAtUtc);

public sealed record SaveCompanyProfileRequest(string? Name, string? Website = null, string? ContactEmail = null);
