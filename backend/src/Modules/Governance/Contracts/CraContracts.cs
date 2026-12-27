using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Contracts;

/// <summary>ISO codes of the EU countries.</summary>
public enum EuMemberState { AT, BE, BG, CY, CZ, DE, DK, EE, ES, FI, FR, GR, HR, HU, IE, IT, LT, LU, LV, MT, NL, PL, PT, RO, SE, SI, SK }

public sealed record ProductProjectResponse(Guid Id, string Name, bool IsArchived);

/// <param name="Cases">All cases, closed ones included. A product with a case or a release cannot be deleted.</param>
/// <param name="Releases">All releases, withdrawn ones included.</param>
public sealed record ProductResponse(Guid Id, string Name, string Manufacturer, ProductScope Scope, string? ScopeReason, EuMemberState[] MemberStates,
    ProductProjectResponse[] Projects, int OpenCases, int Cases, int Releases, int Version, DateTimeOffset CreatedAt);

/// <param name="Version">The version that was read. Only needed to change a product.</param>
public sealed record SaveProductRequest(string? Name, string? Manufacturer, ProductScope Scope, string? ScopeReason, EuMemberState[]? MemberStates,
    Guid[]? ProjectIds, int? Version = null);

/// <param name="State">Never shown as late or on time while the deadline is not known.</param>
public sealed record CraDeadlineResponse(CraStep Step, CraStepState State, DateTimeOffset Deadline);

public sealed record CraCaseItem(Guid Id, int Number, Guid ProductId, string ProductName, CraCaseKind Kind, string Title, string? AdvisoryId,
    CraCaseStatus Status, CraDecision? Decision, DateTimeOffset OpenedAt, DateTimeOffset? ClosedAt, CraDeadlineResponse? Next);

public sealed record CraCasePage(CraCaseItem[] Items, int TotalCount, int Page, int PageSize);

public sealed record CraStepResponse(CraStep Step, CraStepState State, DateTimeOffset? Deadline, DateTimeOffset? DoneAt, string? Reference,
    string? NotDoneReason, string? Text);

public sealed record CraChange(string Field, string? From, string? To);

public sealed record CraEventResponse(DateTimeOffset At, string By, string Action, string? Reason, CraChange[] Changes);

/// <param name="Steps">Empty until someone decided that the case is reported.</param>
/// <param name="Findings">What the portal knows about the advisory in the projects of the product.</param>
/// <param name="History">Newest first.</param>
public sealed record CraCaseResponse(Guid Id, int Number, Guid ProductId, string ProductName, ProductScope ProductScope, CraCaseKind Kind, string Title,
    string? AdvisoryId, CraCaseStatus Status, CraDecision? Decision, CraNotReportableReason? DecisionReason, string? DecisionNote,
    DateTimeOffset? AwareAt, DateTimeOffset? MeasureAvailableAt, DateTimeOffset OpenedAt, DateTimeOffset? ClosedAt, int Version,
    CraDeadlineResponse? Next, CraStepResponse[] Steps, ExploitedFinding[] Findings, AffectedRelease[] Releases, CraEventResponse[] History);

public sealed record OpenCraCaseRequest(Guid ProductId, CraCaseKind Kind, string? Title, string? AdvisoryId = null);

/// <summary>Times are text, so that one without a time zone can be refused.</summary>
/// <param name="ChangeReason">Needed to correct <c>AwareAt</c>.</param>
public sealed record DecideCraCaseRequest(int Version, CraDecision Decision, CraNotReportableReason? Reason = null, string? Note = null,
    string? AwareAt = null, string? ChangeReason = null);

/// <param name="Fields">Only the fields that change. An empty text clears one.</param>
public sealed record UpdateCraCaseDetailsRequest(int Version, string? Title = null, Dictionary<string, string?>? Fields = null);

/// <param name="ChangeReason">Needed to correct a time that is stored already.</param>
public sealed record RecordCraMeasureRequest(int Version, string? MeasureAvailableAt, string? ChangeReason = null);

/// <summary>Either <c>DoneAt</c> or <c>NotDoneReason</c>. Neither takes back what was recorded.</summary>
/// <param name="Reference">Needed for a report to the authorities.</param>
/// <param name="ChangeReason">Needed to correct a step that is recorded already.</param>
public sealed record RecordCraStepRequest(int Version, string? DoneAt = null, string? Reference = null, string? NotDoneReason = null,
    string? Text = null, string? ChangeReason = null);

public sealed record CloseCraCaseRequest(int Version);

public sealed record ReopenCraCaseRequest(int Version, string? Reason);

/// <param name="Source">The list of fields that the draft follows.</param>
/// <param name="Text">The fields as text. A required field without a value says so.</param>
public sealed record CraDraftResponse(CraStep Step, string Source, CraReportField[] Fields, string Text);
