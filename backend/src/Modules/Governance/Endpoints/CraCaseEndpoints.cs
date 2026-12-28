using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>
/// Cases about exploited vulnerabilities and severe incidents. Rules: <c>plan/specs/cra.md</c>, section 3.2. The texts of a case go
/// into its own history only. The audit log gets IDs, times and choices.
/// </summary>
internal static class CraCaseEndpoints
{
    private const string Route = "/api/v1/cra-cases";
    private const int MaxText = 40_000;

    internal static void MapCraCases(this IEndpointRouteBuilder endpoints)
    {
        var cases = endpoints.MapGroup(Route).RequireAuthorization(AuthPolicies.RequireAppSecAuditor).WithTags("Compliance");
        cases.MapGet("", ListAsync).WithName("ListCraCases").WithSummary("Open cases by their next deadline, or closed ones, newest first.").Produces<CraCasePage>();
        cases.MapGet("/{id:guid}", async (Guid id, TrombaDbContext db, CancellationToken ct) => await DetailAsync(db, id, ct) is { } item ? Results.Ok(item) : NotFound())
            .WithName("GetCraCase").Produces<CraCaseResponse>().ProducesProblem(404);
        cases.MapPost("", OpenAsync).WithName("OpenCraCase").Produces<CraCaseResponse>(201).ProducesValidationProblem().ProducesProblem(409);
        Change(cases.MapPut("/{id:guid}/decision", DecideAsync).WithName("DecideCraCase"));
        Change(cases.MapPut("/{id:guid}/details", UpdateDetailsAsync).WithName("UpdateCraCaseDetails"));
        Change(cases.MapPut("/{id:guid}/measure", RecordMeasureAsync).WithName("RecordCraMeasure"));
        Change(cases.MapPut("/{id:guid}/steps/{step}", RecordStepAsync).WithName("RecordCraStep"));
        Change(cases.MapPost("/{id:guid}/close", CloseAsync).WithName("CloseCraCase"));
        Change(cases.MapPost("/{id:guid}/reopen", ReopenAsync).WithName("ReopenCraCase"));
        cases.MapGet("/{id:guid}/steps/{step}/draft", DraftAsync).WithName("GetCraDraft").Produces<CraDraftResponse>().ProducesProblem(404);

        static void Change(RouteHandlerBuilder route) => route.Produces<CraCaseResponse>().ProducesValidationProblem().ProducesProblem(404).ProducesProblem(409);
    }

    private static async Task<IResult> ListAsync(TrombaDbContext db, CancellationToken ct, bool closed = false, int page = 1, int pageSize = 25)
    {
        page = Math.Clamp(page, 1, 1_000_000);
        pageSize = Math.Clamp(pageSize, 1, 100);
        var now = DateTimeOffset.UtcNow;
        // The order depends on deadlines, which are not stored. There are few cases, so sorting them here is fine.
        var cases = (await db.CraCases.AsNoTracking().Include(c => c.Product).Include(c => c.Steps)
                .Where(c => c.Status == CraCaseStatus.Closed == closed).ToListAsync(ct))
            .Select(c => (Case: c, Next: closed ? null : Next(CraClock.Steps(c, now))))
            .OrderBy(c => c.Next?.Deadline ?? DateTimeOffset.MaxValue).ThenByDescending(c => c.Case.ClosedAt).ThenBy(c => c.Case.Number).ToArray();
        return Results.Ok(new CraCasePage([.. cases.Skip((page - 1) * pageSize).Take(pageSize).Select(c => new CraCaseItem(c.Case.Id, c.Case.Number,
            c.Case.ProductId, c.Case.Product.Name, c.Case.Kind, c.Case.Title, c.Case.AdvisoryId, c.Case.Status, c.Case.Decision, c.Case.OpenedAt,
            c.Case.ClosedAt, c.Next))], cases.Length, page, pageSize));
    }

    private static CraDeadlineResponse? Next(IEnumerable<CraStepStatus> steps) =>
        CraClock.Next(steps) is { Deadline: { } deadline } step ? new(step.Step, step.State, deadline) : null;

    private static async Task<CraCaseResponse?> DetailAsync(TrombaDbContext db, Guid id, CancellationToken ct)
    {
        if (await db.CraCases.AsNoTracking().Include(c => c.Product).Include(c => c.Steps).FirstOrDefaultAsync(c => c.Id == id, ct) is not { } item) return null;
        var steps = CraClock.Steps(item, DateTimeOffset.UtcNow);
        var (findings, releases) = await AffectedAsync(db, item, ct);
        var history = await db.CraCaseEvents.AsNoTracking().Where(e => e.CaseId == id).OrderByDescending(e => e.At).ToListAsync(ct);
        return new(item.Id, item.Number, item.ProductId, item.Product.Name, item.Product.Scope, item.Kind, item.Title, item.AdvisoryId, item.Status,
            item.Decision, item.DecisionReason, item.DecisionNote, item.AwareAt, item.MeasureAvailableAt, item.OpenedAt, item.ClosedAt, item.Version,
            item.Status == CraCaseStatus.Closed ? null : Next(steps),
            [.. steps.Select(s =>
            {
                var recorded = item.Steps.FirstOrDefault(r => r.Step == s.Step);
                return new CraStepResponse(s.Step, s.State, s.Deadline, recorded?.DoneAt, recorded?.Reference, recorded?.NotDoneReason, recorded?.Text);
            })],
            findings, releases,
            [.. history.Select(e =>
            {
                var details = JsonSerializer.Deserialize<EventDetails>(e.DetailsJson)!;
                return new CraEventResponse(e.At, e.By, e.Action, details.Reason, details.Changes);
            })]);
    }

    /// <summary>What the advisory of the case affects: the current code of the product's projects, and its releases.</summary>
    private static async Task<(ExploitedFinding[], AffectedRelease[])> AffectedAsync(TrombaDbContext db, CraCase item, CancellationToken ct)
    {
        if (item.AdvisoryId is null) return ([], []);
        var projects = await db.ProductProjects.Where(p => p.ProductId == item.ProductId).Select(p => p.ProjectId).ToArrayAsync(ct);
        // A release can contain a project that the product no longer has.
        var released = await db.ReleaseProjects.Where(p => p.Release.ProductId == item.ProductId).Select(p => p.ProjectId).Distinct().ToArrayAsync(ct);
        Guid[] all = [.. projects.Union(released)];
        var signals = await db.ExploitationSignals.AsNoTracking().Where(s => all.Contains(s.ProjectId) && s.Ids.Contains(item.AdvisoryId)).ToListAsync(ct);
        string[] ids = [.. signals.Select(AdvisoryFindings.MatchingIds).Where(i => i.Contains(item.AdvisoryId)).SelectMany(i => i).Append(item.AdvisoryId).Distinct()];
        var findings = await AdvisoryFindings.LoadAsync(db, projects, ids, ct);
        var releases = await AffectedReleases.LoadAsync(db, released, ids, ct);
        return ([.. projects.SelectMany(p => findings.For(p, ids)).OrderBy(f => f.Status).ThenBy(f => f.ProjectName, StringComparer.OrdinalIgnoreCase)],
            [.. releases.For(released, ids).Where(r => r.ProductId == item.ProductId)]);
    }

    private static async Task<IResult> OpenAsync(OpenCraCaseRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var title = Title(request.Title, errors);
        var advisory = CraInput.AdvisoryId(request.AdvisoryId);
        if (advisory?.Length > 200) errors["advisoryId"] = ["Use at most 200 characters."];
        if (!Enum.IsDefined(request.Kind)) errors["kind"] = ["Choose what the case is about."];
        if (!await db.Products.AnyAsync(p => p.Id == request.ProductId, ct)) errors["productId"] = ["This product does not exist."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var now = DateTimeOffset.UtcNow;
        var item = new CraCase { Id = Guid.NewGuid(), ProductId = request.ProductId, Kind = request.Kind, Title = title!, AdvisoryId = advisory, OpenedAt = now, Version = 1 };
        db.CraCases.Add(item);
        AddEvent(db, item, user, "Opened", null, [new("Title", null, title), .. advisory is null ? [] : new CraChange[] { new("AdvisoryId", null, advisory) }], now);
        AuditLogger.AddEntry(db, user, "CraCase.Opened", nameof(CraCase), item.Id, new { item.ProductId, item.Kind }, now);
        return await SaveAsync(db, ct) ?? Results.Created($"{Route}/{item.Id}", await DetailAsync(db, item.Id, ct));
    }

    private static Task<IResult> DecideAsync(Guid id, DecideCraCaseRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            var errors = new Dictionary<string, string[]>();
            var note = CraInput.Clean(request.Note);
            var reason = request.Decision == CraDecision.NotReportable ? request.Reason : null;
            var awareAt = item.AwareAt;
            if (!Enum.IsDefined(request.Decision)) errors["decision"] = ["Choose a decision."];
            if (note?.Length > 4000) errors["note"] = ["Use at most 4000 characters."];
            if (request.Decision == CraDecision.NotReportable)
            {
                if (reason is null || !Enum.IsDefined(reason.Value)) errors["reason"] = ["Choose why this does not have to be reported."];
                if (note is null) errors["note"] = ["Explain why this does not have to be reported."];
            }
            if (request.Decision == CraDecision.Reportable)
            {
                awareAt = Past(request.AwareAt, "awareAt", errors);
                if (awareAt is null) errors.TryAdd("awareAt", ["Say when the company became aware. The deadlines count from then."]);
                if (item.AwareAt is not null && awareAt != item.AwareAt) NeedReason(request.ChangeReason, errors);
            }
            if (errors.Count > 0) return Results.ValidationProblem(errors);

            var previous = item.AwareAt;
            change.Set("Decision", item.Decision?.ToString(), request.Decision.ToString());
            change.Set("DecisionReason", item.DecisionReason?.ToString(), reason?.ToString());
            change.Set("DecisionNote", item.DecisionNote, note);
            change.Set("AwareAt", item.AwareAt, awareAt);
            (item.Decision, item.DecisionReason, item.DecisionNote, item.AwareAt, item.Status) = (request.Decision, reason, note, awareAt, CraCaseStatus.Decided);
            change.Record("Decided", request.ChangeReason, new { item.Number, item.Decision, item.DecisionReason, item.AwareAt, previousAwareAt = previous });
            return null;
        });

    private static Task<IResult> UpdateDetailsAsync(Guid id, UpdateCraCaseDetailsRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            var errors = new Dictionary<string, string[]>();
            var title = request.Title is null ? item.Title : Title(request.Title, errors);
            var fields = new Dictionary<string, string>(item.Fields);
            foreach (var (name, value) in request.Fields ?? [])
            {
                // The name is not repeated in the answer, because it is whatever the client sent.
                if (!Enum.TryParse<CraField>(name, out var field) || field.ToString() != name || !CraReport.IsTyped(field) || !CraReport.Applies(field, item.Kind))
                {
                    errors["fields"] = ["One of these fields cannot be typed for this case."];
                    continue;
                }
                var text = CraInput.Clean(value);
                if (text?.Length > CraReport.MaxLength(field)) errors[name] = [$"The reporting platform takes at most {CraReport.MaxLength(field)} characters."];
                if (text is null) fields.Remove(name);
                else fields[name] = text;
                change.Set(name, item.Fields.GetValueOrDefault(name), text);
            }
            if (errors.Count > 0) return Results.ValidationProblem(errors);

            change.Set("Title", item.Title, title);
            (item.Title, item.Fields) = (title!, fields);
            change.Record("DetailsChanged", null, new { item.Number });
            return null;
        });

    private static Task<IResult> RecordMeasureAsync(Guid id, RecordCraMeasureRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            var errors = new Dictionary<string, string[]>();
            if (item.Kind != CraCaseKind.ExploitedVulnerability) errors["measureAvailableAt"] = ["The final report of an incident does not depend on a fix."];
            var time = Past(request.MeasureAvailableAt, "measureAvailableAt", errors);
            if (item.MeasureAvailableAt is not null && time != item.MeasureAvailableAt) NeedReason(request.ChangeReason, errors);
            if (errors.Count > 0) return Results.ValidationProblem(errors);
            if (DoneAt(item, CraStep.FinalReport) is { } final && (time is null || time > final)) return Conflict("The deadline of the final report counts from this time", "Correct the final report first.");

            var previous = item.MeasureAvailableAt;
            change.Set("MeasureAvailableAt", previous, time);
            item.MeasureAvailableAt = time;
            change.Record("MeasureRecorded", request.ChangeReason, new { item.Number, item.MeasureAvailableAt, previousMeasureAvailableAt = previous });
            return null;
        });

    private static Task<IResult> RecordStepAsync(Guid id, CraStep step, RecordCraStepRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            var errors = new Dictionary<string, string[]>();
            if (!Enum.IsDefined(step) || !CraClock.Applies(step, item.Kind)) errors["step"] = ["This case does not have this step."];
            var recorded = item.Steps.FirstOrDefault(s => s.Step == step);
            var doneAt = Past(request.DoneAt, "doneAt", errors);
            var (reference, notDone, text) = (CraInput.Clean(request.Reference), CraInput.Clean(request.NotDoneReason), CraInput.Clean(request.Text));
            if (reference?.Length > 200) errors["reference"] = ["Use at most 200 characters."];
            if (notDone?.Length > 2000) errors["notDoneReason"] = ["Use at most 2000 characters."];
            if (text?.Length > MaxText) errors["text"] = [$"Use at most {MaxText} characters."];
            if (doneAt is not null && notDone is not null) errors["notDoneReason"] = ["A step is either done or has a reason why not."];
            if (doneAt is null && notDone is null && (recorded is null || reference is not null || text is not null))
                errors.TryAdd("doneAt", ["Say when this was done."]);
            if (CraClock.IsReport(step))
            {
                if (notDone is not null) errors["notDoneReason"] = ["The reporting platform needs all three reports, so none can be left out."];
                if (doneAt is not null && reference is null) errors["reference"] = ["Enter the reference that the reporting platform gave."];
                if (item.Decision == CraDecision.Reportable && doneAt < item.AwareAt) errors["doneAt"] = ["This is before the company became aware."];
            }
            var basis = item.Kind == CraCaseKind.SevereIncident ? DoneAt(item, CraStep.Notification) : item.MeasureAvailableAt;
            if (step == CraStep.FinalReport && item.Decision == CraDecision.Reportable && doneAt < basis)
                errors["doneAt"] = ["This is before the time that the deadline of the final report counts from."];
            if (recorded is not null) NeedReason(request.ChangeReason, errors);
            if (errors.Count > 0) return Results.ValidationProblem(errors);

            if (item.Decision is not (CraDecision.Reportable or CraDecision.Voluntary)) return Conflict("Decide first that this case is reported");
            if (item.Decision == CraDecision.Reportable && step == CraStep.FinalReport && doneAt is not null)
            {
                if (item.Kind == CraCaseKind.ExploitedVulnerability && item.MeasureAvailableAt is null)
                    return Conflict("Record first when a fix or mitigation was available", "The deadline of the final report counts from then.");
                if (item.Kind == CraCaseKind.SevereIncident && DoneAt(item, CraStep.Notification) is null)
                    return Conflict("Record the 72-hour notification first", "The deadline of the final report counts from then.");
            }
            if (step == CraStep.Notification && item.Kind == CraCaseKind.SevereIncident && DoneAt(item, CraStep.FinalReport) is { } final && (doneAt is null || doneAt > final))
                return Conflict("The deadline of the final report counts from this time", "Correct the final report first.");

            var previous = recorded?.DoneAt;
            change.Set($"{step}.DoneAt", previous, doneAt);
            change.Set($"{step}.Reference", recorded?.Reference, reference);
            change.Set($"{step}.NotDoneReason", recorded?.NotDoneReason, notDone);
            change.Set($"{step}.Text", recorded?.Text, text);
            if (recorded is not null) item.Steps.Remove(recorded);
            if (doneAt is not null || notDone is not null)
            {
                if (recorded is null) item.Steps.Add(recorded = new CraCaseStep { CaseId = item.Id, Step = step });
                else item.Steps.Add(recorded);
                (recorded.DoneAt, recorded.Reference, recorded.NotDoneReason, recorded.Text) = (doneAt, reference, notDone, text);
            }
            change.Record("StepRecorded", request.ChangeReason, new { item.Number, step, doneAt, previousDoneAt = previous, notNeeded = notDone is not null });
            return null;
        });

    private static Task<IResult> CloseAsync(Guid id, CloseCraCaseRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            if (item.Decision is null) return Conflict("Decide first whether this case has to be reported");
            if (item.Decision == CraDecision.Reportable && CraClock.Steps(item, DateTimeOffset.UtcNow).Where(s => !s.IsFinished).Select(s => CraClock.Label(s.Step)).ToArray() is { Length: > 0 } open)
                return Conflict("Some steps are still open", $"Not recorded: {string.Join(", ", open)}.");
            (item.Status, item.ClosedAt) = (CraCaseStatus.Closed, change.At);
            change.Set("Status", nameof(CraCaseStatus.Decided), nameof(CraCaseStatus.Closed));
            change.Record("Closed", null, new { item.Number });
            return null;
        });

    private static Task<IResult> ReopenAsync(Guid id, ReopenCraCaseRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        ChangeAsync(db, id, request.Version, user, ct, (item, change) =>
        {
            var errors = new Dictionary<string, string[]>();
            NeedReason(request.Reason, errors, "reason");
            if (errors.Count > 0) return Results.ValidationProblem(errors);
            if (item.Status != CraCaseStatus.Closed) return Conflict("This case is open already");
            (item.Status, item.ClosedAt) = (CraCaseStatus.Decided, null);
            change.Set("Status", nameof(CraCaseStatus.Closed), nameof(CraCaseStatus.Decided));
            change.Record("Reopened", request.Reason, new { item.Number });
            return null;
        }, reopens: true);

    private static async Task<IResult> DraftAsync(Guid id, CraStep step, TrombaDbContext db, CancellationToken ct)
    {
        if (!Enum.IsDefined(step) || !CraClock.IsReport(step)) return Results.Problem(statusCode: 404, title: "This step has no report");
        if (await db.CraCases.AsNoTracking().Include(c => c.Product).FirstOrDefaultAsync(c => c.Id == id, ct) is not { } item) return NotFound();
        var (findings, releases) = await AffectedAsync(db, item, ct);
        var components = findings.Where(f => f.Status != FindingStatus.Resolved).Select(f => $"{f.PackageName} {f.PackageVersion}")
            .Union(releases.Where(r => r.IsCurrent).SelectMany(r => r.Packages));
        var fields = CraReport.Fields(item, step, components);
        return Results.Ok(new CraDraftResponse(step, CraReport.Source, [.. fields], CraReport.Text(fields)));
    }

    private sealed record EventDetails(string? Reason, CraChange[] Changes);

    /// <summary>Collects what a request changes, for the history of the case and the audit log.</summary>
    private sealed class CaseChange
    {
        private readonly List<CraChange> _changes = [];
        public DateTimeOffset At { get; } = DateTimeOffset.UtcNow;
        public IReadOnlyList<CraChange> Changes => _changes;
        public (string Action, string? Reason, object Audit)? Event { get; private set; }

        public void Set(string field, string? from, string? to)
        {
            if (from != to) _changes.Add(new(field, from, to));
        }

        public void Set(string field, DateTimeOffset? from, DateTimeOffset? to) => Set(field, from?.ToString("O"), to?.ToString("O"));

        /// <param name="audit">Without any text that a person typed.</param>
        public void Record(string action, string? reason, object audit) => Event = (action, CraInput.Clean(reason), audit);
    }

    /// <summary>
    /// Applies one change to the version that the person saw. Every change raises the version of the case, also one of a step, so two
    /// people never overwrite each other.
    /// </summary>
    private static async Task<IResult> ChangeAsync(TrombaDbContext db, Guid id, int version, ClaimsPrincipal user, CancellationToken ct,
        Func<CraCase, CaseChange, IResult?> apply, bool reopens = false)
    {
        if (await db.CraCases.Include(c => c.Steps).FirstOrDefaultAsync(c => c.Id == id, ct) is not { } item) return NotFound();
        if (item.Version != version) return Changed();
        if (item.Status == CraCaseStatus.Closed && !reopens) return Conflict("This case is closed", "Open it again to change it.");
        var change = new CaseChange();
        if (apply(item, change) is { } refused) return refused;
        if (change.Changes.Count > 0)
        {
            var (action, reason, audit) = change.Event!.Value;
            item.Version++;
            AddEvent(db, item, user, action, reason, change.Changes, change.At);
            AuditLogger.AddEntry(db, user, $"CraCase.{action}", nameof(CraCase), id, audit, change.At);
            if (await SaveAsync(db, ct) is { } failed) return failed;
        }
        return Results.Ok(await DetailAsync(db, id, ct));
    }

    private static void AddEvent(TrombaDbContext db, CraCase item, ClaimsPrincipal user, string action, string? reason, IEnumerable<CraChange> changes, DateTimeOffset at) =>
        db.CraCaseEvents.Add(new CraCaseEvent
        {
            Id = Guid.NewGuid(), CaseId = item.Id, At = at, By = AuditLogger.GetActor(user), Action = action,
            DetailsJson = JsonSerializer.Serialize(new EventDetails(reason, [.. changes]))
        });

    private static async Task<IResult?> SaveAsync(TrombaDbContext db, CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct);
            return null;
        }
        catch (DbUpdateConcurrencyException)
        {
            return Changed();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } violation)
        {
            return violation.ConstraintName == "IX_cra_cases_ProductId_AdvisoryId"
                ? Conflict("This product has an open case for this vulnerability already")
                : Changed();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation })
        {
            return Conflict("This product was deleted in the meantime");
        }
    }

    private static string? Title(string? text, Dictionary<string, string[]> errors)
    {
        var title = CraInput.Clean(text);
        if (title is null or { Length: > 255 }) errors["title"] = ["Enter a title of at most 255 characters."];
        return title;
    }

    private static DateTimeOffset? Past(string? text, string name, Dictionary<string, string[]> errors)
    {
        if (CraInput.Clean(text) is not { } value) return null;
        if (!CraInput.TryTime(value, out var time)) errors[name] = ["Enter a date and time with its time zone, such as 2026-12-01T10:00:00Z."];
        else if (time > DateTimeOffset.UtcNow) errors[name] = ["This time is in the future."];
        else return time;
        return null;
    }

    private static void NeedReason(string? reason, Dictionary<string, string[]> errors, string name = "changeReason")
    {
        if (CraInput.Clean(reason) is not { Length: <= 2000 }) errors[name] = ["Say why this changes, with at most 2000 characters."];
    }

    private static DateTimeOffset? DoneAt(CraCase item, CraStep step) => item.Steps.FirstOrDefault(s => s.Step == step)?.DoneAt;

    private static IResult NotFound() => Results.Problem(statusCode: 404, title: "Case not found");

    private static IResult Conflict(string title, string? detail = null) => Results.Problem(statusCode: 409, title: title, detail: detail);

    private static IResult Changed() => Conflict("Someone else changed this case", "Reload the page and make your change again.");
}
