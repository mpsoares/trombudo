using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TrombaOperator;

/// <param name="Hostname">Missing means the name of the company under the shared domain.</param>
public sealed record CreateCompanyRequest(string Name, string? Hostname, string AdminEmail);

/// <param name="AdminPassword">First password of the first Admin. Missing when an earlier attempt created it already.</param>
public sealed record CreateCompanyResponse(Operation Operation, string? AdminPassword);

/// <summary>Something that the owner can read and act on.</summary>
public sealed class ManagementException(int status, string message, Exception? inner = null) : Exception(message, inner)
{
    public int Status => status;

    public static ManagementException Conflict(string message) => new(StatusCodes.Status409Conflict, message);
}

/// <summary>Creates, suspends and resumes companies. Specification: plan/specs/tenant-admin.md, sections 4 and 7.</summary>
public sealed partial class CompanyManager(ManagementSettings settings, ICluster cluster, CompanyReader reader, ICompanyDatabases databases,
    IHistory history, IHelm helm, IHostApplicationLifetime lifetime, ILogger<CompanyManager> logger, PortalRelease portal)
{
    public const string CreatedByLabel = "app.kubernetes.io/managed-by";
    public const string CreatedBy = "tromba-operator";
    private const string Release = "tromba";
    private const string SecretName = "tromba-portal";
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    private volatile string? problem = "The tool is still starting.";

    public ManagementStatus Status => new(settings.Domain, problem);

    /// <summary>Repeated until it works. The list of companies does not need it.</summary>
    public async Task PrepareAsync(CancellationToken ct)
    {
        for (; ; await Task.Delay(TimeSpan.FromSeconds(10), ct))
        {
            try
            {
                await history.PrepareAsync(ct);
                problem = null;
                return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogWarning(ex, "The database server could not be prepared");
                problem = $"The database server cannot be used: {ex.Message}";
            }
        }
    }

    public async Task<CreateCompanyResponse> CreateAsync(CreateCompanyRequest request, CancellationToken ct)
    {
        var (name, hostname) = (request.Name, request.Hostname ?? (settings.Domain is null ? "" : $"{request.Name}.{settings.Domain}"));
        await CheckReadyAsync(ct);

        var ns = CompanyReader.Prefix + name;
        var database = ns.Replace('-', '_');
        var companies = (await reader.ListAsync(ct)).Companies;
        if (companies.FirstOrDefault(c => c.Name != name && c.Address == $"https://{hostname}") is { } other)
            throw ManagementException.Conflict($"The company {other.Name} already has the address {hostname}.");

        var existing = (await cluster.NamespacesAsync(ct)).FirstOrDefault(n => n.Metadata.Name == ns);
        if (existing is null)
        {
            await RefuseOldDatabaseAsync(database, ct);
        }
        else
        {
            if (existing.Metadata.DeletionTimestamp is not null) throw ManagementException.Conflict($"The namespace {ns} is still being removed.");
            if (existing.Metadata.Labels?.TryGetValue(CreatedByLabel, out var by) != true || by != CreatedBy)
                throw ManagementException.Conflict($"The namespace {ns} exists already, and this tool did not create it.");
            if ((await history.OfAsync(name, ct)).Any(o => o.Result == OperationResult.Succeeded)) throw AlreadyExists();
        }

        ManagementException AlreadyExists() => ManagementException.Conflict($"The company {name} exists already.");
        string? shown = null;
        var password = "";
        var operation = await StartAsync(name, ns, CompanyAction.Create, portal.Version, ct, async stop =>
        {
            if (existing is null) await cluster.CreateNamespaceAsync(ns, stop);
            await cluster.OpenAsync(ns, stop);
            // Somebody may have finished it by hand.
            if (IsInstalled(await cluster.RevisionsAsync(ns, Release, stop))) throw AlreadyExists();
            // The passwords are saved before the database user exists, so that a repeated request knows them.
            if (await cluster.SecretAsync(ns, SecretName, stop) is { } secret)
            {
                password = Encoding.UTF8.GetString(secret["database-password"]);
            }
            else
            {
                await RefuseOldDatabaseAsync(database, stop);
                password = RandomNumberGenerator.GetString(PasswordAlphabet, 32);
                shown = RandomNumberGenerator.GetString(PasswordAlphabet, 20);
                await cluster.CreateSecretAsync(ns, SecretName, new Dictionary<string, string>
                {
                    ["database-password"] = password,
                    ["bootstrap-admin-password"] = shown,
                }, stop);
            }
            await ClearInterruptedAsync(ns, Release, stop);
        }, async (id, stop) =>
        {
            await databases.EnsureAsync(database, password, stop);
            await helm.ApplyAsync(ns, Release, portal.Chart, ValuesOf(hostname, request.AdminEmail, database), id, wait: true, stop);
        });
        return new(operation, shown);
    }

    public Task<Operation> SuspendAsync(string name, CancellationToken ct) => SwitchAsync(name, suspend: true, ct);

    public Task<Operation> ResumeAsync(string name, CancellationToken ct) => SwitchAsync(name, suspend: false, ct);

    private async Task<Operation> SwitchAsync(string name, bool suspend, CancellationToken ct)
    {
        await CheckReadyAsync(ct);
        var action = suspend ? CompanyAction.Suspend : CompanyAction.Resume;
        var company = (await reader.ListAsync(ct)).Companies.FirstOrDefault(c => c.Name == name)
            ?? throw new ManagementException(StatusCodes.Status404NotFound, $"There is no company {name}.");
        switch (company.State)
        {
            case CompanyState.NoAccess:
                throw ManagementException.Conflict($"The company {name} was installed with operatorAccess switched off, or is not installed.");
            case CompanyState.Removing or CompanyState.Unreachable or CompanyState.Incomplete:
                throw ManagementException.Conflict($"The company {name} is not in a state that can be changed.");
        }
        // After an attempt that did not finish, the same action has to be possible again.
        if (company.State == CompanyState.Suspended == suspend
            && (await history.OfAsync(name, ct)).FirstOrDefault() is not { Result: OperationResult.Failed or OperationResult.Interrupted } last)
            throw ManagementException.Conflict($"The company {name} is {(suspend ? "already" : "not")} suspended.");

        var ns = company.Namespace;
        var backend = (await cluster.ReadAsync(ns, ct)).Deployments.First(d => d.Metadata.Name == "backend");
        if (backend.Metadata.Labels?.TryGetValue(CompanyReader.ReleaseLabel, out var release) != true || release is null)
            throw ManagementException.Conflict($"The company {name} was not installed with Helm.");

        return await StartAsync(name, ns, action, company.Version, ct, async stop =>
        {
            await cluster.OpenAsync(ns, stop);
            var revisions = await cluster.RevisionsAsync(ns, release, stop);
            if (!IsInstalled(revisions)) throw ManagementException.Conflict($"The installation of {name} is not finished yet.");
            // The company can still be visible, for example after an operation that was interrupted.
            if (new StoredRelease(revisions[^1].Data).Values["operatorAccess"]?.GetValue<bool>() == false)
                throw ManagementException.Conflict($"The company {name} was installed with operatorAccess switched off.");
            await ClearInterruptedAsync(ns, release, stop);
        }, async (id, stop) =>
        {
            // With its own chart and values, because this tool may be newer than the company.
            var stored = new StoredRelease((await cluster.RevisionsAsync(ns, release, stop))[^1].Data);
            stored.Values["suspended"] = suspend;
            var chart = Directory.CreateTempSubdirectory("chart-");
            try
            {
                stored.WriteChart(chart.FullName);
                await helm.ApplyAsync(ns, release, chart.FullName, stored.Values, id, wait: !suspend, stop);
            }
            finally
            {
                chart.Delete(recursive: true);
            }
            if (suspend) await WaitUntilStoppedAsync(ns, stop);
        });
    }

    private async Task CheckReadyAsync(CancellationToken ct)
    {
        if (problem is { } reason) throw new ManagementException(StatusCodes.Status503ServiceUnavailable, reason);
        if (!await cluster.IsConfinedAsync(ct))
            throw new ManagementException(StatusCodes.Status503ServiceUnavailable,
                "The cluster does not keep this tool inside the companies: the ValidatingAdmissionPolicy tromba-operator is missing. Install the tool again.");
    }

    // A database without its company belongs to a removed one. A new company of that name must not get its data.
    private async Task RefuseOldDatabaseAsync(string database, CancellationToken ct)
    {
        if (await databases.ExistsAsync(database, ct))
            throw ManagementException.Conflict($"The database or database user {database} exists already, without its company. Remove it first, or choose another name.");
    }

    /// <summary>Whether it ever ran. After that, creating it again could lose what was changed since.</summary>
    private static bool IsInstalled(IEnumerable<ReleaseRevision> revisions) => revisions.Any(r => r.Status is "deployed" or "superseded");

    /// <summary>A stopped Helm leaves a state that blocks every later change. It is cleared only when this tool left it.</summary>
    private async Task ClearInterruptedAsync(string ns, string release, CancellationToken ct)
    {
        var revisions = await cluster.RevisionsAsync(ns, release, ct);
        if (revisions.Count == 0 || !revisions[^1].IsPending) return;
        // A later change by hand inherits the label, but then the revision before has it too.
        var latest = revisions[^1];
        if (latest.OperationId is null || revisions.SkipLast(1).Any(r => r.OperationId == latest.OperationId))
            throw ManagementException.Conflict("Somebody else is changing this company with Helm, or was interrupted while doing so.");
        await cluster.DeleteSecretAsync(ns, latest.SecretName, ct);
    }

    private async Task WaitUntilStoppedAsync(string ns, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 60; attempt++)
        {
            if (!(await cluster.ReadAsync(ns, ct)).Pods.Any(p => CompanyReader.Component(p) == "backend")) return;
            await Task.Delay(TimeSpan.FromSeconds(2), ct);
        }
        throw new TimeoutException("The API did not stop within two minutes.");
    }

    /// <summary>Runs the first part now, so that the caller sees its errors, and the long part in the background.</summary>
    private async Task<Operation> StartAsync(string company, string ns, CompanyAction action, string? version, CancellationToken ct,
        Func<CancellationToken, Task> begin, Func<long, CancellationToken, Task> finish)
    {
        Operation operation;
        try
        {
            operation = await history.StartAsync(company, action, version, ct);
        }
        catch (OperationRunningException ex)
        {
            throw ManagementException.Conflict(ex.Message);
        }
        // From here on, a closed browser must not stop it halfway.
        var stop = lifetime.ApplicationStopping;
        try
        {
            await begin(stop);
        }
        catch (Exception ex) when (!stop.IsCancellationRequested)
        {
            await EndAsync(operation, ns, ex, stop);
            throw;
        }
        _ = Task.Run(async () =>
        {
            Exception? error = null;
            try
            {
                await finish(operation.Id, stop);
            }
            catch (Exception ex)
            {
                error = ex;
            }
            // When the tool stops, the operation stays open, and the next start marks it as interrupted.
            if (!stop.IsCancellationRequested) await EndAsync(operation, ns, error, stop);
        }, CancellationToken.None);
        return operation;
    }

    private async Task EndAsync(Operation operation, string ns, Exception? error, CancellationToken stop)
    {
        try
        {
            // Between two operations the tool cannot read the passwords of a company. Before the end is saved, no other operation can need this.
            await cluster.CloseAsync(ns, stop);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "The access to {Namespace} could not be given back", ns);
        }
        if (error is null) logger.LogInformation("{Action} {Company} succeeded", operation.Action, operation.Company);
        else logger.LogWarning(error, "{Action} {Company} failed", operation.Action, operation.Company);
        var text = error?.Message is { Length: > 2000 } message ? message[..2000] : error?.Message;
        // An operation that is never ended would block the company, so this has to outlast a restart of the database.
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await history.EndAsync(operation.Id, text, stop);
                return;
            }
            catch (Exception ex) when (!stop.IsCancellationRequested)
            {
                logger.LogWarning(ex, "The end of operation {Id} could not be saved", operation.Id);
                await Task.Delay(TimeSpan.FromSeconds(5), stop).ContinueWith(_ => { }, CancellationToken.None);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private JsonObject ValuesOf(string hostname, string adminEmail, string database)
    {
        var values = (JsonObject)settings.CompanyValues.DeepClone();
        values["hostname"] = hostname;
        values["secretName"] = SecretName;
        values["bootstrapAdminEmail"] = adminEmail;
        values["operatorAccess"] = true;
        values["suspended"] = false;
        Part("image")["tag"] = portal.Version;
        Part("postgresql")["enabled"] = false;
        Part("maintenance")["enabled"] = false;
        values["database"] = new JsonObject
        {
            ["host"] = settings.Host, ["port"] = settings.Port, ["name"] = database, ["user"] = database, ["sslMode"] = settings.SslMode,
        };
        return values;

        JsonObject Part(string name)
        {
            if (values[name] is not JsonObject) values[name] = new JsonObject();
            return (JsonObject)values[name]!;
        }
    }

    /// <summary>The errors by field, or null.</summary>
    public Dictionary<string, string[]>? Validate(CreateCompanyRequest request)
    {
        var errors = new Dictionary<string, string[]>();
        if (!NamePattern().IsMatch(request.Name ?? ""))
            errors["name"] = ["Use 2 to 30 small letters, digits and hyphens. Start with a letter, and do not end with a hyphen."];
        if (request.Hostname is null && settings.Domain is null) errors["hostname"] = ["An address is required, because the tool has no shared domain."];
        else if (request.Hostname is { } hostname && (hostname.Length > 253 || !HostnamePattern().IsMatch(hostname)))
            errors["hostname"] = ["Only the name, for example acme.portal.example, without https://, a port or a path."];
        if (request.AdminEmail is not { Length: <= 254 } email || !EmailPattern().IsMatch(email)) errors["adminEmail"] = ["This is not an email address."];
        return errors.Count == 0 ? null : errors;
    }

    // \z and not $, which also allows a line break at the end.
    [GeneratedRegex(@"^[a-z][a-z0-9-]{0,28}[a-z0-9]\z")]
    private static partial Regex NamePattern();

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z", RegexOptions.NonBacktracking)]
    private static partial Regex HostnamePattern();

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\z")]
    private static partial Regex EmailPattern();
}

/// <summary>The portal that this version of the tool installs.</summary>
public sealed record PortalRelease(string Version, string Chart);

public sealed class ManagementStart(CompanyManager manager) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => manager.PrepareAsync(stoppingToken);
}
