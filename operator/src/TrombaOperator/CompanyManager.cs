using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TrombaOperator;

/// <param name="Hostname">Missing means the name of the company under the shared domain.</param>
public sealed record CreateCompanyRequest(string Name, string? Hostname, string AdminEmail, VerifiedRegions? Regions = null);

/// <param name="AdminPassword">First password of the first Admin. Missing when an earlier attempt created it already.</param>
public sealed record CreateCompanyResponse(Operation Operation, string? AdminPassword);

/// <param name="Name">The name again, typed by the owner.</param>
/// <param name="SkipBackup">Delete the company without a last backup.</param>
public sealed record RemoveCompanyRequest(string Name, bool SkipBackup);

/// <summary>Something that the owner can read and act on.</summary>
public sealed class ManagementException(int status, string message, Exception? inner = null) : Exception(message, inner)
{
    public int Status => status;

    public static ManagementException Conflict(string message) => new(StatusCodes.Status409Conflict, message);
}

/// <summary>Creates, changes and removes companies. Specification: plan/specs/tenant-admin.md, sections 4 and 7.</summary>
public sealed partial class CompanyManager(ManagementSettings settings, ICluster cluster, CompanyReader reader, ICompanyDatabases databases,
    IHistory history, IHelm helm, BackupStore backups, IHostApplicationLifetime lifetime, ILogger<CompanyManager> logger, PortalRelease portal,
    FleetBudget? fleet = null, RegionalSettings? regional = null)
{
    public const string CreatedByLabel = "app.kubernetes.io/managed-by";
    public const string CreatedBy = "tromba-operator";
    private const string Release = "tromba";
    private const string MaintenancePod = "maintenance-0";
    private const string MaintenanceContainer = "maintenance";
    // Prints an empty line every second, because networks cut off a connection that is silent for some minutes.
    private const string BackupScript = "sh /scripts/backup.sh > /backup/checksum & while kill -0 $! 2>/dev/null; do echo; sleep 1; done; wait $! && cat /backup/checksum && wc -c < /backup/backup.tar";
    private const int PartInMegabytes = 16;
    private const string SecretName = "tromba-portal";
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    private volatile string? problem = "The tool is still starting.";

    public ManagementStatus Status => new(settings.Domain, problem);

    /// <summary>Repeated until it works. The list of companies does not need it.</summary>
    public async Task PrepareAsync(CancellationToken ct)
    {
        try
        {
            backups.DeleteUnfinished();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unfinished backups could not be deleted");
        }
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
        regional?.Require(request.Regions);
        if (regional == null && request.Regions != null)
            throw ManagementException.Conflict("Regional placement is disabled.");
        if (regional != null && settings.CompanyValues["installationPolicy"] != null)
            throw ManagementException.Conflict("Remove the shared installation policy before regional creation.");
        await CheckReadyAsync(ct);

        var ns = CompanyReader.Prefix + name;
        var database = ns.Replace('-', '_');
        var companies = (await reader.ListAsync(ct)).Companies;
        if (companies.FirstOrDefault(c => c.Name != name && c.Address == $"https://{hostname}") is { } other)
            throw ManagementException.Conflict($"The company {other.Name} already has the address {hostname}.");

        var existing = (await cluster.NamespacesAsync(ct)).FirstOrDefault(n => n.Metadata.Name == ns);
        if (existing is null)
        {
            // Both would share a folder, and the new company could be restored from the data of the old one.
            if (backups.ListOf(name).Count > 0)
                throw ManagementException.Conflict($"There are backups of a removed company {name}. Delete them first, or choose another name.");
            await RefuseOldDatabaseAsync(database, ct);
        }
        else
        {
            if (existing.Metadata.DeletionTimestamp is not null) throw ManagementException.Conflict($"The namespace {ns} is still being removed.");
            if (existing.Metadata.Labels?.TryGetValue(CreatedByLabel, out var by) != true || by != CreatedBy)
                throw ManagementException.Conflict($"The namespace {ns} exists already, and this tool did not create it.");
            // A removed company of the same name does not count.
            if ((await history.OfAsync(name, ct)).TakeWhile(o => o is not { Action: CompanyAction.Remove, Result: OperationResult.Succeeded }).Any(o => o.Result == OperationResult.Succeeded))
                throw AlreadyExists();
        }

        ManagementException AlreadyExists() => ManagementException.Conflict($"The company {name} exists already.");
        string? shown = null;
        var password = "";
        var operation = await StartAsync(name, ns, CompanyAction.Create, portal.Version, ct, async (_, stop) =>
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
            var values = ValuesOf(hostname, request.AdminEmail, database);
            if (regional != null)
                values["installationPolicy"] = JsonSerializer.SerializeToNode(
                    new TenantPolicy(1, name, 1, name, regional.InitialPlan, Regions: request.Regions), JsonSerializerOptions.Web);
            await helm.ApplyAsync(ns, Release, portal.Chart, values, id, wait: true, stop);
        });
        return new(operation, shown);
    }

    public Task<Operation> PublishPolicyAsync(string name, TenantPolicy next, CancellationToken ct,
        string? expectedUid = null) =>
        ChangeAsync(name, CompanyAction.Policy, (company, _) =>
        {
            regional?.Require(next.Regions);
            if (!next.ValidFor(name) || company.Policy == null || company.State == CompanyState.Suspended)
                throw ManagementException.Conflict("The installation does not support this policy.");
            next.CheckNext(company.Policy.Desired);
            if (next.SameAs(company.Policy.Desired) && company.Policy.AppliedRevision == next.Revision)
                throw ManagementException.Conflict("This revision is already applied.");
        }, async (installed, stop) =>
        {
            installed.Stored.Values["installationPolicy"] = JsonSerializer.SerializeToNode(next, JsonSerializerOptions.Web);
            await ApplyAsync(installed, wait: true, stop);
        }, ct, async (installed, stop) =>
        {
            if (!installed.Stored.SupportsPolicy) throw ManagementException.Conflict("Upgrade the portal chart first.");
            if (next.Limits != null && !installed.Stored.SupportsQuotaPolicy)
                throw ManagementException.Conflict("Upgrade the portal chart before publishing quotas.");
            next.CheckNext(installed.Stored.Values["installationPolicy"]?.Deserialize<TenantPolicy>(JsonSerializerOptions.Web));
            if (expectedUid != null || next.Budget is { Paused: false })
            {
                var ns = (await cluster.NamespacesAsync(stop)).SingleOrDefault(n => n.Metadata.Name == installed.Namespace);
                if (string.IsNullOrEmpty(ns?.Metadata.Uid) || ns.Metadata.DeletionTimestamp != null ||
                    expectedUid != null && ns.Metadata.Uid != expectedUid)
                    throw ManagementException.Conflict("Cannot identify the installation.");
                if (next.Budget is { Paused: false })
                    (fleet ?? throw ManagementException.Conflict("Fleet accounting unavailable.")).Reserve(next, ns.Metadata.Uid);
            }
        });

    public Task<Operation> SuspendAsync(string name, CancellationToken ct) => SwitchAsync(name, suspend: true, ct);

    public Task<Operation> ResumeAsync(string name, CancellationToken ct) => SwitchAsync(name, suspend: false, ct);

    private Task<Operation> SwitchAsync(string name, bool suspend, CancellationToken ct) => ChangeAsync(name,
        suspend ? CompanyAction.Suspend : CompanyAction.Resume, (company, last) =>
        {
            // After an attempt that did not finish, the same action has to be possible again.
            if (company.State == CompanyState.Suspended == suspend && !Unfinished(last))
                throw ManagementException.Conflict($"The company {name} is {(suspend ? "already" : "not")} suspended.");
        }, async (installed, stop) =>
        {
            installed.Stored.Values["suspended"] = suspend;
            await ApplyAsync(installed, wait: !suspend, stop);
            if (suspend) await WaitUntilGoneAsync(installed.Namespace, "backend", stop);
        }, ct);

    public Task<Operation> BackUpAsync(string name, CancellationToken ct) =>
        ChangeAsync(name, CompanyAction.Backup, (_, _) => { }, SaveBackupAsync, ct);

    public Task<Operation> UpgradeAsync(string name, CancellationToken ct) => UpgradeAsync(name, ct, null);

    internal Task<Operation> UpgradeAsync(string name, CancellationToken ct, RolloutGate? gate) =>
        ChangeAsync(name, CompanyAction.Upgrade, (company, last) =>
        {
            gate?.RequireSource(company);
            var repeated = last is { Action: CompanyAction.Upgrade } && Unfinished(last) && company.VersionStatus == VersionStatus.Current;
            if (company.VersionStatus != VersionStatus.Behind && !repeated)
                throw ManagementException.Conflict(company.VersionStatus switch
                {
                    VersionStatus.Current => $"The company {name} has the version of this tool already.",
                    VersionStatus.Ahead => $"The company {name} is newer than this tool. Upgrade the tool first.",
                    _ => $"The version of {name} or of this tool is not a full release such as 1.4.0, so they cannot be compared.",
                });
        }, async (installed, stop) =>
        {
            // In a repeated attempt the database may be migrated already. The backup from before that is the one that counts.
            if (gate != null) await gate.CheckAsync(stop);
            if (installed.Version != portal.Version) await SaveBackupAsync(installed, stop);
            if (gate != null) await gate.CheckAsync(stop);
            installed.Stored.Set("image", "tag", portal.Version);
            await helm.ApplyAsync(installed.Namespace, installed.Release, portal.Chart, installed.Stored.Values, installed.OperationId, wait: true, stop);
        }, ct, rollout: gate?.Plan.Id);

    public Task<Operation> RemoveAsync(string name, RemoveCompanyRequest request, CancellationToken ct)
    {
        if (request.Name != name) throw new ManagementException(StatusCodes.Status400BadRequest, "The typed name is not the name of the company.");
        return ChangeAsync(name, CompanyAction.Remove, (company, _) =>
        {
            if (company.State != CompanyState.Suspended) throw ManagementException.Conflict($"Suspend the company {name} first.");
        }, async (installed, stop) =>
        {
            // The namespace is deleted last. Until then the company stays in the list, and the same request continues.
            var hasData = installed.Database is null || await databases.HasDatabaseAsync(installed.Database, stop);
            if (hasData && !request.SkipBackup) await SaveBackupAsync(installed, stop);
            if (installed.Database is not null) await databases.DropAsync(installed.Database, stop);
            await cluster.DeleteNamespaceAsync(installed.Namespace, stop);
            await WaitAsync(async () => (await cluster.NamespacesAsync(stop)).All(n => n.Metadata.Name != installed.Namespace),
                TimeSpan.FromMinutes(5), "The cluster is still deleting the namespace.", stop);
        }, ct, async (installed, stop) =>
        {
            if (installed.Stored.Value("postgresql", "enabled") == "true") return;
            // Anything else could be shared with somebody.
            var expected = installed.Namespace.Replace('-', '_');
            if (installed.Database != expected || installed.Stored.Value("database", "user") != expected)
                throw ManagementException.Conflict($"The company {name} does not use the database and user {expected} on the server of this tool. Remove it by hand, as the guide describes.");
            if (await databases.OthersOfAsync(expected, stop) is { Count: > 0 } others)
                throw ManagementException.Conflict($"The database user {expected} has other databases: {string.Join(", ", others)}. Delete them first.");
        });
    }

    /// <param name="Version">The version that runs, not the one that a stopped upgrade wanted.</param>
    /// <param name="Database">Its database on the server of this tool. Null when it has one in the cluster or on another server.</param>
    private sealed record Installed(string Name, string Namespace, string Release, string? Version, StoredRelease Stored, string? Database, long OperationId);

    /// <summary>What all changes of an installed company have in common.</summary>
    /// <param name="allow">Refuses, by an exception, what the state of the company does not allow.</param>
    /// <param name="check">Refuses what can only be seen with access to the company.</param>
    private async Task<Operation> ChangeAsync(string name, CompanyAction action, Action<Company, Operation?> allow,
        Func<Installed, CancellationToken, Task> finish, CancellationToken ct, Func<Installed, CancellationToken, Task>? check = null, Guid? rollout = null)
    {
        await CheckReadyAsync(ct);
        var company = (await reader.ListAsync(ct)).Companies.FirstOrDefault(c => c.Name == name)
            ?? throw new ManagementException(StatusCodes.Status404NotFound, $"There is no company {name}.");
        switch (company.State)
        {
            case CompanyState.NoAccess:
                throw ManagementException.Conflict($"The company {name} was installed with operatorAccess switched off, or is not installed.");
            case CompanyState.Removing or CompanyState.Unreachable or CompanyState.Incomplete:
                throw ManagementException.Conflict($"The company {name} is not in a state that can be changed.");
        }
        var operations = await history.OfAsync(name, ct);
        allow(company, operations.FirstOrDefault());

        var ns = company.Namespace;
        var backend = (await cluster.ReadAsync(ns, ct)).Deployments.First(d => d.Metadata.Name == "backend");
        if (backend.Metadata.Labels?.TryGetValue(CompanyReader.ReleaseLabel, out var release) != true || release is null)
            throw ManagementException.Conflict($"The company {name} was not installed with Helm.");

        Installed? installed = null;
        return await StartAsync(name, ns, action, action == CompanyAction.Upgrade ? portal.Version : company.Version, ct, async (id, stop) =>
        {
            await cluster.OpenAsync(ns, stop);
            var revisions = await cluster.RevisionsAsync(ns, release, stop);
            if (!IsInstalled(revisions)) throw ManagementException.Conflict($"The installation of {name} is not finished yet.");
            // Its own chart and values, because this tool may be newer than the company. A stopped upgrade can have left a revision that never
            // ran, or run without finishing it: what counts is the version of the API, because that one has migrated the database.
            var stored = revisions.Reverse().Select(r => new StoredRelease(r.Data)).FirstOrDefault(r => r.Value("image", "tag") == company.Version)
                ?? throw ManagementException.Conflict($"Helm does not know the version {company.Version} that {name} runs. Correct it by hand first.");
            // The company can still be visible, for example after an operation that was interrupted.
            if (stored.Values["operatorAccess"]?.GetValue<bool>() == false)
                throw ManagementException.Conflict($"The company {name} was installed with operatorAccess switched off.");

            var ownServer = stored.Value("postgresql", "enabled") != "true" && stored.Value("database", "host") == settings.Host
                && (stored.Value("database", "port") ?? "5432") == settings.Port.ToString();
            installed = new(name, ns, release, company.Version, stored, ownServer ? stored.Value("database", "name") ?? "" : null, id);
            // Suspending stays possible, because only a suspended company can be removed.
            if (action is CompanyAction.Resume or CompanyAction.Backup or CompanyAction.Upgrade && installed.Database is { Length: > 0 } database
                && !await databases.HasDatabaseAsync(database, stop))
                throw ManagementException.Conflict($"The database {database} is gone. If the company {name} is half removed, remove it again.");
            if (check is not null) await check(installed, stop);

            SettleMaintenance(company, action, stored, revisions, operations);
            await ClearInterruptedAsync(ns, release, stop);
        }, (_, stop) => finish(installed!, stop), rollout);
    }

    private static bool Unfinished(Operation? last) => last is { Result: OperationResult.Failed or OperationResult.Interrupted };

    /// <summary>
    /// Switches off a maintenance pod that an interrupted operation left on, and leaves one alone that the owner switched on: they may be in the
    /// middle of a restore, and switching it off deletes the files in it. Which one it is, only the newest release says.
    /// </summary>
    private static void SettleMaintenance(Company company, CompanyAction action, StoredRelease stored, IReadOnlyList<ReleaseRevision> revisions,
        IReadOnlyList<Operation> operations)
    {
        var newest = new StoredRelease(revisions[^1].Data);
        if (!company.Maintenance && newest.Value("maintenance", "enabled") != "true") return;
        var by = IsOwn(revisions) ? operations.FirstOrDefault(o => revisions[^1].ToolRun!.Split('.')[0] == o.Id.ToString()) : null;
        if (by is { Action: CompanyAction.Backup or CompanyAction.Upgrade or CompanyAction.Remove }) stored.Set("maintenance", "enabled", false);
        else if (action is not (CompanyAction.Suspend or CompanyAction.Resume))
            throw ManagementException.Conflict($"The maintenance pod of {company.Name} is on. Finish the work with it, and switch it off first.");
        else stored.Set("maintenance", "enabled", true);
    }

    /// <summary>Whether this tool wrote the newest revision. A later change by hand inherits the label, but then the revision before has it too.</summary>
    private static bool IsOwn(IReadOnlyList<ReleaseRevision> revisions) =>
        revisions[^1].ToolRun is { } run && revisions.SkipLast(1).All(r => r.ToolRun != run);

    private async Task ApplyAsync(Installed installed, bool wait, CancellationToken ct)
    {
        var chart = Directory.CreateTempSubdirectory("chart-");
        try
        {
            installed.Stored.WriteChart(chart.FullName);
            await helm.ApplyAsync(installed.Namespace, installed.Release, chart.FullName, installed.Stored.Values, installed.OperationId, wait, ct);
        }
        finally
        {
            chart.Delete(recursive: true);
        }
    }

    /// <summary>Does what the operations guide describes: a pod with the scripts of the company's own version, for as long as it takes.</summary>
    private async Task SaveBackupAsync(Installed installed, CancellationToken ct)
    {
        var ns = installed.Namespace;
        installed.Stored.Set("maintenance", "enabled", true);
        try
        {
            // Not with the wait of Helm, which would also wait for an API that is not healthy.
            await ApplyAsync(installed, wait: false, ct);
            await WaitAsync(async () => (await cluster.ReadAsync(ns, ct)).Pods.Any(p => p.Metadata.Name == MaintenancePod
                && p.Metadata.DeletionTimestamp is null && p.Status?.ContainerStatuses is [{ Ready: true }]),
                TimeSpan.FromMinutes(5), "The maintenance pod did not start.", ct);

            using var printed = new MemoryStream();
            await cluster.ExecAsync(ns, MaintenancePod, MaintenanceContainer, ["sh", "-c", BackupScript], printed, ct);
            // The checksum, the name of the file, and its size.
            if (Encoding.UTF8.GetString(printed.ToArray()).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) is not [var checksum, _, var size])
                throw new InvalidOperationException("The backup script did not say what it wrote.");
            await backups.SaveAsync(installed.Name, installed.Version, async file =>
            {
                await CopyAsync(ns, long.Parse(size), file, ct);
                return checksum;
            });
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            try { await SwitchMaintenanceOffAsync(installed, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // The first error is the one that the owner has to see. The next operation switches the pod off.
                logger.LogWarning(ex, "The maintenance pod of {Company} could not be switched off", installed.Name);
            }
            throw;
        }
        await SwitchMaintenanceOffAsync(installed, ct);
    }

    /// <summary>In parts, because a cluster cuts off a connection that carries much more than this. That happens to kubectl too.</summary>
    private async Task CopyAsync(string ns, long size, Stream file, CancellationToken ct)
    {
        const int part = PartInMegabytes * 1024 * 1024;
        using var buffer = new MemoryStream(part);
        for (long done = 0; done < size; done += buffer.Length)
        {
            for (var attempt = 1; ; attempt++)
            {
                buffer.SetLength(0);
                Exception? error = null;
                try
                {
                    await cluster.ExecAsync(ns, MaintenancePod, MaintenanceContainer,
                        ["dd", "if=/backup/backup.tar", "bs=1M", $"skip={done / 1024 / 1024}", $"count={PartInMegabytes}"], buffer, ct);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    error = ex;
                }
                if (error is null && buffer.Length == Math.Min(part, size - done)) break;
                if (attempt == 5) throw error ?? new IOException("The backup could not be copied: the connection to the cluster is cut off again and again.");
                await Task.Delay(TimeSpan.FromMilliseconds(200 * attempt), ct);
            }
            buffer.Position = 0;
            await buffer.CopyToAsync(file, ct);
        }
    }

    private async Task SwitchMaintenanceOffAsync(Installed installed, CancellationToken ct)
    {
        installed.Stored.Set("maintenance", "enabled", false);
        await ApplyAsync(installed, wait: false, ct);
        await WaitUntilGoneAsync(installed.Namespace, "maintenance", ct);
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
        if (!IsOwn(revisions))
            throw ManagementException.Conflict("Somebody else is changing this company with Helm, or was interrupted while doing so.");
        await cluster.DeleteSecretAsync(ns, revisions[^1].SecretName, ct);
    }

    private Task WaitUntilGoneAsync(string ns, string component, CancellationToken ct) => WaitAsync(
        async () => !(await cluster.ReadAsync(ns, ct)).Pods.Any(p => CompanyReader.Component(p) == component),
        TimeSpan.FromMinutes(2), $"The {component} pod did not stop within two minutes.", ct);

    private static async Task WaitAsync(Func<Task<bool>> done, TimeSpan limit, string otherwise, CancellationToken ct)
    {
        for (var until = DateTime.UtcNow + limit; !await done(); await Task.Delay(TimeSpan.FromSeconds(1), ct))
            if (DateTime.UtcNow > until) throw new TimeoutException(otherwise);
    }

    /// <summary>Runs the first part now, so that the caller sees its errors, and the long part in the background.</summary>
    private async Task<Operation> StartAsync(string company, string ns, CompanyAction action, string? version, CancellationToken ct,
        Func<long, CancellationToken, Task> begin, Func<long, CancellationToken, Task> finish, Guid? rollout = null)
    {
        Operation operation;
        try
        {
            operation = await history.StartAsync(company, action, version, ct, rollout);
        }
        catch (OperationRunningException ex)
        {
            throw ManagementException.Conflict(ex.Message);
        }
        // From here on, a closed browser must not stop it halfway.
        var stop = lifetime.ApplicationStopping;
        try
        {
            await begin(operation.Id, stop);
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
            ["host"] = settings.Host,
            ["port"] = settings.Port,
            ["name"] = database,
            ["user"] = database,
            ["sslMode"] = settings.SslMode,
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
