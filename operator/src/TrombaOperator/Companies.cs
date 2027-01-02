using System.Text.Json.Serialization;
using k8s.Models;

namespace TrombaOperator;

[JsonConverter(typeof(JsonStringEnumConverter<CompanyState>))]
public enum CompanyState { Running, NotReady, Suspended, Incomplete, Removing, NoAccess, Unreachable }

[JsonConverter(typeof(JsonStringEnumConverter<VersionStatus>))]
public enum VersionStatus { Current, Behind, Ahead, Unknown }

/// <param name="Version">Image tag of the API.</param>
/// <param name="Maintenance">The pod for backup and restore is switched on.</param>
/// <param name="Problems">What keeps pods from working, in words.</param>
/// <param name="LastOperation">What the tool did last with this company.</param>
public sealed record Company(string Name, string Namespace, DateTimeOffset? CreatedAt, CompanyState State, string? Address,
    string? Version, VersionStatus VersionStatus, bool Maintenance, IReadOnlyList<string> Problems, Operation? LastOperation = null,
    PolicyStatus? Policy = null);

/// <param name="Domain">A new company gets an address under it, unless another one is given.</param>
/// <param name="Problem">Why the tool cannot change companies at the moment.</param>
public sealed record ManagementStatus(string? Domain, string? Problem);

/// <param name="CanCompareVersions">False when the tool itself is not a release, for example with the tag latest.</param>
/// <param name="RemovedWithBackups">Names of removed companies that still have backups.</param>
/// <param name="Management">Missing when the tool was installed to show companies only.</param>
public sealed record CompaniesResponse(string PortalVersion, bool CanCompareVersions, IReadOnlyList<Company> Companies,
    ManagementStatus? Management = null, IReadOnlyList<string>? RemovedWithBackups = null);

public sealed record CompanyObjects(IList<V1Deployment> Deployments, IList<V1Pod> Pods, IList<V1Ingress> Ingresses);

public interface ICluster
{
    Task<IReadOnlyList<V1Namespace>> NamespacesAsync(CancellationToken ct);

    /// <exception cref="UnauthorizedAccessException">The company does not let the operator look into its namespace.</exception>
    Task<CompanyObjects> ReadAsync(string companyNamespace, CancellationToken ct);

    /// <summary>The cluster itself refuses changes outside the companies.</summary>
    Task<bool> IsConfinedAsync(CancellationToken ct);

    Task CreateNamespaceAsync(string companyNamespace, CancellationToken ct);

    /// <summary>Lets the operator into the namespace of a company, and waits until that is in force.</summary>
    Task OpenAsync(string companyNamespace, CancellationToken ct);

    /// <summary>Gives that access back. What the chart of the company allows stays.</summary>
    Task CloseAsync(string companyNamespace, CancellationToken ct);

    Task<IDictionary<string, byte[]>?> SecretAsync(string companyNamespace, string name, CancellationToken ct);

    Task CreateSecretAsync(string companyNamespace, string name, IDictionary<string, string> values, CancellationToken ct);

    Task DeleteSecretAsync(string companyNamespace, string name, CancellationToken ct);

    Task DeleteNamespaceAsync(string companyNamespace, CancellationToken ct);

    /// <summary>Runs a command in a pod, and writes what it prints to the stream.</summary>
    /// <exception cref="ManagementException">With the errors that it printed.</exception>
    Task ExecAsync(string companyNamespace, string pod, string container, IEnumerable<string> command, Stream output, CancellationToken ct);

    /// <summary>Oldest first.</summary>
    Task<IReadOnlyList<ReleaseRevision>> RevisionsAsync(string companyNamespace, string release, CancellationToken ct);
}

public sealed class CompanyReader(ICluster cluster, TimeProvider clock, ILogger<CompanyReader> logger, string portalVersion)
{
    public const string Prefix = "company-";
    public const string ReleaseLabel = "app.kubernetes.io/instance";
    private const string ComponentLabel = "app.kubernetes.io/component";
    private static readonly TimeSpan CompanyTimeout = TimeSpan.FromSeconds(5);

    public async Task<CompaniesResponse> ListAsync(CancellationToken ct)
    {
        var namespaces = (await cluster.NamespacesAsync(ct)).Where(n => n.Metadata.Name.StartsWith(Prefix, StringComparison.Ordinal));
        var companies = await Task.WhenAll(namespaces.Select(n => ReadAsync(n, ct)));
        return new(portalVersion, TryRelease(portalVersion, out _), companies.OrderBy(c => c.Name, StringComparer.Ordinal).ToList());
    }

    /// <summary>One company that cannot be read must not hide the others.</summary>
    internal async Task<Company> ReadAsync(V1Namespace ns, CancellationToken ct)
    {
        var company = new Company(ns.Metadata.Name[Prefix.Length..], ns.Metadata.Name,
            ns.Metadata.CreationTimestamp, CompanyState.Removing, null, null, VersionStatus.Unknown, false, []);
        if (ns.Metadata.DeletionTimestamp is not null) return company;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(CompanyTimeout);
        try
        {
            return Describe(company, await cluster.ReadAsync(ns.Metadata.Name, timeout.Token).WaitAsync(timeout.Token));
        }
        catch (UnauthorizedAccessException)
        {
            return company with { State = CompanyState.NoAccess };
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Company {Company} could not be read", company.Name);
            return company with { State = CompanyState.Unreachable };
        }
    }

    private Company Describe(Company company, CompanyObjects objects)
    {
        var backend = objects.Deployments.FirstOrDefault(d => d.Metadata.Name == "backend");
        var web = objects.Deployments.FirstOrDefault(d => d.Metadata.Name == "web");
        if (backend is null || web is null) return company with { State = CompanyState.Incomplete };

        var version = Tag(backend.Spec.Template.Spec.Containers[0].Image);
        var host = objects.Ingresses.SelectMany(i => i.Spec.Rules ?? []).Select(r => r.Host).FirstOrDefault(h => !string.IsNullOrEmpty(h));
        return company with
        {
            State = backend.Spec.Replicas == 0 ? CompanyState.Suspended
                : IsReady(backend) && IsReady(web) ? CompanyState.Running : CompanyState.NotReady,
            Address = host is null ? null : $"https://{host}",
            Version = version,
            Policy = TenantPolicy.Describe(backend.Spec.Template.Metadata?.Annotations, company.Name,
                backend.Spec.Replicas != 0 && IsReady(backend)),
            VersionStatus = Compare(version, portalVersion),
            // One that is stopping was switched off already.
            Maintenance = objects.Pods.Any(p => Component(p) == "maintenance" && p.Metadata.DeletionTimestamp is null),
            Problems = objects.Deployments.SelectMany(ProblemsOf).Concat(objects.Pods.SelectMany(ProblemsOf)).Distinct().ToList(),
        };
    }

    // An update that is not rolled out yet still counts the pods of the old version as ready.
    private static bool IsReady(V1Deployment d) =>
        d.Status is { } status && status.ObservedGeneration >= (d.Metadata.Generation ?? 0)
        && (status.UpdatedReplicas ?? 0) >= (d.Spec.Replicas ?? 1) && (status.ReadyReplicas ?? 0) >= (d.Spec.Replicas ?? 1);

    // Pods that the cluster refuses, for example because of the restricted label or a quota, never exist.
    private static IEnumerable<string> ProblemsOf(V1Deployment deployment) =>
        (deployment.Status?.Conditions ?? []).Where(c => c is { Type: "ReplicaFailure", Status: "True" })
            .Select(c => $"{deployment.Metadata.Name}: {c.Message ?? c.Reason}");

    private IEnumerable<string> ProblemsOf(V1Pod pod)
    {
        var name = Component(pod) ?? pod.Metadata.Name;
        var unscheduled = pod.Status?.Conditions?.FirstOrDefault(c => c is { Type: "PodScheduled", Status: "False" });
        if (unscheduled is not null) yield return $"{name}: no node can run it ({unscheduled.Message ?? unscheduled.Reason})";

        if ((pod.Status?.ContainerStatuses ?? []).Any(c => c is { Ready: false, State.Running: not null }))
            yield return $"{name}: running, but not ready";

        foreach (var container in (pod.Status?.InitContainerStatuses ?? []).Concat(pod.Status?.ContainerStatuses ?? []))
        {
            if (container.State?.Waiting?.Reason is { } reason && reason is not ("ContainerCreating" or "PodInitializing"))
                yield return $"{name}: {reason}";
            if (container.LastState?.Terminated is { } ended && ended.FinishedAt > clock.GetUtcNow().UtcDateTime.AddDays(-1))
                yield return $"{name}: restarted {container.RestartCount} times, last because of {ended.Reason ?? "an unknown reason"}";
        }
    }

    public static string? Component(V1Pod pod) => pod.Metadata.Labels?.TryGetValue(ComponentLabel, out var value) == true ? value : null;

    private static string? Tag(string image)
    {
        var name = image.Split('@')[0];
        var colon = name.LastIndexOf(':');
        // A colon before the last slash belongs to the port of the registry.
        return colon > name.LastIndexOf('/') ? name[(colon + 1)..] : null;
    }

    private static VersionStatus Compare(string? company, string tool)
    {
        if (!TryRelease(company, out var installed) || !TryRelease(tool, out var current)) return VersionStatus.Unknown;
        return installed.CompareTo(current) switch { < 0 => VersionStatus.Behind, 0 => VersionStatus.Current, _ => VersionStatus.Ahead };
    }

    /// <summary>Only a full release such as 1.4.0 can be compared, not a tag such as dev or 1.4.</summary>
    private static bool TryRelease(string? tag, out Version version) =>
        System.Version.TryParse(tag, out version!) && version is { Build: >= 0, Revision: -1 };
}
