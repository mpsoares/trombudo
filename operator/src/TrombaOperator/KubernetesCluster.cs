using System.Net;
using System.Text.Json;
using k8s;
using k8s.Autorest;
using k8s.Models;

namespace TrombaOperator;

public sealed class KubernetesCluster(IKubernetes client) : ICluster
{
    private const string CompanyRole = "tromba-company";

    public async Task<IReadOnlyList<V1Namespace>> NamespacesAsync(CancellationToken ct) =>
        [.. (await client.CoreV1.ListNamespaceAsync(cancellationToken: ct)).Items];

    public async Task<CompanyObjects> ReadAsync(string companyNamespace, CancellationToken ct)
    {
        try
        {
            var deployments = client.AppsV1.ListNamespacedDeploymentAsync(companyNamespace, cancellationToken: ct);
            var pods = client.CoreV1.ListNamespacedPodAsync(companyNamespace, cancellationToken: ct);
            var ingresses = client.NetworkingV1.ListNamespacedIngressAsync(companyNamespace, cancellationToken: ct);
            await Task.WhenAll(deployments, pods, ingresses);
            return new((await deployments).Items, (await pods).Items, (await ingresses).Items);
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.Forbidden)
        {
            throw new UnauthorizedAccessException($"No access to {companyNamespace}.", ex);
        }
    }

    public async Task<bool> IsConfinedAsync(CancellationToken ct)
    {
        try
        {
            // Never created. The admission policy of the chart has to refuse it, because the name is not one of a company.
            await client.CoreV1.CreateNamespaceAsync(Restricted("tromba-operator-probe"), dryRun: "All", cancellationToken: ct);
            return false;
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.UnprocessableEntity)
        {
            return true;
        }
    }

    public Task CreateNamespaceAsync(string companyNamespace, CancellationToken ct) => Explain(async () =>
    {
        var body = Restricted(companyNamespace);
        body.Metadata.Labels[CompanyManager.CreatedByLabel] = CompanyManager.CreatedBy;
        await client.CoreV1.CreateNamespaceAsync(body, cancellationToken: ct);
    });

    public Task OpenAsync(string companyNamespace, CancellationToken ct) => Explain(async () =>
    {
        try
        {
            await client.RbacAuthorizationV1.CreateNamespacedRoleBindingAsync(new()
            {
                Metadata = new() { Name = CompanyRole },
                RoleRef = new() { ApiGroup = "rbac.authorization.k8s.io", Kind = "ClusterRole", Name = CompanyRole },
                Subjects = [new() { Kind = "ServiceAccount", Name = "tromba-operator", NamespaceProperty = "tromba-operator" }],
            }, companyNamespace, cancellationToken: ct);
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.Conflict)
        {
            // It is there from an operation that was interrupted.
        }
        // The API server takes a moment to follow a new binding.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await client.CoreV1.ListNamespacedSecretAsync(companyNamespace, limit: 1, cancellationToken: ct);
                return;
            }
            catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.Forbidden && attempt < 30)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
            }
        }
    });

    public Task CloseAsync(string companyNamespace, CancellationToken ct) => Explain(() =>
        client.RbacAuthorizationV1.DeleteNamespacedRoleBindingAsync(CompanyRole, companyNamespace, cancellationToken: ct));

    public async Task<IDictionary<string, byte[]>?> SecretAsync(string companyNamespace, string name, CancellationToken ct)
    {
        try
        {
            return (await client.CoreV1.ReadNamespacedSecretAsync(name, companyNamespace, cancellationToken: ct)).Data;
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    public Task CreateSecretAsync(string companyNamespace, string name, IDictionary<string, string> values, CancellationToken ct) => Explain(() =>
        client.CoreV1.CreateNamespacedSecretAsync(new() { Metadata = new() { Name = name }, StringData = values }, companyNamespace, cancellationToken: ct));

    public Task DeleteSecretAsync(string companyNamespace, string name, CancellationToken ct) => Explain(() =>
        client.CoreV1.DeleteNamespacedSecretAsync(name, companyNamespace, cancellationToken: ct));

    public async Task<IReadOnlyList<ReleaseRevision>> RevisionsAsync(string companyNamespace, string release, CancellationToken ct)
    {
        var secrets = await client.CoreV1.ListNamespacedSecretAsync(companyNamespace, labelSelector: $"owner=helm,name={release}", cancellationToken: ct);
        return [.. secrets.Items.Select(s => new ReleaseRevision(s.Metadata.Name, int.Parse(s.Metadata.Labels["version"]), s.Metadata.Labels["status"],
            s.Metadata.Labels.TryGetValue(HelmCli.OperationLabel, out var id) ? id : null, s.Data["release"])).OrderBy(r => r.Revision)];
    }

    // The label keeps every pod of a company from taking over its node.
    private static V1Namespace Restricted(string name) => new()
    {
        Metadata = new() { Name = name, Labels = new Dictionary<string, string> { ["pod-security.kubernetes.io/enforce"] = "restricted" } },
    };

    /// <summary>The reason of a refusal is in the body of the answer, not in the message of the exception.</summary>
    private static async Task Explain(Func<Task> change)
    {
        try
        {
            await change();
        }
        catch (HttpOperationException ex)
        {
            string? reason = null;
            try { reason = JsonSerializer.Deserialize<JsonElement>(ex.Response.Content).GetProperty("message").GetString(); }
            catch (Exception parse) when (parse is JsonException or KeyNotFoundException or InvalidOperationException or ArgumentNullException) { }
            throw new ManagementException(StatusCodes.Status502BadGateway, $"The cluster refused it: {reason ?? ex.Message}", ex);
        }
    }
}
