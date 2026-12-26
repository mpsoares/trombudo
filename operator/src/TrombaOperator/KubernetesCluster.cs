using System.Net;
using k8s;
using k8s.Autorest;
using k8s.Models;

namespace TrombaOperator;

public sealed class KubernetesCluster(IKubernetes client) : ICluster
{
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
}
