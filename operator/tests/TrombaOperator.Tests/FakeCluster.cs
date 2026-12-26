using k8s.Models;

namespace TrombaOperator.Tests;

internal sealed class FakeCluster : ICluster
{
    private readonly Dictionary<string, (V1Namespace Namespace, Func<Task<CompanyObjects>> Read)> namespaces = [];

    public FakeCluster With(string name, CompanyObjects objects) => With(name, () => Task.FromResult(objects));

    public FakeCluster With(string name, Func<Task<CompanyObjects>> read, bool deleting = false)
    {
        var metadata = new V1ObjectMeta { Name = name, CreationTimestamp = DateTime.UtcNow, DeletionTimestamp = deleting ? DateTime.UtcNow : null };
        namespaces[name] = (new V1Namespace { Metadata = metadata }, read);
        return this;
    }

    public Task<IReadOnlyList<V1Namespace>> NamespacesAsync(CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<V1Namespace>>([.. namespaces.Values.Select(n => n.Namespace)]);

    public Task<CompanyObjects> ReadAsync(string companyNamespace, CancellationToken ct) => namespaces[companyNamespace].Read();

    public static CompanyObjects Installed(string tag = "1.4.0") => new(
        [Deployment("backend", $"ghcr.io/example/tromba-portal-api:{tag}"), Deployment("web", $"ghcr.io/example/tromba-portal-web:{tag}")],
        [Pod("backend"), Pod("web")],
        [new V1Ingress { Spec = new() { Rules = [new() { Host = "acme.portal.example" }] } }]);

    public static V1Pod Pod(string component, params V1ContainerStatus[] containers) => new()
    {
        Metadata = new() { Name = component + "-1", Labels = new Dictionary<string, string> { ["app.kubernetes.io/component"] = component } },
        Status = new() { ContainerStatuses = containers },
    };

    private static V1Deployment Deployment(string name, string image) => new()
    {
        Metadata = new() { Name = name, Generation = 1 },
        Spec = new() { Replicas = 1, Template = new() { Spec = new() { Containers = [new() { Name = name, Image = image }] } } },
        Status = new() { ObservedGeneration = 1, UpdatedReplicas = 1, ReadyReplicas = 1 },
    };
}
