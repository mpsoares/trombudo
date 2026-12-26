using k8s.Models;
using Xunit;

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

    // What the operator changes. A step named in FailAt fails once.
    public string? FailAt;
    public bool Confined = true;
    public readonly List<string> Steps = [];
    public readonly Dictionary<string, IDictionary<string, byte[]>> Secrets = [];
    public readonly Dictionary<string, List<ReleaseRevision>> Revisions = [];

    public void Step(string name)
    {
        if (FailAt == name)
        {
            FailAt = null;
            throw new InvalidOperationException($"{name} failed");
        }
        Steps.Add(name);
    }

    public IList<V1Pod>? Installs(string name) => namespaces.TryGetValue(name, out var found) && found.Read is { } read
        && Record.Exception(() => read().GetAwaiter().GetResult()) is null ? read().Result.Pods : null;

    public FakeCluster Label(string name, string key, string value)
    {
        (namespaces[name].Namespace.Metadata.Labels ??= new Dictionary<string, string>())[key] = value;
        return this;
    }

    public Task<bool> IsConfinedAsync(CancellationToken ct) => Task.FromResult(Confined);

    public Task CreateNamespaceAsync(string companyNamespace, CancellationToken ct)
    {
        Step("namespace");
        if (namespaces.ContainsKey(companyNamespace)) throw new InvalidOperationException("The namespace exists.");
        With(companyNamespace, () => throw new UnauthorizedAccessException());
        Label(companyNamespace, CompanyManager.CreatedByLabel, CompanyManager.CreatedBy);
        return Task.CompletedTask;
    }

    public Task OpenAsync(string companyNamespace, CancellationToken ct)
    {
        Step("open");
        return Task.CompletedTask;
    }

    public Task CloseAsync(string companyNamespace, CancellationToken ct)
    {
        Step("close");
        return Task.CompletedTask;
    }

    public Task<IDictionary<string, byte[]>?> SecretAsync(string companyNamespace, string name, CancellationToken ct) =>
        Task.FromResult(Secrets.GetValueOrDefault(companyNamespace));

    public Task CreateSecretAsync(string companyNamespace, string name, IDictionary<string, string> values, CancellationToken ct)
    {
        Step("secret");
        Secrets.Add(companyNamespace, values.ToDictionary(v => v.Key, v => System.Text.Encoding.UTF8.GetBytes(v.Value)));
        return Task.CompletedTask;
    }

    public Task DeleteSecretAsync(string companyNamespace, string name, CancellationToken ct)
    {
        Step("clear");
        Assert.Equal(1, Revisions[companyNamespace].RemoveAll(r => r.SecretName == name));
        return Task.CompletedTask;
    }

    public Task DeleteNamespaceAsync(string companyNamespace, CancellationToken ct)
    {
        Step("delete namespace");
        namespaces.Remove(companyNamespace);
        return Task.CompletedTask;
    }

    public string BackupContent = "backup";
    public string? BackupChecksum;
    public int CutOff;

    public async Task ExecAsync(string companyNamespace, string pod, string container, IEnumerable<string> command, Stream output, CancellationToken ct)
    {
        var content = System.Text.Encoding.UTF8.GetBytes(BackupContent);
        if (command.First() == "dd")
        {
            Step("copy");
            int Option(string name) => int.Parse(command.Single(c => c.StartsWith(name + "=")).Split('=')[1].TrimEnd('M'));
            var part = content.Skip(Option("skip") * 1024 * 1024).Take(Option("count") * 1024 * 1024).ToArray();
            // A real cluster cuts off long connections, sometimes without an error.
            var cut = CutOff-- > 0;
            await output.WriteAsync(cut ? part[..(part.Length / 2)] : part, ct);
            if (cut && CutOff % 2 == 0) throw new ManagementException(502, "cut off");
            return;
        }
        Step("dump");
        var checksum = BackupChecksum ?? Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(content));
        await output.WriteAsync(System.Text.Encoding.UTF8.GetBytes($"\n\n{checksum}  /backup/backup.tar\n{content.Length}\n"), ct);
    }

    public Task<IReadOnlyList<ReleaseRevision>> RevisionsAsync(string companyNamespace, string release, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<ReleaseRevision>>([.. Revisions.GetValueOrDefault(companyNamespace) ?? []]);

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
        Metadata = new() { Name = name, Generation = 1, Labels = new Dictionary<string, string> { [CompanyReader.ReleaseLabel] = "tromba" } },
        Spec = new() { Replicas = 1, Template = new() { Spec = new() { Containers = [new() { Name = name, Image = image }] } } },
        Status = new() { ObservedGeneration = 1, UpdatedReplicas = 1, ReadyReplicas = 1 },
    };
}
