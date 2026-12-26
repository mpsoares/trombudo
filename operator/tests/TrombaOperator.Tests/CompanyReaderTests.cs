using k8s.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class CompanyReaderTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static async Task<Company> ReadAsync(CompanyObjects objects, string toolVersion = "1.4.0")
    {
        var cluster = new FakeCluster().With("company-acme", objects);
        return Assert.Single((await Reader(cluster, toolVersion).ListAsync(default)).Companies);
    }

    private static CompanyReader Reader(ICluster cluster, string toolVersion = "1.4.0") =>
        new(cluster, TimeProvider.System, NullLogger<CompanyReader>.Instance, toolVersion);

    [Fact]
    public async Task ARunningCompany_ShowsItsAddressAndVersion()
    {
        var company = await ReadAsync(FakeCluster.Installed());

        Assert.Equal("acme", company.Name);
        Assert.Equal(CompanyState.Running, company.State);
        Assert.Equal("https://acme.portal.example", company.Address);
        Assert.Equal("1.4.0", company.Version);
        Assert.Equal(VersionStatus.Current, company.VersionStatus);
        Assert.Empty(company.Problems);
        Assert.False(company.Maintenance);
    }

    [Theory]
    [InlineData("1.3.9", VersionStatus.Behind)]
    [InlineData("1.10.0", VersionStatus.Ahead)]
    [InlineData("dev", VersionStatus.Unknown)]
    [InlineData("1.4", VersionStatus.Unknown)]
    [InlineData("sha-1234567", VersionStatus.Unknown)]
    public async Task TheVersion_IsComparedOnlyWhenItIsARelease(string tag, VersionStatus expected) =>
        Assert.Equal(expected, (await ReadAsync(FakeCluster.Installed(tag))).VersionStatus);

    [Fact]
    public async Task ARegistryPort_IsNotTakenForAVersion()
    {
        var objects = FakeCluster.Installed();
        objects.Deployments[0].Spec.Template.Spec.Containers[0].Image = "localhost:5000/tromba-portal-api";
        Assert.Null((await ReadAsync(objects)).Version);
    }

    [Fact]
    public async Task ACompanyWithoutReplicas_IsSuspended()
    {
        var objects = FakeCluster.Installed();
        objects.Deployments[0].Spec.Replicas = 0;
        objects.Deployments[0].Status = new() { ObservedGeneration = 1 };
        Assert.Equal(CompanyState.Suspended, (await ReadAsync(objects)).State);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task ACompany_IsNotReady_WhenItsApiOrItsWebIsNot(int deployment)
    {
        var objects = FakeCluster.Installed();
        objects.Deployments[deployment].Status.ReadyReplicas = null;
        Assert.Equal(CompanyState.NotReady, (await ReadAsync(objects)).State);
    }

    [Fact]
    public async Task AnUpdateThatIsNotRolledOut_IsNotReady_AlthoughTheOldPodStillIs()
    {
        var objects = FakeCluster.Installed();
        objects.Deployments[1].Status.UpdatedReplicas = null;
        Assert.Equal(CompanyState.NotReady, (await ReadAsync(objects)).State);
    }

    [Fact]
    public async Task Problems_AreNamed()
    {
        var objects = FakeCluster.Installed();
        objects.Pods.Add(FakeCluster.Pod("backend", new V1ContainerStatus
        {
            RestartCount = 4,
            State = new() { Waiting = new() { Reason = "CrashLoopBackOff" } },
            LastState = new() { Terminated = new() { Reason = "OOMKilled", FinishedAt = Now.UtcDateTime.AddMinutes(-5) } },
        }));
        objects.Pods.Add(new V1Pod
        {
            Metadata = FakeCluster.Pod("web").Metadata,
            Status = new() { Conditions = [new() { Type = "PodScheduled", Status = "False", Message = "Insufficient memory" }] },
        });

        Assert.Equal(["backend: CrashLoopBackOff", "backend: restarted 4 times, last because of OOMKilled",
            "web: no node can run it (Insufficient memory)"], (await ReadAsync(objects)).Problems);
    }

    [Fact]
    public async Task RefusedPods_AreAProblem_AlthoughThereIsNoPodToLookAt()
    {
        var objects = FakeCluster.Installed();
        objects.Deployments[0].Status = new()
        {
            ObservedGeneration = 1,
            Conditions = [new() { Type = "ReplicaFailure", Status = "True", Message = "violates PodSecurity \"restricted\"" }],
        };
        Assert.Equal(["backend: violates PodSecurity \"restricted\""], (await ReadAsync(objects)).Problems);
    }

    [Fact]
    public async Task AContainerThatRunsButIsNotReady_IsAProblem()
    {
        var objects = FakeCluster.Installed();
        objects.Pods.Add(FakeCluster.Pod("backend", new V1ContainerStatus { Ready = false, State = new() { Running = new() } }));
        objects.Pods.Add(FakeCluster.Pod("web", new V1ContainerStatus { Ready = true, State = new() { Running = new() } }));
        Assert.Equal(["backend: running, but not ready"], (await ReadAsync(objects)).Problems);
    }

    [Theory]
    [InlineData("latest")]
    [InlineData("1.4")]
    [InlineData("unknown")]
    public async Task AToolThatIsNotARelease_ComparesNothing(string tool)
    {
        var cluster = new FakeCluster().With("company-acme", FakeCluster.Installed());
        var response = await Reader(cluster, tool).ListAsync(default);
        Assert.Equal(VersionStatus.Unknown, response.Companies[0].VersionStatus);
        Assert.False(response.CanCompareVersions);
        Assert.True((await Reader(cluster).ListAsync(default)).CanCompareVersions);
    }

    [Fact]
    public async Task ARestartLongAgo_AndAStartingPod_AreNoProblem()
    {
        var objects = FakeCluster.Installed();
        objects.Pods.Add(FakeCluster.Pod("backend", new V1ContainerStatus
        {
            RestartCount = 1,
            State = new() { Waiting = new() { Reason = "ContainerCreating" } },
            LastState = new() { Terminated = new() { Reason = "Error", FinishedAt = Now.UtcDateTime.AddDays(-3) } },
        }));
        Assert.Empty((await ReadAsync(objects)).Problems);
    }

    [Fact]
    public async Task TheMaintenancePod_IsShown()
    {
        var objects = FakeCluster.Installed();
        objects.Pods.Add(FakeCluster.Pod("maintenance"));
        Assert.True((await ReadAsync(objects)).Maintenance);
    }

    [Fact]
    public async Task OnlyCompanyNamespaces_AreRead()
    {
        var cluster = new FakeCluster().With("company-acme", FakeCluster.Installed())
            .With("kube-system", () => throw new InvalidOperationException("must not be read"));
        Assert.Equal(["acme"], (await Reader(cluster).ListAsync(default)).Companies.Select(c => c.Name));
    }

    [Fact]
    public async Task ACompanyThatCannotBeRead_DoesNotHideTheOthers()
    {
        var cluster = new FakeCluster()
            .With("company-hanging", () => new TaskCompletionSource<CompanyObjects>().Task)
            .With("company-good", FakeCluster.Installed())
            .With("company-empty", new([], [], []))
            .With("company-denied", () => throw new UnauthorizedAccessException())
            .With("company-broken", () => throw new HttpRequestException("connection reset"))
            .With("company-ending", () => throw new InvalidOperationException("must not be read"), deleting: true);

        var companies = (await Reader(cluster).ListAsync(default)).Companies;

        Assert.Equal([("broken", CompanyState.Unreachable), ("denied", CompanyState.NoAccess), ("empty", CompanyState.Incomplete),
            ("ending", CompanyState.Removing), ("good", CompanyState.Running), ("hanging", CompanyState.Unreachable)],
            companies.Select(c => (c.Name, c.State)));
    }
}
