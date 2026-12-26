using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using k8s.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class CompanyManagerTests
{
    private const string Ns = "company-acme";
    private static readonly CreateCompanyRequest Acme = new("acme", null, "admin@acme.example");

    private readonly FakeCluster cluster = new();
    private readonly FakeServer server;
    private readonly FakeHistory history = new();
    private readonly CompanyManager manager;

    public CompanyManagerTests()
    {
        server = new(cluster);
        var settings = ManagementSettings.From(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["DATABASE_HOST"] = "db.example", ["DATABASE_USER"] = "cloudadmin", ["DATABASE_ADMIN_PASSWORD"] = "x", ["COMPANY_DOMAIN"] = "portal.example",
            ["COMPANY_VALUES"] = """{"image":{"registry":"r.example","tag":"9.9.9"},"suspended":true,"postgresql":{"enabled":true},"ingress":{"className":"nginx"}}""",
        }).Build())!;
        manager = new(settings, cluster, new(cluster, TimeProvider.System, NullLogger<CompanyReader>.Instance, "1.4.0"), server, history, server,
            new Lifetime(), NullLogger<CompanyManager>.Instance, new("1.4.0", "chart.tgz"));
        manager.PrepareAsync(default).Wait();
    }

    [Fact]
    public async Task Create_InstallsThisVersion_AndShowsThePasswordOnce()
    {
        var created = await manager.CreateAsync(Acme, default);
        Assert.Equal(OperationResult.Succeeded, (await history.EndedAsync(created.Operation.Id)).Result);

        Assert.Equal(["namespace", "open", "secret", "database", "helm", "close"], cluster.Steps);
        Assert.Equal(created.AdminPassword, Text(cluster.Secrets[Ns]["bootstrap-admin-password"]));
        Assert.Equal(server.Databases["company_acme"], Text(cluster.Secrets[Ns]["database-password"]));
        Assert.True(JsonNode.DeepEquals(server.Values, JsonNode.Parse("""
            {"image":{"registry":"r.example","tag":"1.4.0"},"suspended":false,"postgresql":{"enabled":false},"ingress":{"className":"nginx"},
             "hostname":"acme.portal.example","secretName":"tromba-portal","bootstrapAdminEmail":"admin@acme.example","operatorAccess":true,
             "maintenance":{"enabled":false},
             "database":{"host":"db.example","port":5432,"name":"company_acme","user":"company_acme","sslMode":"VerifyFull"}}
            """)), server.Values?.ToJsonString());
    }

    [Theory]
    [InlineData("namespace")]
    [InlineData("open")]
    [InlineData("secret")]
    [InlineData("database")]
    [InlineData("helm")]
    public async Task Create_CanBeRepeatedAfterAFailureInAnyStep(string step)
    {
        cluster.FailAt = step;
        try
        {
            var first = await manager.CreateAsync(Acme, default);
            Assert.Equal($"{step} failed", (await history.EndedAsync(first.Operation.Id)).Error);
        }
        catch (InvalidOperationException ex) { Assert.Equal($"{step} failed", ex.Message); }

        var second = await manager.CreateAsync(Acme, default);
        Assert.Equal(OperationResult.Succeeded, (await history.EndedAsync(second.Operation.Id)).Result);
        foreach (var once in new[] { "namespace", "secret", "helm" }) Assert.Single(cluster.Steps, once);
        Assert.Single(server.Databases);
        Assert.Equal(Text(cluster.Secrets[Ns]["database-password"]), server.Databases["company_acme"]);
        Assert.Equal(step is "database" or "helm", second.AdminPassword is null);
    }

    [Fact]
    public async Task Create_DoesNotGiveANewCompanyTheDatabaseOfAnOldOne()
    {
        server.Databases["company_acme"] = "old";
        Assert.Contains("company_acme exists already", (await RefusedAsync(() => manager.CreateAsync(Acme, default))).Message);
        Assert.Empty(cluster.Steps);
        Assert.Equal("old", server.Databases["company_acme"]);
    }

    [Fact]
    public async Task Create_LeavesOtherNamespacesAndInstalledCompaniesAlone()
    {
        cluster.With(Ns, FakeCluster.Installed());
        Assert.Contains("did not create it", (await RefusedAsync(() => manager.CreateAsync(Acme, default))).Message);

        cluster.Label(Ns, CompanyManager.CreatedByLabel, CompanyManager.CreatedBy);
        cluster.Revisions[Ns] = [Revision(1, "superseded"), Revision(2, "failed")];
        Assert.Contains("exists already", (await RefusedAsync(() => manager.CreateAsync(Acme, default))).Message);
        Assert.DoesNotContain("helm", cluster.Steps);
    }

    [Fact]
    public async Task Create_RefusesAnAddressInUse()
    {
        cluster.With("company-other", FakeCluster.Installed());
        Assert.Contains("already has the address", (await RefusedAsync(() => manager.CreateAsync(Acme, default))).Message);
    }

    [Fact]
    public async Task NothingChanges_WhenTheClusterDoesNotConfineTheTool()
    {
        cluster.Confined = false;
        cluster.With(Ns, FakeCluster.Installed());
        Assert.Equal(503, (await RefusedAsync(() => manager.CreateAsync(new("other", null, "a@b.example"), default))).Status);
        Assert.Equal(503, (await RefusedAsync(() => manager.SuspendAsync("acme", default))).Status);
        Assert.Empty(cluster.Steps);
    }

    [Fact]
    public async Task Suspend_KeepsTheChartAndValuesOfTheCompany()
    {
        Install("1.3.0");
        var operation = await manager.SuspendAsync("acme", default);
        Assert.Equal("1.3.0", operation.Version);
        Assert.Null((await history.EndedAsync(operation.Id)).Error);
        Assert.Equal("""{"image":{"tag":"1.3.0"},"suspended":true}""", server.Values!.ToJsonString());
        Assert.Equal("""{"name":"tromba-portal","version":"1.3.0"}""", server.ChartFiles["Chart.yaml"]);
        Assert.Equal("kind: Deployment", server.ChartFiles["templates/backend.yaml"]);
        Assert.Equal("echo", server.ChartFiles["files/backup.sh"]);
        Assert.False(server.Waited);
    }

    [Fact]
    public async Task OnlyOneOperationOfACompany_RunsAtATime()
    {
        Install("1.4.0");
        await history.StartAsync("acme", CompanyAction.Suspend, null, default);
        Assert.Equal(409, (await RefusedAsync(() => manager.SuspendAsync("acme", default))).Status);
        Assert.Empty(cluster.Steps);
    }

    [Theory]
    [InlineData("7", null, true)] // Written by this tool.
    [InlineData("7", "7", false)] // A later change by hand, which inherits the label.
    [InlineData(null, null, false)]
    public async Task AStoppedHelm_IsClearedOnlyWhenTheToolStartedIt(string? pending, string? before, bool cleared)
    {
        Install("1.4.0");
        cluster.Revisions[Ns] = [Revision(1, "deployed", before), Revision(2, "pending-upgrade", pending)];
        if (cleared)
        {
            await history.EndedAsync((await manager.SuspendAsync("acme", default)).Id);
            Assert.Equal(["open", "clear", "helm", "close"], cluster.Steps);
        }
        else
        {
            Assert.Contains("Somebody else", (await RefusedAsync(() => manager.SuspendAsync("acme", default))).Message);
            Assert.Equal(["open", "close"], cluster.Steps);
        }
    }

    [Fact]
    public async Task ACompanyThatKeepsTheToolOut_IsNotChanged()
    {
        Install("1.4.0");
        cluster.Revisions[Ns] = [Revision(1, "deployed", values: ""","operatorAccess":false""")];
        Assert.Contains("operatorAccess", (await RefusedAsync(() => manager.SuspendAsync("acme", default))).Message);
        Assert.Equal(["open", "close"], cluster.Steps);
    }

    [Fact]
    public async Task ACompanyFinishedByHand_CanBeSuspended()
    {
        Install("1.4.0");
        var failed = await history.StartAsync("acme", CompanyAction.Create, null, default);
        await history.EndAsync(failed.Id, "failed", default);
        Assert.Null((await history.EndedAsync((await manager.SuspendAsync("acme", default)).Id)).Error);
    }

    [Fact]
    public async Task ASuspendedCompany_IsSuspendedAgainOnlyAfterAFailure()
    {
        Install("1.4.0", suspended: true);
        Assert.Contains("already suspended", (await RefusedAsync(() => manager.SuspendAsync("acme", default))).Message);
        var failed = await history.StartAsync("acme", CompanyAction.Suspend, null, default);
        await history.EndAsync(failed.Id, "failed", default);
        await history.EndedAsync((await manager.SuspendAsync("acme", default)).Id);
        Assert.Contains("helm", cluster.Steps);
    }

    [Theory]
    [InlineData("acme", null, "a@b.example", null)]
    [InlineData("a", null, "a@b.example", "name")]
    [InlineData("acme-", null, "a@b.example", "name")]
    [InlineData("1acme", null, "a@b.example", "name")]
    [InlineData("acme\n", null, "a@b.example", "name")]
    [InlineData("Acme", null, "a@b.example", "name")]
    [InlineData("acme;drop", null, "a@b.example", "name")]
    [InlineData("acme", "https://acme.example", "a@b.example", "hostname")]
    [InlineData("acme", "acme.example\n  x: y", "a@b.example", "hostname")]
    [InlineData("acme", null, "nobody", "adminEmail")]
    public void AWrongInput_IsNamed(string name, string? hostname, string email, string? field) =>
        Assert.Equal(field, manager.Validate(new(name, hostname, email))?.Keys.Single());

    [Fact]
    public void AChartWithAFileOutsideItsFolder_IsRefused()
    {
        var folder = Directory.CreateTempSubdirectory();
        Assert.ThrowsAny<Exception>(() => new StoredRelease(Packed("1.4.0", "../evil.yaml")).WriteChart(folder.FullName));
        folder.Delete(recursive: true);
    }

    /// <summary>The example in RFC 7677: the server key has to give the signature that is printed there.</summary>
    [Fact]
    public void TheVerifier_IsWhatPostgresExpects_AndHidesThePassword()
    {
        var verifier = CompanyDatabases.ScramVerifier("pencil", Convert.FromBase64String("W22ZaJ0SNY7soEsUEjb6gQ=="));
        Assert.StartsWith("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$", verifier);
        const string message = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,"
            + "i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        var serverKey = Convert.FromBase64String(verifier[(verifier.LastIndexOf(':') + 1)..]);
        Assert.Equal("6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
            Convert.ToBase64String(System.Security.Cryptography.HMACSHA256.HashData(serverKey, Encoding.ASCII.GetBytes(message))));
        Assert.NotEqual(CompanyDatabases.ScramVerifier("pencil"), CompanyDatabases.ScramVerifier("pencil"));
    }

    private void Install(string version, bool suspended = false)
    {
        var objects = FakeCluster.Installed(version);
        objects.Deployments[0].Spec.Replicas = suspended ? 0 : 1;
        objects.Pods.Clear();
        cluster.With(Ns, objects);
        cluster.Revisions[Ns] = [Revision(1, "deployed", version: version)];
    }

    private static ReleaseRevision Revision(int number, string status, string? operation = null, string version = "1.4.0", string values = "") =>
        new($"sh.helm.release.v1.tromba.v{number}", number, status, operation, Packed(version, values: values));

    private static byte[] Packed(string version, string template = "templates/backend.yaml", string values = "")
    {
        var release = $$"""
            {"chart":{"metadata":{"name":"tromba-portal","version":"{{version}}"},"values":{"a":1},"schema":null,
              "templates":[{"name":"{{template}}","data":"{{Base64("kind: Deployment")}}"}],"files":[{"name":"files/backup.sh","data":"{{Base64("echo")}}"}]},
             "config":{"image":{"tag":"{{version}}"}{{values}} } }
            """;
        using var packed = new MemoryStream();
        using (var gzip = new GZipStream(packed, CompressionMode.Compress)) gzip.Write(Encoding.UTF8.GetBytes(release));
        return Encoding.ASCII.GetBytes(Convert.ToBase64String(packed.ToArray()));
    }

    private static string Base64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    private static string Text(byte[] value) => Encoding.UTF8.GetString(value);

    private static Task<ManagementException> RefusedAsync(Func<Task> action) => Assert.ThrowsAsync<ManagementException>(action);

    private sealed class FakeServer(FakeCluster cluster) : ICompanyDatabases, IHelm
    {
        public readonly Dictionary<string, string> Databases = [];
        public readonly Dictionary<string, string> ChartFiles = [];
        public JsonObject? Values;
        public bool Waited;

        public Task<bool> ExistsAsync(string name, CancellationToken ct) => Task.FromResult(Databases.ContainsKey(name));

        public Task EnsureAsync(string name, string password, CancellationToken ct)
        {
            cluster.Step("database");
            Databases[name] = password;
            return Task.CompletedTask;
        }

        public Task ApplyAsync(string ns, string release, string chart, JsonObject values, long id, bool wait, CancellationToken ct)
        {
            cluster.Step("helm");
            (Values, Waited) = (values, wait);
            if (Directory.Exists(chart))
                foreach (var file in Directory.EnumerateFiles(chart, "*", SearchOption.AllDirectories))
                    ChartFiles[Path.GetRelativePath(chart, file).Replace('\\', '/')] = File.ReadAllText(file);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeHistory : IHistory
    {
        private readonly List<Operation> operations = [];

        public Task PrepareAsync(CancellationToken ct) => Task.CompletedTask;

        public Task<Operation> StartAsync(string company, CompanyAction action, string? version, CancellationToken ct)
        {
            lock (operations)
            {
                if (operations.Any(o => o.Company == company && o.EndedAt is null)) throw new OperationRunningException();
                operations.Add(new(operations.Count + 1, company, action, version, DateTimeOffset.UtcNow, null, OperationResult.Running, null));
                return Task.FromResult(operations[^1]);
            }
        }

        public Task EndAsync(long id, string? error, CancellationToken ct)
        {
            lock (operations)
                operations[(int)id - 1] = operations[(int)id - 1] with
                { EndedAt = DateTimeOffset.UtcNow, Error = error, Result = error is null ? OperationResult.Succeeded : OperationResult.Failed };
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<Operation>> LatestAsync(CancellationToken ct) => throw new NotSupportedException();

        public Task<IReadOnlyList<Operation>> OfAsync(string company, CancellationToken ct)
        {
            lock (operations) return Task.FromResult<IReadOnlyList<Operation>>([.. operations.Where(o => o.Company == company).Reverse()]);
        }

        public async Task<Operation> EndedAsync(long id)
        {
            for (var i = 0; i < 500; i++, await Task.Delay(10))
                lock (operations)
                    if (operations[(int)id - 1].EndedAt is not null) return operations[(int)id - 1];
            throw new TimeoutException();
        }
    }

    private sealed class Lifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => default;
        public CancellationToken ApplicationStopping => default;
        public CancellationToken ApplicationStopped => default;
        public void StopApplication() { }
    }
}
