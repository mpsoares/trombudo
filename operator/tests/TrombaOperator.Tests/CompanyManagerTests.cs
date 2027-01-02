using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using k8s.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class CompanyManagerTests : IDisposable
{
    private const string Ns = "company-acme";
    private static readonly CreateCompanyRequest Acme = new("acme", null, "admin@acme.example");

    private readonly FakeCluster cluster = new();
    private readonly FakeServer server;
    private readonly FakeHistory history = new();
    private readonly CompanyManager manager;
    private readonly BackupStore backups;
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("backups-");
    private readonly Clock clock = new();

    public CompanyManagerTests() : this(null) { }

    private CompanyManagerTests(RegionalSettings? regional)
    {
        server = new(cluster);
        var settings = ManagementSettings.From(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["DATABASE_HOST"] = "db.example", ["DATABASE_USER"] = "cloudadmin", ["DATABASE_ADMIN_PASSWORD"] = "x", ["COMPANY_DOMAIN"] = "portal.example", ["BACKUP_FOLDER"] = folder.FullName,
            ["COMPANY_VALUES"] = """{"image":{"registry":"r.example","tag":"9.9.9"},"suspended":true,"postgresql":{"enabled":true},"ingress":{"className":"nginx"}}""",
        }).Build())!;
        backups = new(settings.BackupFolder, clock);
        manager = new(settings, cluster, new(cluster, TimeProvider.System, NullLogger<CompanyReader>.Instance, "1.4.0"), server, history, server, backups,
            new Lifetime(), NullLogger<CompanyManager>.Instance, new("1.4.0", "chart.tgz"), regional: regional);
        manager.PrepareAsync(default).Wait();
    }

    [Fact]
    public async Task RegionalCreationRequiresEligiblePlacementBeforeAnyWrite()
    {
        using var regional = new CompanyManagerTests(new("west", "West", ["East"], ["North"], "Professional", 60, []));
        var placement = new VerifiedRegions("West", "East", "North");
        foreach (var invalid in new VerifiedRegions?[] { null, placement with { Hosting = "East" },
            placement with { Backup = "North" }, placement with { AiProcessing = null } })
            await Assert.ThrowsAsync<ManagementException>(() => regional.manager.CreateAsync(Acme with { Regions = invalid }, default));
        Assert.Empty(regional.cluster.Steps);
        var result = await regional.manager.CreateAsync(Acme with { Regions = placement }, default);
        Assert.Equal(OperationResult.Succeeded, (await regional.history.EndedAsync(result.Operation.Id)).Result);
        var policy = regional.server.Values!["installationPolicy"]!;
        Assert.Equal("Professional", policy["plan"]!.GetValue<string>());
        Assert.Equal("North", policy["regions"]!["aiProcessing"]!.GetValue<string>());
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
    public async Task RegionalPublicationRejectsWrongBackupWithoutChangingExistingCompany()
    {
        using var regional = new CompanyManagerTests(new("west", "West", ["East"], ["North"], "Professional", 60, []));
        regional.Install("1.3.0");
        var backend = (await regional.cluster.ReadAsync(Ns, default)).Deployments[0];
        backend.Spec.Template.Metadata ??= new V1ObjectMeta();
        backend.Spec.Template.Metadata.Annotations = new Dictionary<string, string> { ["tromba.dev/policy-schema"] = "1" };
        var policy = new TenantPolicy(1, "acme", 1, "Acme", Regions: new("West", "West", "North"));
        var error = await Assert.ThrowsAsync<ManagementException>(() => regional.manager.PublishPolicyAsync("acme", policy, default));
        Assert.Contains("eligible backup", error.Message);
        Assert.Empty(regional.cluster.Steps);
        var operation = await regional.manager.PublishPolicyAsync("acme", policy with { Regions = new("West", "East", "North") }, default);
        Assert.Null((await regional.history.EndedAsync(operation.Id)).Error);
    }

    [Fact]
    public async Task PolicyUsesInstalledChartAndChecksExpectedRevision()
    {
        Install("1.3.0");
        var backend = (await cluster.ReadAsync(Ns, default)).Deployments[0];
        backend.Spec.Template.Metadata ??= new V1ObjectMeta();
        backend.Spec.Template.Metadata.Annotations = new Dictionary<string, string> { ["tromba.dev/policy-schema"] = "1" };
        var policy = new TenantPolicy(1, "acme", 1, "Acme");
        Assert.Equal(409, (await RefusedAsync(() => manager.PublishPolicyAsync("acme", policy with { Revision = 2 }, default))).Status);
        var operation = await manager.PublishPolicyAsync("acme", policy, default);
        Assert.Null((await history.EndedAsync(operation.Id)).Error);
        Assert.Equal("1.3.0", server.Values!["image"]!["tag"]!.ToString());
        Assert.Equal("acme", server.Values!["installationPolicy"]!["installation"]!.ToString());
        Assert.True(server.Waited);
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

    [Fact]
    public async Task Create_CanBeRepeatedForTheNameOfARemovedCompany()
    {
        await EndAsync(CompanyAction.Create, null);
        await EndAsync(CompanyAction.Remove, null);
        await EndAsync(CompanyAction.Create, "failed");
        cluster.With(Ns, FakeCluster.Installed()).Label(Ns, CompanyManager.CreatedByLabel, CompanyManager.CreatedBy);
        Assert.Null((await history.EndedAsync((await manager.CreateAsync(Acme, default)).Operation.Id)).Error);
    }

    [Fact]
    public async Task Create_RefusesANameWithBackupsOfARemovedCompany()
    {
        await SaveAsync("old");
        Assert.Contains("backups of a removed company", (await RefusedAsync(() => manager.CreateAsync(Acme, default))).Message);
        Assert.Empty(cluster.Steps);
    }

    [Fact]
    public async Task Backup_KeepsTheVersion_AndSwitchesThePodOffAgain()
    {
        Install("1.3.0");
        Assert.Null((await RunAsync(manager.BackUpAsync("acme", default))).Error);
        Assert.Equal(["open", "helm", "dump", "copy", "helm", "close"], cluster.Steps);
        Assert.Equal(["1.3.0 True", "1.3.0 False"], server.Runs);
        var backup = Assert.Single(backups.ListOf("acme"));
        Assert.Equal(("1.3.0", 6L), (backup.Version, backup.Size));
        Assert.Equal("backup", File.ReadAllText(backups.PathOf("acme", backup.Id)!));
    }

    [Theory]
    [InlineData("dump", null)]
    [InlineData(null, null, 100)]
    [InlineData(null, "0000")]
    public async Task AFailedBackup_LeavesNoFile_AndStopsTheUpgrade(string? step, string? checksum, int cutOff = 0)
    {
        Install("1.3.0");
        (cluster.FailAt, cluster.BackupChecksum, cluster.CutOff) = (step, checksum, cutOff);
        Assert.NotNull((await RunAsync(manager.UpgradeAsync("acme", default))).Error);
        Assert.Equal(["1.3.0 True", "1.3.0 False"], server.Runs);
        Assert.Empty(folder.EnumerateFiles("*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task ALargeBackup_IsCopiedInParts_AndAPartThatWasCutOffIsCopiedAgain()
    {
        Install("1.3.0");
        cluster.BackupContent = string.Concat(Enumerable.Range(0, 4_000_000).Select(i => $"{i,9}"));
        cluster.CutOff = 2;
        Assert.Null((await RunAsync(manager.BackUpAsync("acme", default))).Error);
        Assert.Equal(3 + 2, cluster.Steps.Count(s => s == "copy"));
        Assert.Equal(cluster.BackupContent, File.ReadAllText(backups.PathOf("acme", backups.ListOf("acme").Single().Id)!));
    }

    [Fact]
    public async Task OnlyTheLastFiveBackups_AreKept()
    {
        for (var i = 1; i <= 7; i++) await SaveAsync($"backup {i}");
        Assert.Equal(["backup 7", "backup 6", "backup 5", "backup 4", "backup 3"],
            backups.ListOf("acme").Select(b => File.ReadAllText(backups.PathOf("acme", b.Id)!)));
        Assert.Equal(10, folder.EnumerateFiles("*", SearchOption.AllDirectories).Count());
    }

    [Theory]
    [InlineData("..", "x")]
    [InlineData("acme", "../acme/x")]
    [InlineData("acme/../acme", "x")]
    [InlineData("acme", "*")]
    public async Task ABackup_IsFoundOnlyByItsOwnName(string company, string id)
    {
        await SaveAsync("x");
        Assert.Null(backups.PathOf(company, id));
        Assert.False(backups.Delete(company, id));
    }

    [Fact]
    public async Task Upgrade_MakesABackupFirst_AndUsesTheChartOfThisTool()
    {
        Install("1.3.0", suspended: true);
        var operation = await RunAsync(manager.UpgradeAsync("acme", default));
        Assert.Equal(("1.4.0", null), (operation.Version, operation.Error));
        Assert.Equal(["1.3.0 True", "1.3.0 False", "1.4.0 False"], server.Runs);
        Assert.Equal("chart.tgz", server.Chart);
        Assert.Single(backups.ListOf("acme"));
    }

    [Theory]
    [InlineData("1.4.0", "already")]
    [InlineData("1.5.0", "newer")]
    [InlineData("dev", "cannot be compared")]
    public async Task Upgrade_OnlyGoesForward(string version, string reason)
    {
        Install(version);
        Assert.Contains(reason, (await RefusedAsync(() => manager.UpgradeAsync("acme", default))).Message);
        Assert.Empty(cluster.Steps);
    }

    /// <summary>The database is migrated, so nothing may bring the old version back, and the backup from before must stay.</summary>
    [Fact]
    public async Task AfterAStoppedUpgradeThatRanAlready_OnlyTheNewVersionIsUsed()
    {
        Install("1.4.0");
        cluster.Revisions[Ns] = [Revision(1, "deployed", "3.1", "1.3.0"), Revision(2, "pending-upgrade", "4.3", "1.4.0")];
        await EndAsync(CompanyAction.Upgrade, "stopped");
        await RunAsync(manager.UpgradeAsync("acme", default));
        Assert.Equal(["open", "clear", "helm", "close"], cluster.Steps);

        cluster.Revisions[Ns].Add(Revision(2, "pending-upgrade", "5.1", "1.4.0"));
        await RunAsync(manager.SuspendAsync("acme", default));
        Assert.Equal(["1.4.0 False", "1.4.0 False"], server.Runs);
        Assert.Contains("\"1.4.0\"", server.ChartFiles["Chart.yaml"]);
    }

    [Fact]
    public async Task AfterAStoppedUpgradeThatNeverRan_TheOldVersionStays()
    {
        Install("1.3.0");
        cluster.Revisions[Ns].Add(Revision(2, "pending-upgrade", "4.3", "1.4.0"));
        await EndAsync(CompanyAction.Upgrade, "stopped");
        await RunAsync(manager.SuspendAsync("acme", default));
        Assert.Equal(["1.3.0 False"], server.Runs);
    }

    private const string MaintenanceOn = ""","maintenance":{"enabled":true}""";

    /// <summary>The usual reason for a restore by hand is an upgrade that failed.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("inherited")]
    [InlineData("suspended by the tool")]
    public async Task AMaintenancePodOfTheOwner_IsLeftAlone(string? how)
    {
        Install("1.3.0", suspended: true);
        await EndAsync(CompanyAction.Upgrade, "failed");
        await EndAsync(CompanyAction.Suspend, "failed");
        cluster.Revisions[Ns] = [Revision(1, "superseded", "1.1", "1.3.0"),
            Revision(2, "deployed", how switch { null => null, "inherited" => "1.1", _ => "2.1" }, "1.3.0", MaintenanceOn
                + ""","database":{"host":"db.example","name":"company_acme","user":"company_acme"}""")];
        server.Databases["company_acme"] = "x";
        (await cluster.ReadAsync(Ns, default)).Pods.Add(FakeCluster.Pod("maintenance"));
        foreach (var change in new Func<Task>[] { () => manager.BackUpAsync("acme", default), () => manager.UpgradeAsync("acme", default),
            () => manager.RemoveAsync("acme", new("acme", true), default) })
            Assert.Contains("maintenance pod", (await RefusedAsync(change)).Message);
        Assert.Empty(server.Runs);
        await RunAsync(manager.ResumeAsync("acme", default));
        Assert.Equal(["1.3.0 True"], server.Runs);
    }

    [Fact]
    public async Task AMaintenancePodThatTheOwnerSwitchedOff_IsNotInTheWayWhileItStops()
    {
        Install("1.3.0");
        var stopping = FakeCluster.Pod("maintenance");
        stopping.Metadata.DeletionTimestamp = DateTime.UtcNow;
        (await cluster.ReadAsync(Ns, default)).Pods.Add(stopping);
        Assert.Null((await RunAsync(manager.UpgradeAsync("acme", default))).Error);
    }

    [Fact]
    public async Task AMaintenancePodThatAStoppedBackupLeft_IsSwitchedOff()
    {
        Install("1.4.0");
        await EndAsync(CompanyAction.Backup, "stopped");
        cluster.Revisions[Ns] = [Revision(1, "superseded"), Revision(2, "deployed", "1.1", "1.4.0", MaintenanceOn)];
        (await cluster.ReadAsync(Ns, default)).Pods.Add(FakeCluster.Pod("maintenance"));
        await RunAsync(manager.SuspendAsync("acme", default));
        Assert.Equal(["1.4.0 False"], server.Runs);
    }

    [Fact]
    public async Task WhatAStoppedToolLeftOnTheVolume_IsHandled()
    {
        await SaveAsync("x");
        await SaveAsync("y");
        File.WriteAllText(Path.Combine(folder.FullName, "acme", "z.tar.partial"), "data");
        backups.DeleteUnfinished();
        Assert.Empty(folder.EnumerateFiles("*.partial", SearchOption.AllDirectories));
        // A damaged description must not hide the backup, nor break the list.
        File.WriteAllText(Path.ChangeExtension(backups.PathOf("acme", backups.ListOf("acme")[0].Id)!, ".json"), "");
        Assert.Equal(["unknown", backups.ListOf("acme")[1].Sha256], backups.ListOf("acme").Select(b => b.Sha256));
        Assert.Equal(["acme"], backups.Companies());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Remove_DeletesTheNamespaceLast(bool skipBackup)
    {
        InstallOwn();
        Assert.Null((await RunAsync(manager.RemoveAsync("acme", new("acme", skipBackup), default))).Error);
        string[] backup = skipBackup ? [] : ["helm", "dump", "copy", "helm"];
        Assert.Equal(["open", .. backup, "drop", "delete namespace", "close"], cluster.Steps);
        Assert.Empty(server.Databases);
        Assert.Equal(skipBackup ? 0 : 1, backups.ListOf("acme").Count);
    }

    [Theory]
    [InlineData("dump", true)]
    [InlineData("drop", true)]
    [InlineData("delete namespace", false)]
    public async Task Remove_CanBeRepeated(string step, bool backsUpAgain)
    {
        InstallOwn();
        cluster.FailAt = step;
        Assert.Equal($"{step} failed", (await RunAsync(manager.RemoveAsync("acme", new("acme", false), default))).Error);
        // More than once, because a refusal is saved in the history too.
        for (var i = 0; i < 2 && !backsUpAgain; i++)
            Assert.Contains("half removed", (await RefusedAsync(() => manager.ResumeAsync("acme", default))).Message);
        cluster.Steps.Clear();
        Assert.Null((await RunAsync(manager.RemoveAsync("acme", new("acme", false), default))).Error);
        Assert.Equal(backsUpAgain, cluster.Steps.Contains("dump"));
        Assert.Empty(server.Databases);
        Assert.NotEmpty(backups.ListOf("acme"));
    }

    [Fact]
    public async Task Remove_NeedsASuspendedCompanyAndItsName()
    {
        InstallOwn();
        Assert.Equal(400, (await RefusedAsync(() => manager.RemoveAsync("acme", new("acmee", true), default))).Status);
        InstallOwn(suspended: false);
        Assert.Contains("Suspend", (await RefusedAsync(() => manager.RemoveAsync("acme", new("acme", true), default))).Message);
        Assert.Empty(cluster.Steps);
    }

    [Theory]
    [InlineData(""","database":{"host":"db.example","name":"company_other","user":"company_acme"}""")]
    [InlineData(""","database":{"host":"db.example","name":"company_acme","user":"company_other"}""")]
    [InlineData(""","database":{"host":"other.example","name":"company_acme","user":"company_acme"}""")]
    [InlineData(""","database":{"host":"db.example","port":6432,"name":"company_acme","user":"company_acme"}""")]
    [InlineData("")]
    public async Task Remove_TouchesNoDatabaseThatCouldBelongToSomebodyElse(string values)
    {
        InstallOwn(values);
        Assert.Contains("by hand", (await RefusedAsync(() => manager.RemoveAsync("acme", new("acme", true), default))).Message);
        Assert.Equal(["open", "close"], cluster.Steps);
    }

    [Fact]
    public async Task Remove_StopsBeforeAnythingIsGone_WhenADatabaseWasSetAside()
    {
        InstallOwn();
        server.Others = ["company_acme_old"];
        Assert.Contains("company_acme_old", (await RefusedAsync(() => manager.RemoveAsync("acme", new("acme", true), default))).Message);
        Assert.Equal(["open", "close"], cluster.Steps);
    }

    [Fact]
    public async Task Remove_LeavesTheServerAlone_WhenTheDatabaseIsInTheCluster()
    {
        InstallOwn(""","postgresql":{"enabled":true},"database":{"name":"company_acme","user":"company_acme"}""");
        Assert.Null((await RunAsync(manager.RemoveAsync("acme", new("acme", true), default))).Error);
        Assert.Equal(["open", "delete namespace", "close"], cluster.Steps);
    }

    public void Dispose() => folder.Delete(recursive: true);

    private async Task<Operation> RunAsync(Task<Operation> started) => await history.EndedAsync((await started).Id);

    private async Task EndAsync(CompanyAction action, string? error) =>
        await history.EndAsync((await history.StartAsync("acme", action, null, default)).Id, error, default);

    private Task SaveAsync(string content) => backups.SaveAsync("acme", "1.4.0", async file =>
    {
        var bytes = Encoding.UTF8.GetBytes(content);
        await file.WriteAsync(bytes);
        return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes));
    });

    private void InstallOwn(string values = ""","database":{"host":"db.example","name":"company_acme","user":"company_acme"}""", bool suspended = true)
    {
        Install("1.4.0", suspended);
        cluster.Revisions[Ns] = [Revision(1, "deployed", values: values)];
        server.Databases["company_acme"] = "x";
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
            {"chart":{"metadata":{"name":"tromba-portal","version":"{{version}}"},"values":{"a":1,"policySchema":1},"schema":null,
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
        public readonly List<string> Runs = [];
        public IReadOnlyList<string> Others = [];
        public JsonObject? Values;
        public string? Chart;
        public bool Waited;

        public Task<bool> HasDatabaseAsync(string name, CancellationToken ct) => ExistsAsync(name, ct);

        public Task<IReadOnlyList<string>> OthersOfAsync(string name, CancellationToken ct) => Task.FromResult(Others);

        public Task DropAsync(string name, CancellationToken ct)
        {
            cluster.Step("drop");
            Databases.Remove(name);
            return Task.CompletedTask;
        }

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
            (Values, Waited, Chart) = (values, wait, chart);
            var maintenance = values["maintenance"]?["enabled"]?.GetValue<bool>() ?? false;
            Runs.Add($"{values["image"]?["tag"]} {maintenance}");
            if (cluster.Installs(ns) is { } pods)
            {
                pods.Clear();
                if (maintenance)
                    pods.Add(new() { Metadata = new() { Name = "maintenance-0", Labels = new Dictionary<string, string> { ["app.kubernetes.io/component"] = "maintenance" } },
                        Status = new() { ContainerStatuses = [new() { Ready = true }] } });
            }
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

        public Task<Operation> StartAsync(string company, CompanyAction action, string? version, CancellationToken ct, Guid? rollout = null)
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

    /// <summary>Backups are named by the second.</summary>
    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now += TimeSpan.FromMinutes(1);
    }

    private sealed class Lifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => default;
        public CancellationToken ApplicationStopping => default;
        public CancellationToken ApplicationStopped => default;
        public void StopApplication() { }
    }
}
