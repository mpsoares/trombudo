using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class RegionTests : IDisposable
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private readonly Clock clock = new();
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("regions-");

    private RegionExchange Service(string id, params string[] peers) =>
        new(new(id, id, [id], [id], "Starter", 60, peers),
            new("", "", "", "", null, "", "", folder.FullName), clock)
        { KeysDirectory = folder.FullName + Path.DirectorySeparatorChar };

    private async Task<SignedRegion> Export(string id)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(Path.Combine(folder.FullName, "signing.pem"), key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(Path.Combine(folder.FullName, id + ".public.pem"), key.ExportSubjectPublicKeyInfoPem());
        var cluster = new FakeCluster().With("company-acme", () => throw new UnauthorizedAccessException());
        (await cluster.NamespacesAsync(default)).Single().Metadata.Uid = Guid.NewGuid().ToString();
        var result = await Service(id).ExportAsync(cluster, new(cluster, clock, NullLogger<CompanyReader>.Instance, "1.0.0"), default);
        return JsonSerializer.Deserialize<SignedRegion>(JsonSerializer.Serialize(result, JsonSerializerOptions.Web), JsonSerializerOptions.Web)!;
    }

    [Fact]
    public async Task SameSlugStaysSeparateAndExpiredSnapshotsNeverFailOver()
    {
        var service = Service("local", "west", "east");
        service.Import(await Export("west"));
        Assert.Equal("Unknown", service.View().Observations[1].Status);
        clock.Now = clock.Now.AddMinutes(30);
        service.Import(await Export("east"));
        clock.Now = clock.Now.AddMinutes(30);
        var rows = Service("local", "west", "east").View().Observations;
        Assert.Equal(["Stale", "Current"], rows.Select(x => x.Status));
        Assert.Equal(["west", "east"], rows.Select(x => x.Region));
        Assert.All(rows, row => Assert.Equal("acme", Assert.Single(row.Installations).Slug));
        Assert.NotEqual(rows[0].Installations[0].Uid, rows[1].Installations[0].Uid);
        File.Delete(Path.Combine(folder.FullName, "east.public.pem"));
        Assert.Equal(["Stale", "Unavailable"], service.View().Observations.Select(x => x.Status));
    }

    [Fact]
    public async Task RejectsWrongSignerTamperingReplayFutureAndStaleSnapshots()
    {
        var service = Service("local", "west", "east");
        var west = await Export("west");
        await Export("east");
        Assert.Throws<ManagementException>(() => service.Import(west with { Snapshot = west.Snapshot with { Region = "east" } }));
        Assert.Throws<ManagementException>(() => service.Import(west with { Signature = "invalid" }));
        Assert.Throws<ManagementException>(() => Service("local").Import(west));
        clock.Now = clock.Now.AddMinutes(-1);
        Assert.Throws<ManagementException>(() => service.Import(west));
        clock.Now = clock.Now.AddMinutes(1);
        service.Import(west);
        Assert.Throws<ManagementException>(() => service.Import(west));
        Assert.Equal("Current", service.View().Observations[0].Status);
        clock.Now = clock.Now.AddMinutes(60);
        Assert.Throws<ManagementException>(() => service.Import(west));
    }

    public void Dispose() => folder.Delete(true);
}
