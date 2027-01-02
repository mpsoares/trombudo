using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class RolloutTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 2, 1, 30, 0, TimeSpan.Zero);
    private static readonly ReleasePin Pin = new("1.2.3", "digest");
    private static readonly UpgradePlan Plan = new(Guid.NewGuid(), Pin, Now.AddMinutes(-30), Now.AddMinutes(30),
        [new(new("one", "1.1.0", "Beta"), "a"), new(new("two", "1.0.0", "Stable"), "b")]);

    private static Operation Attempt(string name, OperationResult result) =>
        new(1, name, CompanyAction.Upgrade, Pin.Version, Now, null, result, null);

    [Theory]
    [InlineData(OperationResult.Running)]
    [InlineData(OperationResult.Failed)]
    [InlineData(OperationResult.Interrupted)]
    public void CanaryMustSucceed(OperationResult result)
    {
        var status = RolloutPlanner.Evaluate(Plan, [Attempt("one", result)], Pin, Now);
        Assert.Null(status.Next);
        Assert.Equal(result.ToString(), status.State);
    }

    [Fact]
    public void RestartSkipsCompletedAndShowsInterrupted()
    {
        var restored = JsonSerializer.Deserialize<UpgradePlan>(JsonSerializer.Serialize(Plan))!;
        var done = Attempt("one", OperationResult.Succeeded);
        Assert.Equal("two", RolloutPlanner.Evaluate(restored, [done], Pin, Now).Next);
        var status = RolloutPlanner.Evaluate(restored, [done, Attempt("two", OperationResult.Interrupted)], Pin, Now);
        Assert.Null(status.Next);
        Assert.Equal("Interrupted", status.State);
        Assert.Equal(OperationResult.Succeeded, status.Attempts[0].Result);
    }

    [Fact]
    public async Task IsolatedPostgresRestartKeepsResultsAndRejectsDuplicateSteps()
    {
        // Only a disposable, loopback-only server provisioned for this test.
        if (!int.TryParse(Environment.GetEnvironmentVariable("ROLLOUT_TEST_PORT"), out var port)) return;
        var settings = new ManagementSettings("127.0.0.1", port, "postgres",
            Environment.GetEnvironmentVariable("ROLLOUT_TEST_PASSWORD")!, "Disable", null, new(), "");
        await using (var history = new PostgresHistory(settings))
        {
            await history.PrepareAsync(default);
            await history.AddAsync(Plan, default);
            var first = await history.StartAsync("one", CompanyAction.Upgrade, Pin.Version, default, Plan.Id);
            await Assert.ThrowsAsync<OperationRunningException>(() =>
                history.StartAsync("one", CompanyAction.Backup, null, default));
            await history.EndAsync(first.Id, null, default);
            await Assert.ThrowsAsync<OperationRunningException>(() =>
                history.StartAsync("one", CompanyAction.Upgrade, Pin.Version, default, Plan.Id));
            await history.StartAsync("two", CompanyAction.Upgrade, Pin.Version, default, Plan.Id);
        }
        await using var restarted = new PostgresHistory(settings);
        await restarted.PrepareAsync(default);
        var restored = Assert.Single(await restarted.PlansAsync(Plan.Id, default));
        var attempts = await restarted.AttemptsAsync(restored.Id, default);
        Assert.Equal(OperationResult.Succeeded, attempts.Single(o => o.Company == "one").Result);
        Assert.Equal("Interrupted", RolloutPlanner.Evaluate(restored, attempts, Pin, Now).State);
    }

    [Fact]
    public void WindowAndPinAreCheckedBeforeEachStep()
    {
        Assert.Equal("one", RolloutPlanner.Evaluate(Plan, [], Pin, Plan.Start).Next);
        Assert.Null(RolloutPlanner.Evaluate(Plan, [], Pin, Plan.Start.AddSeconds(-1)).Next);
        Assert.Null(RolloutPlanner.Evaluate(Plan, [], Pin, Plan.End).Next);
        Assert.Null(RolloutPlanner.Evaluate(Plan, [], Pin with { ChartSha256 = "new" }, Now).Next);
    }

    [Theory]
    [InlineData("1.2.3", true)]
    [InlineData("1.2.4", false)]
    [InlineData("latest", false)]
    public void PackageAndImageMustMatch(string image, bool accepted)
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var file = File.Create(path))
            using (var zip = new GZipStream(file, CompressionMode.Compress))
            using (var tar = new TarWriter(zip))
            {
                var metadata = $"name: tromba-portal\nversion: 1.2.3\nappVersion: {image}\n";
                using var data = new MemoryStream(Encoding.UTF8.GetBytes(metadata));
                tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, "tromba-portal/Chart.yaml") { DataStream = data });
            }
            Assert.Equal(accepted, ReleasePin.Read(new("1.2.3", path)) != null);
        }
        finally { File.Delete(path); }
    }
}
