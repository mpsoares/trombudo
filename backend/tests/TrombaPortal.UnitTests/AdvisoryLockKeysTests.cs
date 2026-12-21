using System.Reflection;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class AdvisoryLockKeysTests
{
    [Fact]
    public void AllRegisteredKeys_AreUnique()
    {
        var keys = typeof(AdvisoryLockKeys)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(long))
            .Select(f => (f.Name, Value: (long)f.GetRawConstantValue()!))
            .ToArray();

        Assert.NotEmpty(keys);
        var duplicates = keys.GroupBy(k => k.Value).Where(g => g.Count() > 1).ToArray();
        Assert.Empty(duplicates);
    }

    [Fact]
    public void ReportGenerator_And_AzureDevOpsWorkItem_HaveDistinctKeys()
    {
        Assert.NotEqual(AdvisoryLockKeys.ReportGenerator, AdvisoryLockKeys.AzureDevOpsWorkItem);
        Assert.NotEqual(AdvisoryLockKeys.ReportGenerator, AzureDevOpsConnector.AdvisoryLockKey);
        Assert.Equal(AdvisoryLockKeys.AzureDevOpsWorkItem, AzureDevOpsConnector.AdvisoryLockKey);
        Assert.Equal(AdvisoryLockKeys.ActiveScan, ActiveScanCoordinator.AdvisoryLockKey);
        Assert.Equal(AdvisoryLockKeys.OutboxDispatcher, OutboxDispatcherService.AdvisoryLockKey);
    }
}
