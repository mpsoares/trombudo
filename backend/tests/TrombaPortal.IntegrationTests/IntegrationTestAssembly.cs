using System.Runtime.CompilerServices;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace TrombaPortal.IntegrationTests;

internal static class IntegrationTestAssembly
{
    [ModuleInitializer]
    internal static void ConfigureTestHost()
    {
        // No test may call NVD or EUVD. A test that needs them enables them with a handler of its own.
        Environment.SetEnvironmentVariable("Scanning__NvdEnabled", "false");
        Environment.SetEnvironmentVariable("Scanning__EuvdEnabled", "false");

        if (Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") != "Testing")
            return;

        // Only migrate an explicitly supplied test database, never the API's local default.
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ConnectionStrings__DefaultConnection")))
            throw new InvalidOperationException("Set ConnectionStrings__DefaultConnection to a disposable PostgreSQL database.");

        // The role-header fixtures require Development. Production guard tests override the host environment.
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Development");
        Environment.SetEnvironmentVariable("Database__AutoMigrate", "true");
    }
}
