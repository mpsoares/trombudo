using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Bootstrap only runs while no Admin exists, so nobody can get back in after the last active one is gone.</summary>
public sealed class LastAdminRaceTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task TwoAdminsDisabledAtTheSameTime_LeaveOneActive()
    {
        var admins = new[] { NewAdmin("one@portal.test"), NewAdmin("two@portal.test") };
        await SeedAsync([.. admins]);
        using var client = Client(AuthRoles.Admin);

        // Holds both rows, so both requests are past their check, or waiting for it, before either can save.
        await using var sql = new NpgsqlConnection(Connection);
        await sql.OpenAsync();
        await using var transaction = await sql.BeginTransactionAsync();
        await new NpgsqlCommand("SELECT 1 FROM users FOR UPDATE", sql, transaction).ExecuteNonQueryAsync();
        var requests = admins.Select(a => client.PatchAsJsonAsync($"/api/v1/admin/users/{a.Id}", new { isActive = false })).ToArray();
        await WaitUntilBlockedAsync(requests.Length);
        await transaction.CommitAsync();
        var statuses = (await Task.WhenAll(requests)).Select(r => r.StatusCode).Order().ToArray();

        Assert.Equal(1, await WithDbAsync(db => db.Users.CountAsync(u => u.Role == UserRole.Admin && u.IsActive)));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], statuses);
    }

    private async Task WaitUntilBlockedAsync(int count)
    {
        await using var sql = new NpgsqlConnection(Connection);
        await sql.OpenAsync();
        for (var i = 0; i < 300; i++)
        {
            var blocked = (long)(await new NpgsqlCommand(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0", sql).ExecuteScalarAsync())!;
            if (blocked >= count) return;
            await Task.Delay(50);
        }

        Assert.Fail("The requests never waited for the rows.");
    }

    private static User NewAdmin(string email) => new()
    {
        Id = Guid.NewGuid(), Email = email, DisplayName = email, AuthProvider = UserAuthProvider.Local, Role = UserRole.Admin, IsActive = true, PasswordHash = "not-a-hash",
        SecurityStamp = User.NewSecurityStamp(), CreatedAtUtc = DateTimeOffset.UtcNow, UpdatedAtUtc = DateTimeOffset.UtcNow
    };
}
