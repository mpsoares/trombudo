using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence;

internal static class ResourceAdmission
{
    // Transaction locks are scoped to this PostgreSQL database. The second key is the slot.
    public static async Task TakeSlotAsync(TrombaDbContext db, IResourcePolicy? policy, CancellationToken ct)
    {
        if (policy == null) return;
        var limits = policy.Limits;
        if (limits?.MonthlyUploads is int maximum && (maximum == 0 || await db.Database.SqlQueryRaw<long>("""
                SELECT accepted_uploads AS "Value" FROM resource_quota_months
                WHERE month = date_trunc('month', statement_timestamp() AT TIME ZONE 'UTC')::date
                """).SingleOrDefaultAsync(ct) >= maximum))
            policy.Reject("monthly uploads");
        if (limits?.ConcurrentUploads is not int slots) return;
        var acquired = await db.Database.SqlQuery<bool>($"""
            SELECT EXISTS (
                SELECT 1 FROM generate_series(1, {slots}) slot
                WHERE pg_try_advisory_xact_lock(76192, slot)
            ) AS "Value"
            """).SingleAsync(ct);
        if (!acquired) policy.Reject("simultaneous uploads");
    }

    // Detect changes once, including reactivation. Large uploads can track thousands of rows.
    public static (int Projects, int Users, int Integrations) Growth(TrombaDbContext db)
    {
        int projects = 0, users = 0, integrations = 0;
        foreach (var entry in db.ChangeTracker.Entries())
        {
            if (entry.State is not (EntityState.Added or EntityState.Modified)) continue;
            bool Activated(string field) => entry.State == EntityState.Added || entry.OriginalValues.GetValue<bool>(field) == false;
            switch (entry.Entity)
            {
                case Project when entry.State == EntityState.Added:
                    projects++;
                    break;
                case User { IsActive: true } when Activated(nameof(User.IsActive)):
                    users++;
                    break;
                case ProjectTeamsIntegration { Enabled: true } when Activated(nameof(ProjectTeamsIntegration.Enabled)):
                case ProjectAzureDevOpsIntegration { Enabled: true } when Activated(nameof(ProjectAzureDevOpsIntegration.Enabled)):
                    integrations++;
                    break;
            }
        }
        return (projects, users, integrations);
    }

    public static async Task CheckAsync(TrombaDbContext db, IResourcePolicy policy,
        (int Projects, int Users, int Integrations) growth, CancellationToken ct)
    {
        var limits = policy.Limits;
        var (projects, users, integrations) = growth;
        if (limits != null)
        {
            await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(76191, 1)", ct);
            if (projects > 0 && limits.Projects is int p && await db.Projects.LongCountAsync(ct) + projects > p)
                policy.Reject("projects");
            if (users > 0 && limits.ActiveUsers is int u && await db.Users.LongCountAsync(x => x.IsActive, ct) + users > u)
                policy.Reject("active users");
            if (integrations > 0 && limits.Integrations is int i &&
                await db.ProjectTeamsIntegrations.LongCountAsync(x => x.Enabled, ct) +
                await db.ProjectAzureDevOpsIntegrations.LongCountAsync(x => x.Enabled, ct) + integrations > i)
                policy.Reject("enabled integrations");
        }
    }

    // Debit immediately before commit so concurrent ingestions do not hold the monthly row while processing.
    public static async Task RecordUploadAsync(TrombaDbContext db, IResourcePolicy? policy, CancellationToken ct)
    {
        if (policy?.Managed != true) return;
        var maximum = policy.Limits?.MonthlyUploads ?? long.MaxValue;
        if (maximum == 0) policy.Reject("monthly uploads");
        var affected = await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO resource_quota_months (month, accepted_uploads)
            VALUES (date_trunc('month', statement_timestamp() AT TIME ZONE 'UTC')::date, 1)
            ON CONFLICT (month) DO UPDATE
            SET accepted_uploads = resource_quota_months.accepted_uploads + EXCLUDED.accepted_uploads
            WHERE resource_quota_months.accepted_uploads < {maximum}
            """, ct);
        if (affected == 0) policy.Reject("monthly uploads");
    }
}
