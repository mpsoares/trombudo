using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Both selectors null means organization-wide. Missing overrides inherit, null hours turn off a clock.</summary>
public sealed class SlaPolicyEntry
{
    public Guid Id { get; set; }
    public Guid? ProjectId { get; set; }
    public ProjectCriticalityTier? Tier { get; set; }
    public SlaCondition Condition { get; set; }
    public int? RemediationHours { get; set; }
    public int WarningBeforePercent { get; set; }
    public UnreachableBehavior Unreachable { get; set; }
    public int? UnreachableHours { get; set; }
    public string UpdatedBy { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; }

    public SlaRule ToRule() => new(Condition, RemediationHours, ProjectId, Tier,
        WarningBeforePercent, Unreachable, UnreachableHours);

    public static async Task<SlaPolicy> LoadAsync(TrombaDbContext db, CancellationToken ct)
    {
        var entries = await db.Set<SlaPolicyEntry>().AsNoTracking().ToListAsync(ct);
        return new SlaPolicy(entries.Select(entry => entry.ToRule()));
    }
}

internal sealed class SlaPolicyConfiguration : IEntityTypeConfiguration<SlaPolicyEntry>
{
    public void Configure(EntityTypeBuilder<SlaPolicyEntry> builder)
    {
        builder.ToTable("sla_policies", table =>
        {
            table.HasCheckConstraint("ck_sla_one_scope", "\"ProjectId\" IS NULL OR \"Tier\" IS NULL");
            table.HasCheckConstraint("ck_sla_kev", "\"Condition\" <> 'Kev' OR (\"RemediationHours\" IS NOT NULL AND \"Unreachable\" = 'Default')");
            table.HasCheckConstraint("ck_sla_hours", "\"RemediationHours\" > 0 AND \"WarningBeforePercent\" BETWEEN 1 AND 100");
        });
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Tier).HasConversion<string>().HasMaxLength(32);
        builder.Property(e => e.Condition).HasConversion<string>().HasMaxLength(32);
        builder.Property(e => e.Unreachable).HasConversion<string>().HasMaxLength(32);
        builder.Property(e => e.UpdatedBy).HasMaxLength(320);
        builder.HasOne<Project>().WithMany().HasForeignKey(e => e.ProjectId).OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(e => new { e.ProjectId, e.Tier, e.Condition }).IsUnique().AreNullsDistinct(false);
    }
}
