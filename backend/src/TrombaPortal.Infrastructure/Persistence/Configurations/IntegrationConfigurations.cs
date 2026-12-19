using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class OutboxMessageConfiguration : IEntityTypeConfiguration<OutboxMessage>
{
    public void Configure(EntityTypeBuilder<OutboxMessage> builder)
    {
        builder.ToTable("outbox_messages");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.EventType).HasMaxLength(100).IsRequired();
        builder.Property(x => x.DeduplicationKey).HasMaxLength(200);
        builder.Property(x => x.PayloadJson).HasColumnType("jsonb").IsRequired();
        builder.Property(x => x.CreatedAt).IsRequired();
        builder.Property(x => x.NextAttemptAt).IsRequired();
        builder.Property(x => x.LastError).HasMaxLength(2000);
        builder.Property(x => x.TraceParent).HasMaxLength(128);

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => new { x.ProcessedAt, x.NextAttemptAt });
        builder.HasIndex(x => x.DeduplicationKey)
            .IsUnique()
            .HasFilter("\"DeduplicationKey\" IS NOT NULL");
    }
}

public sealed class ProjectTeamsIntegrationConfiguration : IEntityTypeConfiguration<ProjectTeamsIntegration>
{
    public void Configure(EntityTypeBuilder<ProjectTeamsIntegration> builder)
    {
        builder.ToTable("project_teams_integrations");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.WebhookUrl).HasMaxLength(1000).IsRequired();
        builder.Property(x => x.MinimumSeverity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.EpssThreshold).HasPrecision(6, 5).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.ProjectId)
            .IsUnique()
            .AreNullsDistinct(false);
    }
}

public sealed class ProjectAzureDevOpsIntegrationConfiguration : IEntityTypeConfiguration<ProjectAzureDevOpsIntegration>
{
    public void Configure(EntityTypeBuilder<ProjectAzureDevOpsIntegration> builder)
    {
        builder.ToTable("project_azure_devops_integrations");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.OrganizationUrl).HasMaxLength(500).IsRequired();
        builder.Property(x => x.AzureProject).HasMaxLength(200).IsRequired();
        builder.Property(x => x.WorkItemType).HasMaxLength(100).IsRequired();
        builder.Property(x => x.AreaPath).HasMaxLength(300);
        builder.Property(x => x.IterationPath).HasMaxLength(300);
        builder.Property(x => x.PersonalAccessToken).HasMaxLength(500);
        builder.Property(x => x.AutoCreateMinSeverity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.AutoCreateEpssThreshold).HasPrecision(6, 5).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.ProjectId)
            .IsUnique()
            .AreNullsDistinct(false);
    }
}

public sealed class ExecutiveDigestSettingsConfiguration : IEntityTypeConfiguration<ExecutiveDigestSettings>
{
    public void Configure(EntityTypeBuilder<ExecutiveDigestSettings> builder)
    {
        builder.ToTable("executive_digest_settings");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.DayOfWeek).HasConversion<string>().HasMaxLength(20).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();
    }
}
