using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class ReportArtifactConfiguration : IEntityTypeConfiguration<ReportArtifact>
{
    public void Configure(EntityTypeBuilder<ReportArtifact> builder)
    {
        builder.ToTable("report_artifacts", t =>
        {
            t.HasCheckConstraint(
                "ck_report_artifacts_status",
                "\"Status\" IN ('Pending', 'Running', 'Completed', 'Failed', 'Expired')");
        });
        builder.HasKey(x => x.Id);

        builder.Property(x => x.ReportType).HasMaxLength(64).IsRequired();
        builder.Property(x => x.Format).HasMaxLength(32).IsRequired();
        builder.Property(x => x.Title).HasMaxLength(200).IsRequired();
        builder.Property(x => x.ScopeJson).HasColumnType("jsonb").IsRequired();
        builder.Property(x => x.SourceRevision).HasMaxLength(128);
        builder.Property(x => x.AssessmentId).HasMaxLength(128);
        builder.Property(x => x.Status).HasMaxLength(24).IsRequired();
        builder.Property(x => x.StoragePath).HasMaxLength(256);
        builder.Property(x => x.ContentType).HasMaxLength(128);
        builder.Property(x => x.FileName).HasMaxLength(200);
        builder.Property(x => x.ErrorMessage).HasMaxLength(500);
        builder.Property(x => x.RequestedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.ExpiresAtUtc).IsRequired();
        builder.Property(x => x.CreatedAtUtc).IsRequired();

        builder.HasOne<Project>()
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.SetNull);

        builder.HasIndex(x => new { x.Status, x.CreatedAtUtc });
        builder.HasIndex(x => new { x.Status, x.ExpiresAtUtc });
        builder.HasIndex(x => new { x.ProjectId, x.CreatedAtUtc });
        builder.HasIndex(x => x.CreatedAtUtc);
    }
}

public sealed class ReportSettingsConfiguration : IEntityTypeConfiguration<ReportSettings>
{
    public void Configure(EntityTypeBuilder<ReportSettings> builder)
    {
        builder.ToTable("report_settings", t =>
        {
            t.HasCheckConstraint("ck_report_settings_retention_days", "\"RetentionDays\" >= 1 AND \"RetentionDays\" <= 365");
        });
        builder.HasKey(x => x.Id);

        builder.Property(x => x.RetentionDays).HasDefaultValue(30).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}
