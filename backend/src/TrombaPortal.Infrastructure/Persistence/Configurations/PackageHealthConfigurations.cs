using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class PackageHealthConfiguration : IEntityTypeConfiguration<PackageHealth>
{
    public void Configure(EntityTypeBuilder<PackageHealth> builder)
    {
        builder.ToTable("package_health", t =>
        {
            t.HasCheckConstraint(
                "ck_package_health_registry_status",
                "\"RegistryStatus\" IN ('Ok', 'NotFound', 'VersionNotFound', 'Error')");
        });
        builder.HasKey(x => x.PackageId);

        builder.Property(x => x.RegistryStatus)
            .HasConversion<string>()
            .HasMaxLength(24)
            .IsRequired();
        builder.Property(x => x.IsDeprecated).HasDefaultValue(false).IsRequired();
        builder.Property(x => x.DeprecationMessage).HasMaxLength(500);
        builder.Property(x => x.DeprecationReasons).HasColumnType("text[]");
        builder.Property(x => x.AlternativePackage).HasMaxLength(256);
        builder.Property(x => x.IsUnlisted).HasDefaultValue(false).IsRequired();
        builder.Property(x => x.LatestVersion).HasMaxLength(128);
        builder.Property(x => x.TyposquatOf).HasMaxLength(256);
        builder.Property(x => x.CheckedAt).IsRequired();
        builder.Property(x => x.LastError).HasMaxLength(500);

        builder.HasOne(x => x.Package)
            .WithOne(p => p.Health)
            .HasForeignKey<PackageHealth>(x => x.PackageId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.CheckedAt);
        builder.HasIndex(x => x.PackageId, "IX_package_health_PackageId_deprecated")
            .HasFilter("\"IsDeprecated\"");
        builder.HasIndex(x => x.PackageId, "IX_package_health_PackageId_unlisted")
            .HasFilter("\"IsUnlisted\"");
        builder.HasIndex(x => x.PackageId, "IX_package_health_PackageId_typosquat")
            .HasFilter("\"TyposquatOf\" IS NOT NULL");
        builder.HasIndex(x => x.LatestPublishedAt);
    }
}

public sealed class PackageHealthSettingsConfiguration : IEntityTypeConfiguration<PackageHealthSettings>
{
    public void Configure(EntityTypeBuilder<PackageHealthSettings> builder)
    {
        builder.ToTable("package_health_settings", t =>
        {
            t.HasCheckConstraint(
                "ck_package_health_settings_abandoned_days",
                "\"AbandonedAfterDays\" >= 90 AND \"AbandonedAfterDays\" <= 3650");
        });
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Enabled).HasDefaultValue(true).IsRequired();
        builder.Property(x => x.AbandonedAfterDays).HasDefaultValue(730).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}
