using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class PackageScoreConfiguration : IEntityTypeConfiguration<PackageScore>
{
    public void Configure(EntityTypeBuilder<PackageScore> builder)
    {
        builder.ToTable("package_scores", t => t.HasCheckConstraint("ck_package_scores_status", "\"Status\" IN ('Ok', 'Partial', 'NotFound', 'Error')"));
        builder.HasKey(x => x.PackageId);
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(24).IsRequired();
        builder.Property(x => x.ScorecardScore).HasPrecision(4, 2);
        builder.Property(x => x.SourceRepoUrl).HasMaxLength(500);
        builder.Property(x => x.SourcesJson).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb").IsRequired();
        builder.Property(x => x.FactorsJson).HasColumnType("jsonb").HasDefaultValueSql("'{}'::jsonb").IsRequired();
        builder.Property(x => x.LastError).HasMaxLength(500);
        builder.HasOne(x => x.Package).WithOne(p => p.Score).HasForeignKey<PackageScore>(x => x.PackageId).OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(x => x.CheckedAt);
        builder.HasIndex(x => x.OverallScore);
        builder.HasIndex(x => x.SecurityScore);
    }
}

public sealed class PackageScoreSettingsConfiguration : IEntityTypeConfiguration<PackageScoreSettings>
{
    public void Configure(EntityTypeBuilder<PackageScoreSettings> builder)
    {
        builder.ToTable("package_score_settings");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Enabled).HasDefaultValue(true).IsRequired();
        builder.Property(x => x.DepsDevEnabled).HasDefaultValue(true).IsRequired();
        builder.Property(x => x.RegistryDownloadsEnabled).HasDefaultValue(true).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}
