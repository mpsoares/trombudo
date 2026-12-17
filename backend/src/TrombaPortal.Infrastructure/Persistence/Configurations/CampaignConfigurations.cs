using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class UpgradeCampaignConfiguration : IEntityTypeConfiguration<UpgradeCampaign>
{
    public void Configure(EntityTypeBuilder<UpgradeCampaign> builder)
    {
        builder.ToTable("upgrade_campaigns");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Ecosystem).HasMaxLength(32).IsRequired();
        builder.Property(x => x.PackageName).HasMaxLength(300).IsRequired();
        builder.Property(x => x.PackageKey).HasMaxLength(300).IsRequired();
        builder.Property(x => x.TargetVersion).HasMaxLength(100).IsRequired();
        builder.Property(x => x.DueDate).IsRequired();
        builder.Property(x => x.Notes).HasMaxLength(1000);
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.CreatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();

        // A package has at most one running campaign. Closed campaigns remain as history.
        builder.HasIndex(x => new { x.Ecosystem, x.PackageKey })
            .IsUnique()
            .HasFilter("\"Status\" = 'Active'");
        builder.HasIndex(x => new { x.Status, x.DueDate });
    }
}
