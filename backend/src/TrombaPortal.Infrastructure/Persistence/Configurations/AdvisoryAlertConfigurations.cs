using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class AdvisoryAlertSettingsConfiguration : IEntityTypeConfiguration<AdvisoryAlertSettings>
{
    public void Configure(EntityTypeBuilder<AdvisoryAlertSettings> builder)
    {
        builder.ToTable("advisory_alert_settings");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.MinAlertSeverity).HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}

public sealed class AdvisoryAlertBatchConfiguration : IEntityTypeConfiguration<AdvisoryAlertBatch>
{
    public void Configure(EntityTypeBuilder<AdvisoryAlertBatch> builder)
    {
        builder.ToTable("advisory_alert_batches");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.RecipientEmail).HasMaxLength(256);
        builder.HasIndex(x => x.CreatedAt);
    }
}
