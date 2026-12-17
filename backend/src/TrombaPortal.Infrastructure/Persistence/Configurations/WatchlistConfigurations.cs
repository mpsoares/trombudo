using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class WatchlistRuleConfiguration : IEntityTypeConfiguration<WatchlistRule>
{
    public void Configure(EntityTypeBuilder<WatchlistRule> builder)
    {
        builder.ToTable("watchlist_rules");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Keyword).HasMaxLength(100).IsRequired();
        builder.Property(x => x.MinSeverity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.TargetAreaPath).HasMaxLength(400);
        builder.Property(x => x.TargetTags).HasMaxLength(400);
        builder.Property(x => x.CreatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();

        builder.HasIndex(x => x.IsEnabled);
    }
}

public sealed class SystemAdvisoryConfiguration : IEntityTypeConfiguration<SystemAdvisory>
{
    public void Configure(EntityTypeBuilder<SystemAdvisory> builder)
    {
        builder.ToTable("system_advisories");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.ExternalId).HasMaxLength(100).IsRequired();
        builder.Property(x => x.Title).HasMaxLength(300).IsRequired();
        builder.Property(x => x.Summary).HasMaxLength(2000);
        builder.Property(x => x.Vendor).HasMaxLength(200);
        builder.Property(x => x.Product).HasMaxLength(200);
        builder.Property(x => x.Severity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.CvssScore).HasPrecision(3, 1);
        builder.Property(x => x.Source).HasMaxLength(50).IsRequired();
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.Notes).HasMaxLength(4000);
        builder.Property(x => x.WorkItemId).HasMaxLength(100);
        builder.Property(x => x.WorkItemUrl).HasMaxLength(1000);
        builder.Property(x => x.MatchedKeyword).HasMaxLength(100).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();

        builder.HasOne(x => x.MatchedRule)
            .WithMany()
            .HasForeignKey(x => x.MatchedRuleId)
            .OnDelete(DeleteBehavior.SetNull);

        // One row per advisory id: repeated syncs must never create a second record, ticket or alert.
        builder.HasIndex(x => x.ExternalId).IsUnique();
        builder.HasIndex(x => new { x.Status, x.FirstSeenAt });
    }
}
