using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class LicensePolicyConfiguration : IEntityTypeConfiguration<LicensePolicy>
{
    public void Configure(EntityTypeBuilder<LicensePolicy> builder)
    {
        builder.ToTable("license_policies");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.SpdxId).HasMaxLength(100).IsRequired();
        builder.Property(x => x.Decision).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.Reason).HasMaxLength(1000);
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => new { x.ProjectId, x.SpdxId })
            .IsUnique()
            .AreNullsDistinct(false);
    }
}

public sealed class SuppressionConfiguration : IEntityTypeConfiguration<Suppression>
{
    public void Configure(EntityTypeBuilder<Suppression> builder)
    {
        builder.ToTable("suppressions");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.TargetType).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.TargetValue).HasMaxLength(300).IsRequired();
        builder.Property(x => x.ReasonType).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.Justification).HasMaxLength(2000).IsRequired();
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.ExpiresAt).IsRequired();
        builder.Property(x => x.RequestedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.RequestedFromBranch).HasMaxLength(200);
        builder.Property(x => x.ReviewedBy).HasMaxLength(200);
        builder.Property(x => x.ReviewComment).HasMaxLength(1000);

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne<User>().WithMany().HasForeignKey(x => x.RequestedByUserId).OnDelete(DeleteBehavior.SetNull);

        builder.HasIndex(x => new { x.ProjectId, x.Status, x.ExpiresAt });
    }
}

public sealed class AuditLogConfiguration : IEntityTypeConfiguration<AuditLog>
{
    public void Configure(EntityTypeBuilder<AuditLog> builder)
    {
        builder.ToTable("audit_logs");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Actor).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Action).HasMaxLength(100).IsRequired();
        builder.Property(x => x.EntityType).HasMaxLength(100).IsRequired();
        builder.Property(x => x.EntityId).HasMaxLength(100).IsRequired();
        builder.Property(x => x.DetailsJson).HasColumnType("jsonb").IsRequired();
        builder.Property(x => x.Timestamp).IsRequired();

        builder.HasIndex(x => x.Timestamp);
        builder.HasIndex(x => new { x.EntityType, x.EntityId });
        builder.HasIndex(x => x.Actor);
    }
}

public sealed class ApiKeyConfiguration : IEntityTypeConfiguration<ApiKey>
{
    public void Configure(EntityTypeBuilder<ApiKey> builder)
    {
        builder.ToTable("api_keys", t =>
        {
            t.HasCheckConstraint("ck_api_keys_scope", "\"Scope\" IN ('Full', 'VendorIngest')");
            t.HasCheckConstraint("ck_api_keys_vendor_scoped", "\"Scope\" <> 'VendorIngest' OR \"ProjectId\" IS NOT NULL");
        });
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Name).HasMaxLength(150).IsRequired();
        builder.Property(x => x.KeyPrefix).HasMaxLength(20).IsRequired();
        builder.Property(x => x.KeyHash).HasMaxLength(64).IsRequired();
        builder.Property(x => x.Scope).HasConversion<string>().HasMaxLength(24).IsRequired().HasDefaultValue(ApiKeyScope.Full);
        builder.Property(x => x.CreatedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.CreatedAt).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.KeyHash).IsUnique();
    }
}

public sealed class LicenseIdentificationRuleConfiguration : IEntityTypeConfiguration<LicenseIdentificationRule>
{
    public void Configure(EntityTypeBuilder<LicenseIdentificationRule> builder)
    {
        builder.ToTable("license_identification_rules");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Ecosystem).HasMaxLength(50).IsRequired();
        builder.Property(x => x.NamePattern).HasMaxLength(300).IsRequired();
        builder.Property(x => x.VersionPattern).HasMaxLength(150);
        builder.Property(x => x.LicenseId).HasMaxLength(100).IsRequired();
        builder.Property(x => x.Category).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.Reason).HasMaxLength(1000).IsRequired();
        builder.Property(x => x.Reference).HasMaxLength(500);
        builder.Property(x => x.CreatedBy).HasMaxLength(200).IsRequired();

        builder.HasIndex(x => new { x.Ecosystem, x.NamePattern, x.VersionPattern })
            .IsUnique()
            .AreNullsDistinct(false);
    }
}

public sealed class PackageDecisionConfiguration : IEntityTypeConfiguration<PackageDecision>
{
    public void Configure(EntityTypeBuilder<PackageDecision> builder)
    {
        builder.ToTable("package_decisions");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Ecosystem).HasMaxLength(50).IsRequired();
        builder.Property(x => x.NamePattern).HasMaxLength(300).IsRequired();
        builder.Property(x => x.VersionPattern).HasMaxLength(150);
        builder.Property(x => x.Decision).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.LicensesAtReview).HasColumnType("text[]").IsRequired();
        builder.Property(x => x.Notes).HasMaxLength(2000);
        builder.Property(x => x.EvidenceRef).HasMaxLength(500);
        builder.Property(x => x.ReviewedBy).HasMaxLength(200).IsRequired();
        builder.Property(x => x.RevokedBy).HasMaxLength(200);

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        // One decision in force per selector and scope; replaced and revoked ones stay as history.
        builder.HasIndex(x => new { x.ProjectId, x.Ecosystem, x.NamePattern, x.VersionPattern })
            .IsUnique()
            .AreNullsDistinct(false)
            .HasFilter("\"RevokedAt\" IS NULL");
    }
}
