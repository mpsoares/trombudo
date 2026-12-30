using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class IntegrationProviderSettingsConfiguration : IEntityTypeConfiguration<IntegrationProviderSettings>
{
    public void Configure(EntityTypeBuilder<IntegrationProviderSettings> builder)
    {
        builder.ToTable("integration_provider", t => t.HasCheckConstraint("ck_integration_provider_singleton", "\"Id\" = 1"));
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Id).ValueGeneratedNever();
        builder.Property(x => x.Provider).HasMaxLength(24).IsRequired();
        builder.Property(x => x.Revision).IsConcurrencyToken();
        builder.Property(x => x.SettingsRevision).IsConcurrencyToken();
        builder.Property(x => x.CentralRepositoryName).HasMaxLength(200);
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
    }
}

public sealed class GitHubProjectBindingConfiguration : IEntityTypeConfiguration<GitHubProjectBinding>
{
    public void Configure(EntityTypeBuilder<GitHubProjectBinding> builder)
    {
        builder.ToTable("github_project_bindings");
        builder.HasKey(x => x.ProjectId);
        builder.Property(x => x.Revision).IsConcurrencyToken();
        builder.Property(x => x.RepositoryName).HasMaxLength(200);
        builder.Property(x => x.IssueTarget).HasMaxLength(12).IsRequired();
        builder.Property(x => x.AutoCreateMinSeverity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.AutoCreateEpssThreshold).HasPrecision(6, 5).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();
        builder.HasOne(x => x.Project).WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class GitHubDeliveryConfiguration : IEntityTypeConfiguration<GitHubDelivery>
{
    public void Configure(EntityTypeBuilder<GitHubDelivery> builder)
    {
        builder.ToTable("github_deliveries");
        builder.HasKey(x => x.DeliveryKey);
        builder.Property(x => x.State).HasMaxLength(24).IsRequired();
        builder.HasIndex(x => x.SubjectIds).HasMethod("gin");
    }
}

public sealed class GitHubPublicConsentConfiguration : IEntityTypeConfiguration<GitHubPublicConsent>
{
    public void Configure(EntityTypeBuilder<GitHubPublicConsent> builder)
    {
        builder.ToTable("github_public_consents");
        builder.HasKey(x => new { x.RepositoryId, x.Operation });
        builder.Property(x => x.Operation).HasMaxLength(16);
        builder.Property(x => x.Actor).IsRequired();
    }
}
