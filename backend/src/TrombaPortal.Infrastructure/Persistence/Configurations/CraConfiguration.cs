using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class ProductConfiguration : IEntityTypeConfiguration<Product>
{
    public void Configure(EntityTypeBuilder<Product> builder)
    {
        // The migration adds a unique index on the name in lower case, which EF cannot describe.
        builder.ToTable("products");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Name).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Manufacturer).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Scope).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.ScopeReason).HasMaxLength(2000);
        builder.Property(x => x.Version).IsConcurrencyToken();
    }
}

public sealed class ProductProjectConfiguration : IEntityTypeConfiguration<ProductProject>
{
    public void Configure(EntityTypeBuilder<ProductProject> builder)
    {
        builder.ToTable("product_projects");
        builder.HasKey(x => new { x.ProductId, x.ProjectId });
        builder.HasOne(x => x.Product).WithMany(x => x.Projects).HasForeignKey(x => x.ProductId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(x => x.Project).WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class CraCaseConfiguration : IEntityTypeConfiguration<CraCase>
{
    public void Configure(EntityTypeBuilder<CraCase> builder)
    {
        builder.ToTable("cra_cases");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Number).UseIdentityAlwaysColumn();
        builder.HasIndex(x => x.Number).IsUnique();
        builder.Property(x => x.Kind).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.Title).HasMaxLength(255).IsRequired();
        builder.Property(x => x.AdvisoryId).HasMaxLength(200);
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.Decision).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.DecisionReason).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.DecisionNote).HasMaxLength(4000);
        builder.Property(x => x.Fields).HasColumnName("FieldsJson").HasColumnType("jsonb").HasConversion(
            v => JsonSerializer.Serialize(v, JsonSerializerOptions.Default),
            v => JsonSerializer.Deserialize<Dictionary<string, string>>(v, JsonSerializerOptions.Default)!,
            new ValueComparer<Dictionary<string, string>>(
                (a, b) => a!.Count == b!.Count && !a.Except(b).Any(),
                v => v.Aggregate(0, (hash, pair) => hash ^ pair.GetHashCode()),
                v => new(v)));
        builder.Property(x => x.Version).IsConcurrencyToken();
        builder.HasOne(x => x.Product).WithMany().HasForeignKey(x => x.ProductId).OnDelete(DeleteBehavior.Restrict);
        builder.HasMany(x => x.Steps).WithOne().HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Restrict);
        builder.HasIndex(x => new { x.ProductId, x.AdvisoryId }).IsUnique().HasFilter("\"Status\" <> 'Closed'");
    }
}

public sealed class CraCaseStepConfiguration : IEntityTypeConfiguration<CraCaseStep>
{
    public void Configure(EntityTypeBuilder<CraCaseStep> builder)
    {
        builder.ToTable("cra_case_steps");
        builder.HasKey(x => new { x.CaseId, x.Step });
        builder.Property(x => x.Step).HasConversion<string>().HasMaxLength(50);
        builder.Property(x => x.Reference).HasMaxLength(200);
        builder.Property(x => x.NotDoneReason).HasMaxLength(2000);
    }
}

public sealed class CraCaseEventConfiguration : IEntityTypeConfiguration<CraCaseEvent>
{
    public void Configure(EntityTypeBuilder<CraCaseEvent> builder)
    {
        builder.ToTable("cra_case_events");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.By).HasMaxLength(320).IsRequired();
        builder.Property(x => x.Action).HasMaxLength(50).IsRequired();
        builder.Property(x => x.DetailsJson).HasColumnType("jsonb").IsRequired();
        builder.HasOne<CraCase>().WithMany().HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Restrict);
        builder.HasIndex(x => new { x.CaseId, x.At });
    }
}

public sealed class ReleaseConfiguration : IEntityTypeConfiguration<Release>
{
    public void Configure(EntityTypeBuilder<Release> builder)
    {
        builder.ToTable("releases");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Version).HasMaxLength(100).IsRequired();
        builder.Property(x => x.SupportReason).HasMaxLength(2000);
        // Of two withdrawals at the same time, the second one is refused.
        builder.Property(x => x.WithdrawnAt).IsConcurrencyToken();
        builder.Property(x => x.WithdrawnReason).HasMaxLength(2000);
        builder.Property(x => x.CreatedBy).HasMaxLength(256).IsRequired();
        builder.HasIndex(x => new { x.ProductId, x.Version }).IsUnique();
        // Releases have to be kept, so nothing they consist of can be deleted.
        builder.HasOne(x => x.Product).WithMany().HasForeignKey(x => x.ProductId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class ReleaseProjectConfiguration : IEntityTypeConfiguration<ReleaseProject>
{
    public void Configure(EntityTypeBuilder<ReleaseProject> builder)
    {
        builder.ToTable("release_projects");
        builder.HasKey(x => new { x.ReleaseId, x.ProjectId });
        builder.Property(x => x.CommitSha).HasMaxLength(64);
        builder.Property(x => x.UploadSha256).HasMaxLength(64);
        builder.Property(x => x.UploadFileName).HasMaxLength(255);
        builder.Property(x => x.SbomJson).HasColumnType("text").IsRequired();
        builder.Property(x => x.SbomSha256).HasMaxLength(64).IsRequired();
        builder.HasOne(x => x.Release).WithMany(x => x.Projects).HasForeignKey(x => x.ReleaseId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne(x => x.Project).WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class ReleasePackageConfiguration : IEntityTypeConfiguration<ReleasePackage>
{
    public void Configure(EntityTypeBuilder<ReleasePackage> builder)
    {
        builder.ToTable("release_packages");
        builder.HasKey(x => new { x.ReleaseId, x.ProjectId, x.PackageId });
        builder.Property(x => x.License).HasMaxLength(200);
        builder.HasOne<ReleaseProject>().WithMany().HasForeignKey(x => new { x.ReleaseId, x.ProjectId }).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<Package>().WithMany().HasForeignKey(x => x.PackageId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class ReleaseFindingConfiguration : IEntityTypeConfiguration<ReleaseFinding>
{
    public void Configure(EntityTypeBuilder<ReleaseFinding> builder)
    {
        builder.ToTable("release_findings");
        builder.HasKey(x => new { x.ReleaseId, x.PackageId, x.AdvisoryId });
        builder.Property(x => x.Severity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.HasOne(x => x.Release).WithMany().HasForeignKey(x => x.ReleaseId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne(x => x.Package).WithMany().HasForeignKey(x => x.PackageId).OnDelete(DeleteBehavior.Restrict);
    }
}
