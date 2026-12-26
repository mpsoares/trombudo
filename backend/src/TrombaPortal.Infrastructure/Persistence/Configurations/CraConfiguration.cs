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
