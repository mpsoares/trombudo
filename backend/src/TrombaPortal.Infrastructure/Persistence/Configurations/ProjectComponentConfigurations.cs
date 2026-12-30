using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class ProjectComponentConfiguration : IEntityTypeConfiguration<ProjectComponent>
{
    public void Configure(EntityTypeBuilder<ProjectComponent> builder)
    {
        builder.ToTable("project_components");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Path).HasMaxLength(1024).IsRequired();
        builder.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.Ecosystem).HasMaxLength(32);
        builder.Property(x => x.Name).HasMaxLength(256).IsRequired();
        builder.Property(x => x.SolutionPaths).HasColumnType("text[]").IsRequired();
        builder.Property(x => x.WorkspaceRoot).HasMaxLength(1024);
        builder.Property(x => x.SuggestedClassification)
            .HasConversion<string>()
            .HasMaxLength(16)
            .IsRequired()
            .HasDefaultValue(ComponentClassification.Production)
            .HasSentinel((ComponentClassification)(-1));
        builder.Property(x => x.SuggestedReason).HasMaxLength(128);
        builder.Property(x => x.ClassificationOverride).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.OverrideReason).HasMaxLength(1000);
        builder.Property(x => x.OverriddenBy).HasMaxLength(256);
        builder.Property(x => x.EffectiveClassification)
            .HasConversion<string>()
            .HasMaxLength(16)
            .IsRequired()
            .HasDefaultValue(ComponentClassification.Production)
            .HasSentinel((ComponentClassification)(-1));
        builder.Property(x => x.Status)
            .HasConversion<string>()
            .HasMaxLength(16)
            .IsRequired()
            .HasDefaultValue(ComponentStatus.Active)
            .HasSentinel((ComponentStatus)(-1));
        builder.Property(x => x.FirstSeenAt).IsRequired();
        builder.Property(x => x.LastSeenAt).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany(p => p.Components)
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(x => x.LastBaselineScan)
            .WithMany()
            .HasForeignKey(x => x.LastBaselineScanId)
            .OnDelete(DeleteBehavior.SetNull);

        builder.HasIndex(x => new { x.ProjectId, x.Status, x.EffectiveClassification });
    }
}

public sealed class ComponentDependencyConfiguration : IEntityTypeConfiguration<ComponentDependency>
{
    public void Configure(EntityTypeBuilder<ComponentDependency> builder)
    {
        builder.ToTable("component_dependencies");
        builder.HasKey(x => new { x.ComponentId, x.PackageId });

        builder.Property(x => x.DependencyPath).HasColumnType("text[]");

        builder.HasOne(x => x.Component)
            .WithMany(c => c.Dependencies)
            .HasForeignKey(x => x.ComponentId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(x => x.Package)
            .WithMany()
            .HasForeignKey(x => x.PackageId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasOne(x => x.LastSeenScan)
            .WithMany()
            .HasForeignKey(x => x.LastSeenScanId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasIndex(x => x.PackageId);
    }
}

public sealed class FindingComponentConfiguration : IEntityTypeConfiguration<FindingComponent>
{
    public void Configure(EntityTypeBuilder<FindingComponent> builder)
    {
        builder.ToTable("finding_components");
        builder.HasKey(x => new { x.FindingId, x.ComponentId });

        builder.HasOne(x => x.Finding)
            .WithMany(f => f.Components)
            .HasForeignKey(x => x.FindingId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(x => x.Component)
            .WithMany(c => c.FindingLinks)
            .HasForeignKey(x => x.ComponentId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.ComponentId);
    }
}
