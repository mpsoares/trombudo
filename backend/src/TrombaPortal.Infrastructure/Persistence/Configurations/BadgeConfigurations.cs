using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class ProjectBadgeConfiguration : IEntityTypeConfiguration<ProjectBadge>
{
    public void Configure(EntityTypeBuilder<ProjectBadge> builder)
    {
        builder.ToTable("project_badges");
        builder.HasKey(x => x.ProjectId);

        builder.Property(x => x.Token).HasMaxLength(64).IsRequired();
        builder.Property(x => x.UpdatedBy).HasMaxLength(200).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany()
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.Token).IsUnique();
    }
}
