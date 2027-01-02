using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class ProjectGroupConfiguration : IEntityTypeConfiguration<ProjectGroup>
{
    public void Configure(EntityTypeBuilder<ProjectGroup> builder)
    {
        builder.ToTable("project_groups");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Slug).HasMaxLength(150).IsRequired();
        builder.Property(x => x.Name).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Description).HasMaxLength(1000);
        builder.Property(x => x.CreatedAt).IsRequired();

        builder.HasIndex(x => x.Slug).IsUnique();
    }
}

public sealed class ProjectConfiguration : IEntityTypeConfiguration<Project>
{
    public void Configure(EntityTypeBuilder<Project> builder)
    {
        builder.ToTable("projects", t => t.HasCheckConstraint("ck_projects_origin", "\"Origin\" IN ('FirstParty', 'ThirdParty')"));
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Slug).HasMaxLength(150).IsRequired();
        builder.Property(x => x.Name).HasMaxLength(200).IsRequired();
        builder.Property(x => x.DefaultBranch).HasMaxLength(200).IsRequired();
        builder.Property(x => x.ProtectedBranches).HasColumnType("text[]").IsRequired();
        builder.Property(x => x.RepositoryUrl).HasMaxLength(500);
        builder.Property(x => x.OwnerTeam).HasMaxLength(150);
        builder.Property(x => x.OwnerEmail).HasMaxLength(200);
        builder.Property(x => x.Origin).HasConversion<string>().HasMaxLength(16).IsRequired().HasDefaultValue(ProjectOrigin.FirstParty);
        builder.Property(x => x.VendorName).HasMaxLength(200);
        builder.Property(x => x.VendorContactEmail).HasMaxLength(256);
        builder.Property(x => x.VendorProductVersion).HasMaxLength(128);
        builder.HasIndex(x => x.Origin);
        builder.Property(x => x.CriticalityTier)
            .HasConversion<string>()
            .HasMaxLength(32)
            .IsRequired()
            .HasDefaultValue(ProjectCriticalityTier.Tier2)
            .HasSentinel((ProjectCriticalityTier)(-1));
        builder.Property(x => x.TagsJson).HasColumnType("jsonb").IsRequired().HasDefaultValue("[]");
        builder.Property(x => x.SlaIncludesNonProduction).HasDefaultValue(false).IsRequired();
        builder.Property(x => x.BaselineAssessmentStatus).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.BaselineReportView).HasMaxLength(16);
        builder.HasIndex(x => x.BaselineAssessmentStatus);
        builder.Property(x => x.CreatedAt).IsRequired();

        builder.HasOne(x => x.Group)
            .WithMany(g => g.Projects)
            .HasForeignKey(x => x.GroupId)
            .OnDelete(DeleteBehavior.SetNull);

        builder.HasIndex(x => x.Slug).IsUnique();
        builder.HasIndex(x => x.GroupId);
        builder.HasIndex(x => x.IsArchived);
        builder.HasIndex(x => x.OwnerTeam);
    }
}

public sealed class ScanConfiguration : IEntityTypeConfiguration<Scan>
{
    public void Configure(EntityTypeBuilder<Scan> builder)
    {
        builder.ToTable("scans");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Branch).HasMaxLength(200).IsRequired();
        builder.Property(x => x.CommitSha).HasMaxLength(64).IsRequired();
        builder.Property(x => x.Source).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.ScannedAt).IsRequired();
        builder.Property(x => x.SummaryJson).HasColumnType("jsonb").IsRequired();
        builder.Property(x => x.AssessmentId).HasMaxLength(200);
        builder.Property(x => x.SourceRevision).HasMaxLength(64);
        builder.Property(x => x.AssessmentStatus).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.ReportViewKind).HasMaxLength(16);
        builder.Property(x => x.ReportViewSplitKey).HasMaxLength(200);
        builder.Property(x => x.ScanRoot).HasMaxLength(1024);
        builder.Property(x => x.ImportFormat).HasMaxLength(16);
        builder.Property(x => x.ImportSpecVersion).HasMaxLength(16);
        builder.Property(x => x.ImportSha256).HasColumnType("char(64)");
        builder.Property(x => x.ImportFileName).HasMaxLength(255);
        builder.Property(x => x.ImportGenerator).HasMaxLength(200);

        builder.HasOne(x => x.Project)
            .WithMany(p => p.Scans)
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => new { x.ProjectId, x.ScannedAt });
    }
}

public sealed class ScanFindingListConfiguration : IEntityTypeConfiguration<ScanFindingList>
{
    public void Configure(EntityTypeBuilder<ScanFindingList> builder)
    {
        builder.ToTable("scan_finding_lists");
        builder.HasKey(x => x.ScanId);
        builder.Property(x => x.ScanId).ValueGeneratedNever();
        builder.Property(x => x.FindingsJson).HasColumnType("jsonb").IsRequired();
        builder.HasOne<Scan>().WithOne().HasForeignKey<ScanFindingList>(x => x.ScanId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class PackageConfiguration : IEntityTypeConfiguration<Package>
{
    public void Configure(EntityTypeBuilder<Package> builder)
    {
        builder.ToTable("packages");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Ecosystem).HasMaxLength(50).IsRequired();
        builder.Property(x => x.Name).HasMaxLength(300).IsRequired();
        builder.Property(x => x.Version).HasMaxLength(150).IsRequired();
        builder.Property(x => x.License).HasMaxLength(200);
        builder.Property(x => x.LicenseSource).HasMaxLength(16);
        builder.Property(x => x.IdentifiedLicense).HasMaxLength(100);

        builder.HasOne<LicenseIdentificationRule>()
            .WithMany()
            .HasForeignKey(x => x.IdentificationRuleId)
            .OnDelete(DeleteBehavior.SetNull);

        builder.HasIndex(x => new { x.Ecosystem, x.Name, x.Version }).IsUnique();
        builder.HasIndex(x => x.Name);
    }
}

public sealed class ProjectDependencyConfiguration : IEntityTypeConfiguration<ProjectDependency>
{
    public void Configure(EntityTypeBuilder<ProjectDependency> builder)
    {
        builder.ToTable("project_dependencies");
        builder.HasKey(x => new { x.ProjectId, x.PackageId });

        builder.HasOne(x => x.Project)
            .WithMany(p => p.Dependencies)
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(x => x.Package)
            .WithMany(p => p.ProjectDependencies)
            .HasForeignKey(x => x.PackageId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasOne(x => x.LastSeenScan)
            .WithMany()
            .HasForeignKey(x => x.LastSeenScanId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.Property(x => x.License).HasMaxLength(200);
        builder.Property(x => x.LicenseSource).HasMaxLength(40);
        builder.Property(x => x.ExcludedBy).HasMaxLength(300);
        builder.Property(x => x.DependencyPath).HasColumnType("text[]");
        builder.Property(x => x.LicenseTextSha256).HasMaxLength(64).IsFixedLength();
        builder.Property(x => x.NoticeTextSha256).HasMaxLength(64).IsFixedLength();
        builder.Property(x => x.CurationStatus).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.CurationDetectedLicense).HasMaxLength(200);
        builder.Property(x => x.CurationDetectedSource).HasMaxLength(40);
        builder.Property(x => x.CurationRule).HasMaxLength(500);
        builder.Property(x => x.CurationRuleVersion).HasMaxLength(100);
        builder.Property(x => x.CurationCatalog).HasMaxLength(300);
        builder.Property(x => x.CurationReplacement).HasMaxLength(200);
        builder.Property(x => x.CurationWhen).HasMaxLength(20);
        builder.Property(x => x.CurationReason).HasMaxLength(1000);
        builder.Property(x => x.CurationAuthor).HasMaxLength(200);
        builder.Property(x => x.CurationReference).HasMaxLength(200);

        builder.HasIndex(x => x.PackageId);
        builder.HasIndex(x => x.CurationStatus);
    }
}

public sealed class LicenseTextConfiguration : IEntityTypeConfiguration<LicenseText>
{
    public void Configure(EntityTypeBuilder<LicenseText> builder)
    {
        builder.ToTable("license_texts");
        builder.HasKey(x => x.Sha256);
        builder.Property(x => x.Sha256).HasMaxLength(64).IsFixedLength();
        builder.Property(x => x.Content).IsRequired();
    }
}

public sealed class FindingConfiguration : IEntityTypeConfiguration<Finding>
{
    public void Configure(EntityTypeBuilder<Finding> builder)
    {
        builder.ToTable("findings");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Type).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.ExternalId).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Severity).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.SeveritySource).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.Summary).HasMaxLength(500);
        builder.Property(x => x.CvssScore).HasPrecision(4, 1);
        builder.Property(x => x.FixedVersion).HasMaxLength(150);
        builder.Property(x => x.EpssScore).HasPrecision(6, 5);
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.WorkItemId).HasMaxLength(100);
        builder.Property(x => x.WorkItemProvider).HasMaxLength(24);
        builder.Property(x => x.WorkItemUrl).HasMaxLength(1000);
        builder.Property(x => x.Reachability).HasConversion<string>().HasMaxLength(32);
        builder.Property(x => x.ReachabilityLevel).HasConversion<string>().HasMaxLength(16);
        builder.Property(x => x.ReachabilityReason).HasMaxLength(500);
        builder.Property(x => x.ReachabilitySourceRevision).HasMaxLength(64);
        builder.Property(x => x.IsNonProduction).HasDefaultValue(false).IsRequired();

        builder.HasOne(x => x.Project)
            .WithMany(p => p.Findings)
            .HasForeignKey(x => x.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(x => x.Package)
            .WithMany(p => p.Findings)
            .HasForeignKey(x => x.PackageId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasIndex(x => new { x.ProjectId, x.PackageId, x.ExternalId }).IsUnique();
        builder.HasIndex(x => new { x.ProjectId, x.Status, x.Severity });
        builder.HasIndex(x => new { x.ProjectId, x.IsNonProduction, x.Status });
    }
}
