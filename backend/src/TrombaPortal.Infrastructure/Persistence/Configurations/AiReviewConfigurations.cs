using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

internal sealed class AiReviewSettingsConfiguration : IEntityTypeConfiguration<AiReviewSettings>
{
    public void Configure(EntityTypeBuilder<AiReviewSettings> b)
    {
        b.ToTable("ai_review_settings");
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).ValueGeneratedNever();
        b.Property(x => x.Enabled).HasDefaultValue(false);
        b.Property(x => x.BaseUrl).HasMaxLength(500);
        b.Property(x => x.AuthHeaderName).HasMaxLength(64).HasDefaultValue("Authorization");
        b.Property(x => x.ApiVersionQuery).HasMaxLength(40);
        b.Property(x => x.Model).HasMaxLength(120);
        b.Property(x => x.SnippetRetentionMode).HasMaxLength(24).HasDefaultValue("MetadataOnly");
        b.Property(x => x.SnippetRetentionDays).HasDefaultValue(30);
        b.Property(x => x.MonthlyTokenLimit).HasDefaultValue(2000000L);
        b.Property(x => x.InputCostPerMillionUsd).HasPrecision(10, 4);
        b.Property(x => x.OutputCostPerMillionUsd).HasPrecision(10, 4);
        b.Property(x => x.MaxDiffBytes).HasDefaultValue(40960);
        b.Property(x => x.MaxFilesPerReview).HasDefaultValue(15);
        b.Property(x => x.MaxOutputTokens).HasDefaultValue(4000);
        b.Property(x => x.AllowCodeContext).HasDefaultValue(false);
        b.Property(x => x.MaxContextBytes).HasDefaultValue(16384);
        b.Property(x => x.MaxContextEntries).HasDefaultValue(10);
        b.Property(x => x.OutputTokenParameter).HasMaxLength(32).HasDefaultValue("max_tokens");
        b.Property(x => x.Temperature).HasPrecision(3, 2).HasDefaultValue(0m).ValueGeneratedNever();
        b.Property(x => x.CustomOrgGuidance).HasMaxLength(2000);
        b.Property(x => x.OrgGuidanceVersion).HasDefaultValue(0);
        b.Property(x => x.AiFixMonthlyTokenLimit).HasDefaultValue(0L);
        b.Property(x => x.AiFixModel).HasMaxLength(120);
        b.Property(x => x.AiFixMaxOutputTokens).HasDefaultValue(4000);
        b.Property(x => x.AiFixMaxPatchFiles).HasDefaultValue(8);
        b.Property(x => x.AiFixMaxPayloadBytes).HasDefaultValue(65536);
        b.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}

internal sealed class ProjectAiReviewSettingsConfiguration : IEntityTypeConfiguration<ProjectAiReviewSettings>
{
    public void Configure(EntityTypeBuilder<ProjectAiReviewSettings> b)
    {
        b.ToTable("project_ai_review_settings");
        b.HasKey(x => x.ProjectId);
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.Enabled).HasDefaultValue(false);
        b.Property(x => x.ScopeMode).HasMaxLength(32).HasDefaultValue("AllProdChanges");
        b.Property(x => x.StoreFlaggedSnippets).HasDefaultValue(false);
        b.Property(x => x.IncludeCodeContext).HasDefaultValue(false);
        b.Property(x => x.DailyReviewLimit).HasDefaultValue(20);
        b.Property(x => x.PostPrComments).HasDefaultValue(false);
        b.Property(x => x.AzureRepositoryProject).HasMaxLength(200);
        b.Property(x => x.AzureRepositoryId).HasMaxLength(200);
        b.Property(x => x.MinInlineCommentSeverity).HasMaxLength(16).HasDefaultValue("High");
        b.Property(x => x.MaxInlineComments).HasDefaultValue(5).ValueGeneratedNever();
        b.Property(x => x.UpdatedBy).HasMaxLength(200);
    }
}

internal sealed class ProjectAiReviewGuidanceConfiguration : IEntityTypeConfiguration<ProjectAiReviewGuidance>
{
    public void Configure(EntityTypeBuilder<ProjectAiReviewGuidance> b)
    {
        b.ToTable("project_ai_review_guidance");
        b.HasKey(x => new { x.ProjectId, x.Version });
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
        b.HasIndex(x => x.ProjectId).IsUnique().HasFilter("\"Status\" = 'Pending'");
        b.Property(x => x.Status).HasMaxLength(16).IsConcurrencyToken();
        b.Property(x => x.Purpose).HasMaxLength(500);
        b.Property(x => x.TechnologyStack).HasMaxLength(500);
        b.Property(x => x.Architecture).HasMaxLength(500);
        b.Property(x => x.Authentication).HasMaxLength(500);
        b.Property(x => x.DataSensitivity).HasMaxLength(500);
        b.Property(x => x.Exposure).HasMaxLength(500);
        b.Property(x => x.Instructions).HasMaxLength(2000);
        b.Property(x => x.ProfileId).HasMaxLength(64);
        b.Property(x => x.ComponentRules).HasColumnType("jsonb").HasConversion(
            rules => JsonSerializer.Serialize(rules, JsonSerializerOptions.Default),
            json => JsonSerializer.Deserialize<ReviewComponentRule[]>(json, JsonSerializerOptions.Default),
            new ValueComparer<ReviewComponentRule[]?>(
                (a, b) => a == b || (a != null && b != null && a.SequenceEqual(b)),
                rules => rules == null ? 0 : rules.Aggregate(0, (hash, rule) => HashCode.Combine(hash, rule)),
                rules => rules == null ? null : rules.ToArray()));
        b.Property(x => x.ProposedBy).HasMaxLength(200);
        b.Property(x => x.DecidedBy).HasMaxLength(200);
    }
}

internal sealed class AiReviewConfiguration : IEntityTypeConfiguration<AiReview>
{
    public void Configure(EntityTypeBuilder<AiReview> b)
    {
        b.ToTable("ai_reviews");
        b.HasKey(x => x.Id);
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.Provider).HasMaxLength(24).HasDefaultValue("Unknown");
        b.Property(x => x.PullRequestId).HasMaxLength(64);
        b.Property(x => x.RepositoryId).HasMaxLength(200);
        b.Property(x => x.RepositoryName).HasMaxLength(200);
        b.Property(x => x.PullRequestKey).HasMaxLength(500);
        b.Property(x => x.SourceBranch).HasMaxLength(256);
        b.Property(x => x.TargetBranch).HasMaxLength(256);
        b.Property(x => x.CommitSha).HasMaxLength(64);
        b.Property(x => x.DiffSha256).HasMaxLength(64);
        b.Property(x => x.CacheKey).HasMaxLength(64);
        b.Property(x => x.Model).HasMaxLength(120);
        b.Property(x => x.PromptVersion).HasMaxLength(32);
        b.Property(x => x.Status).HasMaxLength(24);
        b.Property(x => x.SkipOrErrorReason).HasMaxLength(200);
        b.Property(x => x.FilesSubmitted).HasDefaultValue(0);
        b.Property(x => x.FilesSkippedByBudget).HasDefaultValue(0);
        b.Property(x => x.DiffBytes).HasDefaultValue(0);
        b.Property(x => x.InputTokens).HasDefaultValue(0);
        b.Property(x => x.OutputTokens).HasDefaultValue(0);
        b.Property(x => x.EstimatedCostUsd).HasPrecision(10, 6);
        b.Property(x => x.FindingsCount).HasDefaultValue(0);
        b.Property(x => x.HighOrCriticalCount).HasDefaultValue(0);
        b.HasIndex(x => new { x.ProjectId, x.RequestedAt }).IsDescending(false, true);
        b.HasIndex(x => new { x.ProjectId, x.CacheKey });
        b.HasIndex(x => new { x.ProjectId, x.PullRequestKey, x.RequestedAt }).IsDescending(false, false, true);
    }
}

internal sealed class AiReviewFindingConfiguration : IEntityTypeConfiguration<AiReviewFinding>
{
    public void Configure(EntityTypeBuilder<AiReviewFinding> b)
    {
        b.ToTable("ai_review_findings");
        b.HasKey(x => x.Id);
        b.HasOne<AiReview>().WithMany().HasForeignKey(x => x.FirstReviewId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<AiReview>().WithMany().HasForeignKey(x => x.LastReviewId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.PullRequestKey).HasMaxLength(500);
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.Category).HasMaxLength(24);
        b.Property(x => x.Severity).HasMaxLength(16);
        b.Property(x => x.Confidence).HasMaxLength(16);
        b.Property(x => x.CweId).HasMaxLength(32);
        b.Property(x => x.RelatedAdvisoryId).HasMaxLength(64);
        b.Property(x => x.RelatedPackage).HasMaxLength(200);
        b.Property(x => x.FilePath).HasMaxLength(500);
        b.Property(x => x.Title).HasMaxLength(200);
        b.Property(x => x.TriageStatus).HasMaxLength(24).HasDefaultValue("Open");
        b.Property(x => x.ValidationOutcome).HasMaxLength(24).HasDefaultValue("Unknown");
        b.Property(x => x.TriageNote).HasMaxLength(1000);
        b.Property(x => x.TriagedBy).HasMaxLength(200);
        b.Property(x => x.WorkItemId).HasMaxLength(64);
        b.Property(x => x.WorkItemUrl).HasMaxLength(500);
        b.Property(x => x.WorkItemProvider).HasMaxLength(24);
        b.HasIndex(x => new { x.ProjectId, x.PullRequestKey });
        b.HasIndex(x => x.LastReviewId);
        b.HasIndex(x => new { x.ProjectId, x.TriageStatus, x.Severity });
        b.HasIndex(x => x.ContentExpiresAt).HasFilter("\"ContentExpiresAt\" IS NOT NULL");
    }
}

internal sealed class AiReviewFindingSightingConfiguration : IEntityTypeConfiguration<AiReviewFindingSighting>
{
    public void Configure(EntityTypeBuilder<AiReviewFindingSighting> b)
    {
        b.ToTable("ai_review_finding_sightings");
        b.HasKey(x => new { x.ReviewId, x.FindingId });
        b.HasOne<AiReview>().WithMany().HasForeignKey(x => x.ReviewId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<AiReviewFinding>().WithMany().HasForeignKey(x => x.FindingId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.Severity).HasMaxLength(16);
        b.Property(x => x.Confidence).HasMaxLength(16);
        b.HasIndex(x => x.FindingId);
    }
}

internal sealed class AiUsageLogConfiguration : IEntityTypeConfiguration<AiUsageLog>
{
    public void Configure(EntityTypeBuilder<AiUsageLog> b)
    {
        b.ToTable("ai_usage_logs");
        b.HasKey(x => x.Id);
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.SetNull);
        b.Property(x => x.Model).HasMaxLength(120);
        b.Property(x => x.InputTokens).HasDefaultValue(0);
        b.Property(x => x.OutputTokens).HasDefaultValue(0);
        b.Property(x => x.EstimatedCostUsd).HasPrecision(10, 6);
        b.Property(x => x.WasCacheHit).HasDefaultValue(false);
        b.Property(x => x.Outcome).HasMaxLength(24);
        b.HasIndex(x => x.OccurredAt).IsDescending();
        b.HasIndex(x => new { x.ProjectId, x.OccurredAt }).IsDescending(false, true);
    }
}

internal sealed class AiFixUsageLogConfiguration : IEntityTypeConfiguration<AiFixUsageLog>
{
    public void Configure(EntityTypeBuilder<AiFixUsageLog> b)
    {
        b.ToTable("ai_fix_usage_logs");
        b.HasKey(x => x.Id);
        b.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Restrict);
        b.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.SetNull);
        b.Property(x => x.Scope).HasMaxLength(32).IsRequired();
        b.Property(x => x.Model).HasMaxLength(120).IsRequired();
        b.Property(x => x.InputTokens).HasDefaultValue(0);
        b.Property(x => x.OutputTokens).HasDefaultValue(0);
        b.Property(x => x.EstimatedCostUsd).HasPrecision(12, 6);
        b.Property(x => x.Outcome).HasMaxLength(32).IsRequired();
        b.Property(x => x.Reason).HasMaxLength(64);
        b.Property(x => x.OccurredAtUtc).IsRequired();
        b.HasIndex(x => x.OccurredAtUtc).IsDescending();
        b.HasIndex(x => new { x.UserId, x.OccurredAtUtc }).IsDescending(false, true);
    }
}

internal sealed class AiBenchmarkSetConfiguration : IEntityTypeConfiguration<AiBenchmarkSet>
{
    public void Configure(EntityTypeBuilder<AiBenchmarkSet> b)
    {
        b.ToTable("ai_benchmark_sets");
        b.HasKey(x => x.Id);
        b.Property(x => x.Name).HasMaxLength(120);
        b.Property(x => x.NameKey).HasMaxLength(120);
        b.Property(x => x.Description).HasMaxLength(1000);
        b.Property(x => x.Status).HasMaxLength(16).HasDefaultValue("Pending").IsConcurrencyToken();
        b.Property(x => x.CasesJson).HasColumnType("jsonb");
        b.Property(x => x.CasesSha256).HasMaxLength(64);
        b.Property(x => x.ProposedBy).HasMaxLength(200);
        b.Property(x => x.DecidedBy).HasMaxLength(200);
        b.HasIndex(x => new { x.NameKey, x.Version }).IsUnique();
        b.HasIndex(x => x.NameKey).IsUnique().HasFilter("\"Status\" = 'Pending'");
    }
}

internal sealed class AiBenchmarkRunConfiguration : IEntityTypeConfiguration<AiBenchmarkRun>
{
    public void Configure(EntityTypeBuilder<AiBenchmarkRun> b)
    {
        b.ToTable("ai_benchmark_runs");
        b.HasKey(x => x.Id);
        b.HasOne<AiBenchmarkSet>().WithMany().HasForeignKey(x => x.BenchmarkSetId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.SetName).HasMaxLength(120);
        b.Property(x => x.CasesSha256).HasMaxLength(64);
        b.Property(x => x.PromptVersion).HasMaxLength(32);
        b.Property(x => x.Status).HasMaxLength(24);
        b.Property(x => x.ModelsJson).HasColumnType("jsonb");
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ErrorMessage).HasMaxLength(200);
        b.HasIndex(x => x.CreatedAt).IsDescending();
    }
}

internal sealed class AiBenchmarkResultConfiguration : IEntityTypeConfiguration<AiBenchmarkResult>
{
    public void Configure(EntityTypeBuilder<AiBenchmarkResult> b)
    {
        b.ToTable("ai_benchmark_results");
        b.HasKey(x => x.Id);
        b.HasOne<AiBenchmarkRun>().WithMany().HasForeignKey(x => x.RunId).OnDelete(DeleteBehavior.Cascade);
        b.Property(x => x.Model).HasMaxLength(120);
        b.Property(x => x.CaseId).HasMaxLength(64);
        b.Property(x => x.Outcome).HasMaxLength(32);
        b.Property(x => x.ErrorReason).HasMaxLength(200);
        b.Property(x => x.EstimatedCostUsd).HasPrecision(10, 6);
        b.HasIndex(x => new { x.RunId, x.Model, x.CaseId }).IsUnique();
    }
}
