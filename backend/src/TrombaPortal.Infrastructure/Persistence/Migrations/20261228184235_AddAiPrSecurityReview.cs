using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiPrSecurityReview : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ai_review_settings",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    BaseUrl = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    ApiKeyProtected = table.Column<string>(type: "text", nullable: true),
                    AuthHeaderName = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false, defaultValue: "Authorization"),
                    ApiVersionQuery = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: true),
                    Model = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: true),
                    SnippetRetentionMode = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false, defaultValue: "MetadataOnly"),
                    SnippetRetentionDays = table.Column<int>(type: "integer", nullable: false, defaultValue: 30),
                    MonthlyTokenLimit = table.Column<long>(type: "bigint", nullable: false, defaultValue: 2000000L),
                    InputCostPerMillionUsd = table.Column<decimal>(type: "numeric(10,4)", precision: 10, scale: 4, nullable: true),
                    OutputCostPerMillionUsd = table.Column<decimal>(type: "numeric(10,4)", precision: 10, scale: 4, nullable: true),
                    MaxDiffBytes = table.Column<int>(type: "integer", nullable: false, defaultValue: 40960),
                    MaxFilesPerReview = table.Column<int>(type: "integer", nullable: false, defaultValue: 15),
                    MaxOutputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 4000),
                    OutputTokenParameter = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false, defaultValue: "max_tokens"),
                    Temperature = table.Column<decimal>(type: "numeric(3,2)", precision: 3, scale: 2, nullable: true, defaultValue: 0m),
                    CustomOrgGuidance = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_review_settings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ai_reviews",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Provider = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false, defaultValue: "Unknown"),
                    PullRequestId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    RepositoryId = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    RepositoryName = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    PullRequestKey = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    SourceBranch = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    TargetBranch = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    CommitSha = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    DiffSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    CacheKey = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Model = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    PromptVersion = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    SkipOrErrorReason = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    FilesSubmitted = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    FilesSkippedByBudget = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    DiffBytes = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    InputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    OutputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    EstimatedCostUsd = table.Column<decimal>(type: "numeric(10,6)", precision: 10, scale: 6, nullable: true),
                    DurationMs = table.Column<long>(type: "bigint", nullable: true),
                    FindingsCount = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    HighOrCriticalCount = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    RequestedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_reviews", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_reviews_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ai_usage_logs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    ReviewId = table.Column<Guid>(type: "uuid", nullable: true),
                    OccurredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    Model = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    InputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    OutputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    EstimatedCostUsd = table.Column<decimal>(type: "numeric(10,6)", precision: 10, scale: 6, nullable: true),
                    WasCacheHit = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    Outcome = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_usage_logs", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_usage_logs_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "project_ai_review_settings",
                columns: table => new
                {
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    ScopeMode = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false, defaultValue: "AllProdChanges"),
                    StoreFlaggedSnippets = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    DailyReviewLimit = table.Column<int>(type: "integer", nullable: false, defaultValue: 20),
                    MonthlyTokenLimit = table.Column<long>(type: "bigint", nullable: true),
                    PostPrComments = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    AzureRepositoryProject = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    AzureRepositoryId = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    MinInlineCommentSeverity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false, defaultValue: "High"),
                    MaxInlineComments = table.Column<int>(type: "integer", nullable: false, defaultValue: 5),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_ai_review_settings", x => x.ProjectId);
                    table.ForeignKey(
                        name: "FK_project_ai_review_settings_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ai_review_findings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    FirstReviewId = table.Column<Guid>(type: "uuid", nullable: false),
                    LastReviewId = table.Column<Guid>(type: "uuid", nullable: false),
                    PullRequestKey = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Category = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    Severity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Confidence = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    CweId = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    RelatedAdvisoryId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    RelatedPackage = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    FilePath = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    StartLine = table.Column<int>(type: "integer", nullable: false),
                    EndLine = table.Column<int>(type: "integer", nullable: false),
                    Title = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    Explanation = table.Column<string>(type: "text", nullable: true),
                    SuggestedFix = table.Column<string>(type: "text", nullable: true),
                    FlaggedSnippet = table.Column<string>(type: "text", nullable: true),
                    ContentExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    TriageStatus = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false, defaultValue: "Open"),
                    TriageNote = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    TriagedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    TriagedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    WorkItemId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    WorkItemUrl = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_review_findings", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_review_findings_ai_reviews_FirstReviewId",
                        column: x => x.FirstReviewId,
                        principalTable: "ai_reviews",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ai_review_findings_ai_reviews_LastReviewId",
                        column: x => x.LastReviewId,
                        principalTable: "ai_reviews",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ai_review_findings_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ai_review_finding_sightings",
                columns: table => new
                {
                    ReviewId = table.Column<Guid>(type: "uuid", nullable: false),
                    FindingId = table.Column<Guid>(type: "uuid", nullable: false),
                    Severity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Confidence = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    StartLine = table.Column<int>(type: "integer", nullable: false),
                    EndLine = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_review_finding_sightings", x => new { x.ReviewId, x.FindingId });
                    table.ForeignKey(
                        name: "FK_ai_review_finding_sightings_ai_review_findings_FindingId",
                        column: x => x.FindingId,
                        principalTable: "ai_review_findings",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ai_review_finding_sightings_ai_reviews_ReviewId",
                        column: x => x.ReviewId,
                        principalTable: "ai_reviews",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_finding_sightings_FindingId",
                table: "ai_review_finding_sightings",
                column: "FindingId");

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_findings_ContentExpiresAt",
                table: "ai_review_findings",
                column: "ContentExpiresAt",
                filter: "\"ContentExpiresAt\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_findings_FirstReviewId",
                table: "ai_review_findings",
                column: "FirstReviewId");

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_findings_LastReviewId",
                table: "ai_review_findings",
                column: "LastReviewId");

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_findings_ProjectId_PullRequestKey",
                table: "ai_review_findings",
                columns: new[] { "ProjectId", "PullRequestKey" });

            migrationBuilder.CreateIndex(
                name: "IX_ai_review_findings_ProjectId_TriageStatus_Severity",
                table: "ai_review_findings",
                columns: new[] { "ProjectId", "TriageStatus", "Severity" });

            migrationBuilder.CreateIndex(
                name: "IX_ai_reviews_ProjectId_CacheKey",
                table: "ai_reviews",
                columns: new[] { "ProjectId", "CacheKey" });

            migrationBuilder.CreateIndex(
                name: "IX_ai_reviews_ProjectId_PullRequestKey_RequestedAt",
                table: "ai_reviews",
                columns: new[] { "ProjectId", "PullRequestKey", "RequestedAt" },
                descending: new[] { false, false, true });

            migrationBuilder.CreateIndex(
                name: "IX_ai_reviews_ProjectId_RequestedAt",
                table: "ai_reviews",
                columns: new[] { "ProjectId", "RequestedAt" },
                descending: new[] { false, true });

            migrationBuilder.CreateIndex(
                name: "IX_ai_usage_logs_OccurredAt",
                table: "ai_usage_logs",
                column: "OccurredAt",
                descending: new bool[0]);

            migrationBuilder.CreateIndex(
                name: "IX_ai_usage_logs_ProjectId_OccurredAt",
                table: "ai_usage_logs",
                columns: new[] { "ProjectId", "OccurredAt" },
                descending: new[] { false, true });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ai_review_finding_sightings");

            migrationBuilder.DropTable(
                name: "ai_review_settings");

            migrationBuilder.DropTable(
                name: "ai_usage_logs");

            migrationBuilder.DropTable(
                name: "project_ai_review_settings");

            migrationBuilder.DropTable(
                name: "ai_review_findings");

            migrationBuilder.DropTable(
                name: "ai_reviews");
        }
    }
}
