using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddGitHubIntegration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "WorkItemProvider",
                table: "system_advisories",
                type: "character varying(24)",
                maxLength: 24,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "WorkItemRepositoryId",
                table: "system_advisories",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "WorkItemProvider",
                table: "findings",
                type: "character varying(24)",
                maxLength: 24,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "WorkItemRepositoryId",
                table: "findings",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "WorkItemUrl",
                table: "findings",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "WorkItemProvider",
                table: "ai_review_findings",
                type: "character varying(24)",
                maxLength: 24,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "WorkItemRepositoryId",
                table: "ai_review_findings",
                type: "bigint",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "github_deliveries",
                columns: table => new
                {
                    DeliveryKey = table.Column<string>(type: "text", nullable: false),
                    RepositoryId = table.Column<long>(type: "bigint", nullable: false),
                    State = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    RemoteId = table.Column<long>(type: "bigint", nullable: true),
                    SubjectIds = table.Column<Guid[]>(type: "uuid[]", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_github_deliveries", x => x.DeliveryKey);
                });

            migrationBuilder.CreateTable(
                name: "github_project_bindings",
                columns: table => new
                {
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Revision = table.Column<long>(type: "bigint", nullable: false),
                    RepositoryId = table.Column<long>(type: "bigint", nullable: true),
                    OwnerId = table.Column<long>(type: "bigint", nullable: true),
                    RepositoryName = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    IssueTarget = table.Column<string>(type: "character varying(12)", maxLength: 12, nullable: false),
                    PostPrComments = table.Column<bool>(type: "boolean", nullable: false),
                    AutoCreateEnabled = table.Column<bool>(type: "boolean", nullable: false),
                    AutoCreateMinSeverity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    AutoCreateOnKev = table.Column<bool>(type: "boolean", nullable: false),
                    AutoCreateEpssThreshold = table.Column<decimal>(type: "numeric(6,5)", precision: 6, scale: 5, nullable: false),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_github_project_bindings", x => x.ProjectId);
                    table.ForeignKey(
                        name: "FK_github_project_bindings_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "github_public_consents",
                columns: table => new
                {
                    RepositoryId = table.Column<long>(type: "bigint", nullable: false),
                    Operation = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    OwnerId = table.Column<long>(type: "bigint", nullable: false),
                    Actor = table.Column<string>(type: "text", nullable: false),
                    GrantedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_github_public_consents", x => new { x.RepositoryId, x.Operation });
                });

            migrationBuilder.CreateTable(
                name: "integration_provider",
                columns: table => new
                {
                    Id = table.Column<short>(type: "smallint", nullable: false),
                    Provider = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    Revision = table.Column<long>(type: "bigint", nullable: false),
                    SettingsRevision = table.Column<long>(type: "bigint", nullable: false),
                    CompanyId = table.Column<Guid>(type: "uuid", nullable: false),
                    CentralRepositoryId = table.Column<long>(type: "bigint", nullable: true),
                    CentralOwnerId = table.Column<long>(type: "bigint", nullable: true),
                    AutoCreateAdvisoryIssues = table.Column<bool>(type: "boolean", nullable: false),
                    CentralRepositoryName = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    AppId = table.Column<long>(type: "bigint", nullable: true),
                    InstallationId = table.Column<long>(type: "bigint", nullable: true),
                    ProtectedPrivateKey = table.Column<string>(type: "text", nullable: true),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_integration_provider", x => x.Id);
                    table.CheckConstraint("ck_integration_provider_singleton", "\"Id\" = 1");
                });

            migrationBuilder.CreateIndex(
                name: "IX_github_deliveries_SubjectIds",
                table: "github_deliveries",
                column: "SubjectIds")
                .Annotation("Npgsql:IndexMethod", "gin");

            // An installation with any Azure DevOps configuration, also a disabled or project-only one, keeps Azure DevOps.
            migrationBuilder.Sql("""
                INSERT INTO integration_provider ("Id", "Provider", "Revision", "SettingsRevision", "CompanyId", "AutoCreateAdvisoryIssues", "UpdatedBy", "UpdatedAt")
                SELECT 1, CASE WHEN EXISTS (SELECT 1 FROM project_azure_devops_integrations) THEN 'AzureDevOps' ELSE 'None' END,
                       1, 1, gen_random_uuid(), false, 'system:migration', now();

                -- The link of an older ticket is known only from the audit entry written when it was created.
                UPDATE findings f SET "WorkItemUrl" = a.url
                FROM (SELECT DISTINCT ON ("EntityId") "EntityId", "DetailsJson"->>'WorkItemId' AS item, "DetailsJson"->>'WorkItemUrl' AS url
                      FROM audit_logs WHERE "Action" = 'WorkItem.Created' AND "EntityType" = 'Finding'
                      ORDER BY "EntityId", "Timestamp" DESC) a
                WHERE f."Id"::text = a."EntityId" AND f."WorkItemId" = a.item
                    AND a.url LIKE 'https://%' AND length(a.url) <= 1000;

                UPDATE findings SET "WorkItemProvider" = 'AzureDevOps' WHERE "WorkItemId" IS NOT NULL;
                UPDATE ai_review_findings SET "WorkItemProvider" = 'AzureDevOps' WHERE "WorkItemId" IS NOT NULL;
                UPDATE system_advisories SET "WorkItemProvider" = 'AzureDevOps' WHERE "WorkItemId" IS NOT NULL;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "github_deliveries");

            migrationBuilder.DropTable(
                name: "github_project_bindings");

            migrationBuilder.DropTable(
                name: "github_public_consents");

            migrationBuilder.DropTable(
                name: "integration_provider");

            migrationBuilder.DropColumn(
                name: "WorkItemProvider",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "WorkItemRepositoryId",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "WorkItemProvider",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "WorkItemRepositoryId",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "WorkItemUrl",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "WorkItemProvider",
                table: "ai_review_findings");

            migrationBuilder.DropColumn(
                name: "WorkItemRepositoryId",
                table: "ai_review_findings");
        }
    }
}
