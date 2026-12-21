using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddProjectComponents : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Excluded",
                table: "sla_checkpoints",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ComponentCount",
                table: "scans",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ScanRoot",
                table: "scans",
                type: "character varying(1024)",
                maxLength: 1024,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "SlaIncludesNonProduction",
                table: "projects",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "IsNonProduction",
                table: "findings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "SlaCountedSince",
                table: "findings",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "project_components",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Path = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false),
                    Kind = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Ecosystem = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    SolutionPaths = table.Column<string[]>(type: "text[]", nullable: false),
                    WorkspaceRoot = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    SuggestedClassification = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false, defaultValue: "Production"),
                    SuggestedReason = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ClassificationOverride = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: true),
                    OverrideReason = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    OverriddenBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    OverriddenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    EffectiveClassification = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false, defaultValue: "Production"),
                    Status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false, defaultValue: "Active"),
                    FirstSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastBaselineScanId = table.Column<Guid>(type: "uuid", nullable: true),
                    LastBaselineScanAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_components", x => x.Id);
                    table.ForeignKey(
                        name: "FK_project_components_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_project_components_scans_LastBaselineScanId",
                        column: x => x.LastBaselineScanId,
                        principalTable: "scans",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "component_dependencies",
                columns: table => new
                {
                    ComponentId = table.Column<Guid>(type: "uuid", nullable: false),
                    PackageId = table.Column<Guid>(type: "uuid", nullable: false),
                    IsTransitive = table.Column<bool>(type: "boolean", nullable: false),
                    IsDev = table.Column<bool>(type: "boolean", nullable: true),
                    LastSeenScanId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_component_dependencies", x => new { x.ComponentId, x.PackageId });
                    table.ForeignKey(
                        name: "FK_component_dependencies_packages_PackageId",
                        column: x => x.PackageId,
                        principalTable: "packages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_component_dependencies_project_components_ComponentId",
                        column: x => x.ComponentId,
                        principalTable: "project_components",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_component_dependencies_scans_LastSeenScanId",
                        column: x => x.LastSeenScanId,
                        principalTable: "scans",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "finding_components",
                columns: table => new
                {
                    FindingId = table.Column<Guid>(type: "uuid", nullable: false),
                    ComponentId = table.Column<Guid>(type: "uuid", nullable: false),
                    IsDirect = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_finding_components", x => new { x.FindingId, x.ComponentId });
                    table.ForeignKey(
                        name: "FK_finding_components_findings_FindingId",
                        column: x => x.FindingId,
                        principalTable: "findings",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_finding_components_project_components_ComponentId",
                        column: x => x.ComponentId,
                        principalTable: "project_components",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_findings_ProjectId_IsNonProduction_Status",
                table: "findings",
                columns: new[] { "ProjectId", "IsNonProduction", "Status" });

            migrationBuilder.CreateIndex(
                name: "IX_component_dependencies_LastSeenScanId",
                table: "component_dependencies",
                column: "LastSeenScanId");

            migrationBuilder.CreateIndex(
                name: "IX_component_dependencies_PackageId",
                table: "component_dependencies",
                column: "PackageId");

            migrationBuilder.CreateIndex(
                name: "IX_finding_components_ComponentId",
                table: "finding_components",
                column: "ComponentId");

            migrationBuilder.CreateIndex(
                name: "IX_project_components_LastBaselineScanId",
                table: "project_components",
                column: "LastBaselineScanId");

            migrationBuilder.CreateIndex(
                name: "IX_project_components_ProjectId_Status_EffectiveClassification",
                table: "project_components",
                columns: new[] { "ProjectId", "Status", "EffectiveClassification" });

            migrationBuilder.Sql("""
                CREATE UNIQUE INDEX "IX_project_components_ProjectId_lower_Path"
                    ON project_components ("ProjectId", lower("Path"));
                """);

            // §4.6 Data migration: create one active Unattributed component per project with existing inventory
            // or non-resolved findings, copy ProjectDependencies, link non-resolved findings, and seed SLA fields.
            migrationBuilder.Sql("""
                INSERT INTO project_components (
                    "Id", "ProjectId", "Path", "Kind", "Ecosystem", "Name", "SolutionPaths",
                    "WorkspaceRoot", "SuggestedClassification", "SuggestedReason",
                    "ClassificationOverride", "OverrideReason", "OverriddenBy", "OverriddenAt",
                    "EffectiveClassification", "Status", "FirstSeenAt", "LastSeenAt",
                    "LastBaselineScanId", "LastBaselineScanAt"
                )
                SELECT
                    gen_random_uuid(),
                    p."Id",
                    '',
                    'Unattributed',
                    NULL,
                    'Unattributed (before components)',
                    ARRAY[]::text[],
                    NULL,
                    'Production',
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    'Production',
                    'Active',
                    now(),
                    now(),
                    p."BaselineScanId",
                    (SELECT s."ScannedAt" FROM scans s WHERE s."Id" = p."BaselineScanId")
                FROM projects p
                WHERE EXISTS (SELECT 1 FROM project_dependencies d WHERE d."ProjectId" = p."Id")
                   OR EXISTS (SELECT 1 FROM findings f WHERE f."ProjectId" = p."Id" AND f."Status" <> 'Resolved');

                INSERT INTO component_dependencies (
                    "ComponentId", "PackageId", "IsTransitive", "IsDev", "LastSeenScanId"
                )
                SELECT
                    c."Id",
                    d."PackageId",
                    d."IsTransitive",
                    d."IsDev",
                    d."LastSeenScanId"
                FROM project_dependencies d
                INNER JOIN project_components c
                    ON c."ProjectId" = d."ProjectId"
                   AND c."Kind" = 'Unattributed'
                   AND c."Path" = '';

                INSERT INTO finding_components (
                    "FindingId", "ComponentId", "IsDirect"
                )
                SELECT
                    f."Id",
                    c."Id",
                    COALESCE((
                        SELECT NOT d."IsTransitive"
                        FROM project_dependencies d
                        WHERE d."ProjectId" = f."ProjectId"
                          AND d."PackageId" = f."PackageId"
                    ), false)
                FROM findings f
                INNER JOIN project_components c
                    ON c."ProjectId" = f."ProjectId"
                   AND c."Kind" = 'Unattributed'
                   AND c."Path" = ''
                WHERE f."Status" <> 'Resolved';

                UPDATE findings
                SET "IsNonProduction" = false,
                    "SlaCountedSince" = "FirstSeenAt";

                UPDATE projects
                SET "SlaIncludesNonProduction" = false;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "component_dependencies");

            migrationBuilder.DropTable(
                name: "finding_components");

            migrationBuilder.DropTable(
                name: "project_components");

            migrationBuilder.DropIndex(
                name: "IX_findings_ProjectId_IsNonProduction_Status",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "Excluded",
                table: "sla_checkpoints");

            migrationBuilder.DropColumn(
                name: "ComponentCount",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ScanRoot",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "SlaIncludesNonProduction",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "IsNonProduction",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "SlaCountedSince",
                table: "findings");
        }
    }
}
