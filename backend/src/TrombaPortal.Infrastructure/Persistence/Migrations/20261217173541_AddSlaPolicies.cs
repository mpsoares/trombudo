using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddSlaPolicies : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "sla_policies",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Tier = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Condition = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    RemediationHours = table.Column<int>(type: "integer", nullable: true),
                    WarningBeforePercent = table.Column<int>(type: "integer", nullable: false),
                    Unreachable = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    UnreachableHours = table.Column<int>(type: "integer", nullable: true),
                    UpdatedBy = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_sla_policies", x => x.Id);
                    table.CheckConstraint("ck_sla_hours", "\"RemediationHours\" > 0 AND \"WarningBeforePercent\" BETWEEN 1 AND 100");
                    table.CheckConstraint("ck_sla_kev", "\"Condition\" <> 'Kev' OR (\"RemediationHours\" IS NOT NULL AND \"Unreachable\" = 'Default')");
                    table.CheckConstraint("ck_sla_one_scope", "\"ProjectId\" IS NULL OR \"Tier\" IS NULL");
                    table.ForeignKey(
                        name: "FK_sla_policies_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_sla_policies_ProjectId_Tier_Condition",
                table: "sla_policies",
                columns: new[] { "ProjectId", "Tier", "Condition" },
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.Sql("""
                INSERT INTO sla_policies ("Id", "Tier", "Condition", "RemediationHours",
                    "WarningBeforePercent", "Unreachable", "UpdatedBy", "UpdatedAt")
                SELECT gen_random_uuid(), seed.tier, seed.kind, seed.hours, 80, 'Default', 'system:seed', CURRENT_TIMESTAMP
                FROM (VALUES
                    (NULL, 'Kev', 48), (NULL, 'Critical', 168), (NULL, 'High', 720), (NULL, 'Medium', 2160), (NULL, 'Low', NULL),
                    ('Tier1', 'Kev', 48), ('Tier1', 'Critical', 168), ('Tier1', 'High', 720), ('Tier1', 'Medium', 2160), ('Tier1', 'Low', NULL),
                    ('Tier2', 'Kev', 72), ('Tier2', 'Critical', 336), ('Tier2', 'High', 1080), ('Tier2', 'Medium', 2880), ('Tier2', 'Low', NULL),
                    ('Tier3', 'Kev', 168), ('Tier3', 'Critical', 720), ('Tier3', 'High', 1440), ('Tier3', 'Medium', NULL), ('Tier3', 'Low', NULL),
                    ('Experimental', 'Kev', 168), ('Experimental', 'Critical', 720), ('Experimental', 'High', 1440), ('Experimental', 'Medium', NULL), ('Experimental', 'Low', NULL)
                ) AS seed(tier, kind, hours);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "sla_policies");
        }
    }
}
