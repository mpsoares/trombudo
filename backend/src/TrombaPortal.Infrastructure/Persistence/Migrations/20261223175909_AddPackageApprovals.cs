using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPackageApprovals : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "IdentificationRuleId",
                table: "packages",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IdentifiedLicense",
                table: "packages",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "license_identification_rules",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Ecosystem = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    NamePattern = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                    VersionPattern = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: true),
                    LicenseId = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Category = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Reason = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: false),
                    Reference = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_license_identification_rules", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "package_decisions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Ecosystem = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    NamePattern = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                    VersionPattern = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: true),
                    Decision = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    LicensesAtReview = table.Column<string[]>(type: "text[]", nullable: false),
                    Notes = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    EvidenceRef = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    ReviewedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    ReviewedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RevokedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_package_decisions", x => x.Id);
                    table.ForeignKey(
                        name: "FK_package_decisions_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_packages_IdentificationRuleId",
                table: "packages",
                column: "IdentificationRuleId");

            migrationBuilder.CreateIndex(
                name: "IX_license_identification_rules_Ecosystem_NamePattern_VersionP~",
                table: "license_identification_rules",
                columns: new[] { "Ecosystem", "NamePattern", "VersionPattern" },
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "IX_package_decisions_ProjectId_Ecosystem_NamePattern_VersionPa~",
                table: "package_decisions",
                columns: new[] { "ProjectId", "Ecosystem", "NamePattern", "VersionPattern" },
                unique: true,
                filter: "\"RevokedAt\" IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.AddForeignKey(
                name: "FK_packages_license_identification_rules_IdentificationRuleId",
                table: "packages",
                column: "IdentificationRuleId",
                principalTable: "license_identification_rules",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);

            // The query side of EffectiveLicense.Resolve. Keep the two the same.
            migrationBuilder.Sql("""
                CREATE FUNCTION effective_license(dependency text, package text, identified text) RETURNS text
                LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
                    SELECT CASE
                        WHEN upper(btrim(coalesce(dependency, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN dependency
                        WHEN upper(btrim(coalesce(package, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN package
                        ELSE coalesce(
                            nullif(btrim(identified, E' \t\r\n'), ''),
                            nullif(btrim(dependency, E' \t\r\n'), ''),
                            nullif(btrim(package, E' \t\r\n'), ''))
                    END
                $$;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP FUNCTION effective_license(text, text, text);");

            migrationBuilder.DropForeignKey(
                name: "FK_packages_license_identification_rules_IdentificationRuleId",
                table: "packages");

            migrationBuilder.DropTable(
                name: "license_identification_rules");

            migrationBuilder.DropTable(
                name: "package_decisions");

            migrationBuilder.DropIndex(
                name: "IX_packages_IdentificationRuleId",
                table: "packages");

            migrationBuilder.DropColumn(
                name: "IdentificationRuleId",
                table: "packages");

            migrationBuilder.DropColumn(
                name: "IdentifiedLicense",
                table: "packages");
        }
    }
}
