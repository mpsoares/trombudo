using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPackageScores : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "package_score_settings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: true),
                    DepsDevEnabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: true),
                    RegistryDownloadsEnabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: true),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    UpdatedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_package_score_settings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "package_scores",
                columns: table => new
                {
                    PackageId = table.Column<Guid>(type: "uuid", nullable: false),
                    Status = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    SecurityScore = table.Column<short>(type: "smallint", nullable: true),
                    ActivityScore = table.Column<short>(type: "smallint", nullable: true),
                    PopularityScore = table.Column<short>(type: "smallint", nullable: true),
                    QualityScore = table.Column<short>(type: "smallint", nullable: true),
                    OverallScore = table.Column<short>(type: "smallint", nullable: true),
                    ScorecardScore = table.Column<decimal>(type: "numeric(4,2)", precision: 4, scale: 2, nullable: true),
                    MonthlyDownloads = table.Column<long>(type: "bigint", nullable: true),
                    StarsCount = table.Column<int>(type: "integer", nullable: true),
                    ForksCount = table.Column<int>(type: "integer", nullable: true),
                    LatestPublishedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    SourceRepoUrl = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    SourcesJson = table.Column<string>(type: "jsonb", nullable: false, defaultValueSql: "'[]'::jsonb"),
                    FactorsJson = table.Column<string>(type: "jsonb", nullable: false, defaultValueSql: "'{}'::jsonb"),
                    CheckedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastError = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_package_scores", x => x.PackageId);
                    table.CheckConstraint("ck_package_scores_status", "\"Status\" IN ('Ok', 'Partial', 'NotFound', 'Error')");
                    table.ForeignKey(
                        name: "FK_package_scores_packages_PackageId",
                        column: x => x.PackageId,
                        principalTable: "packages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_package_scores_CheckedAt",
                table: "package_scores",
                column: "CheckedAt");

            migrationBuilder.CreateIndex(
                name: "IX_package_scores_OverallScore",
                table: "package_scores",
                column: "OverallScore");

            migrationBuilder.CreateIndex(
                name: "IX_package_scores_SecurityScore",
                table: "package_scores",
                column: "SecurityScore");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "package_score_settings");

            migrationBuilder.DropTable(
                name: "package_scores");
        }
    }
}
