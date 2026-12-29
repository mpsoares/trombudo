using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiReviewCoverage : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "AddedPackagesOmitted",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ContextEntriesIncluded",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ContextEntriesOmitted",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesChanged",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesEligible",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesFiltered",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesIncluded",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesNonProduction",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesOutOfScope",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FilesUnavailable",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "OrgGuidanceVersion",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "OrgGuidanceVersion",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.Sql("""
                UPDATE ai_review_settings SET "OrgGuidanceVersion" = 1
                WHERE "CustomOrgGuidance" IS NOT NULL AND "CustomOrgGuidance" <> '';
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AddedPackagesOmitted",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "ContextEntriesIncluded",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "ContextEntriesOmitted",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesChanged",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesEligible",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesFiltered",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesIncluded",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesNonProduction",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesOutOfScope",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "FilesUnavailable",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "OrgGuidanceVersion",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "OrgGuidanceVersion",
                table: "ai_review_settings");
        }
    }
}
