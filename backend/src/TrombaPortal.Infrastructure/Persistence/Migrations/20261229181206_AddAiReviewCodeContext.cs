using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiReviewCodeContext : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "IncludeCodeContext",
                table: "project_ai_review_settings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<int>(
                name: "CodeContextBytes",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "CodeContextEntriesIncluded",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "CodeContextEntriesOmitted",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AllowCodeContext",
                table: "ai_review_settings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<int>(
                name: "MaxContextBytes",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 16384);

            migrationBuilder.AddColumn<int>(
                name: "MaxContextEntries",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 10);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "IncludeCodeContext",
                table: "project_ai_review_settings");

            migrationBuilder.DropColumn(
                name: "CodeContextBytes",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "CodeContextEntriesIncluded",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "CodeContextEntriesOmitted",
                table: "ai_reviews");

            migrationBuilder.DropColumn(
                name: "AllowCodeContext",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "MaxContextBytes",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "MaxContextEntries",
                table: "ai_review_settings");
        }
    }
}
