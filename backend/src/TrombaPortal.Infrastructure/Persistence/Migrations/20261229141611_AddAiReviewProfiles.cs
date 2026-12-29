using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiReviewProfiles : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ComponentRules",
                table: "project_ai_review_guidance",
                type: "jsonb",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ProfileId",
                table: "project_ai_review_guidance",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<int[]>(
                name: "GuidanceCounts",
                table: "ai_reviews",
                type: "integer[]",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ComponentRules",
                table: "project_ai_review_guidance");

            migrationBuilder.DropColumn(
                name: "ProfileId",
                table: "project_ai_review_guidance");

            migrationBuilder.DropColumn(
                name: "GuidanceCounts",
                table: "ai_reviews");
        }
    }
}
