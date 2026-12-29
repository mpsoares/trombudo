using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiFindingValidation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ValidationOutcome",
                table: "ai_review_findings",
                type: "character varying(24)",
                maxLength: 24,
                nullable: false,
                defaultValue: "Unknown");

            // Workflow states alone cannot tell us whether a reviewer validated the issue.
            migrationBuilder.Sql("""
                UPDATE ai_review_findings SET "ValidationOutcome" = "TriageStatus"
                WHERE "TriageStatus" IN ('Confirmed', 'FalsePositive')
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ValidationOutcome",
                table: "ai_review_findings");
        }
    }
}
