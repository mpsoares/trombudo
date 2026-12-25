using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddSuppressionRequestBranch : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "RequestedFromBranch",
                table: "suppressions",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            // Requests imported from a rule file before this column existed. Older audit entries do not name the branch.
            migrationBuilder.Sql("""
                UPDATE suppressions s SET "RequestedFromBranch" = coalesce(left(a."DetailsJson"::jsonb->>'branch', 200), '')
                FROM audit_logs a
                WHERE a."Action" = 'Suppression.ImportedFromCli' AND a."EntityId" = s."Id"::text;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "RequestedFromBranch",
                table: "suppressions");
        }
    }
}
