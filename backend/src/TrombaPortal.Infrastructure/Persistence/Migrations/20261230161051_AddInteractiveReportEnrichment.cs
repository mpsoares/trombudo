using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddInteractiveReportEnrichment : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string[]>(
                name: "DependencyPath",
                table: "project_dependencies",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<decimal>(
                name: "CvssScore",
                table: "findings",
                type: "numeric(4,1)",
                precision: 4,
                scale: 1,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Summary",
                table: "findings",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "DependencyPath",
                table: "component_dependencies",
                type: "text[]",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DependencyPath",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CvssScore",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "Summary",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "DependencyPath",
                table: "component_dependencies");
        }
    }
}
