using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddScanSbomImport : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ImportFileName",
                table: "scans",
                type: "character varying(255)",
                maxLength: 255,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ImportFormat",
                table: "scans",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ImportGenerator",
                table: "scans",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ImportSha256",
                table: "scans",
                type: "char(64)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ImportSpecVersion",
                table: "scans",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ImportFileName",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ImportFormat",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ImportGenerator",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ImportSha256",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ImportSpecVersion",
                table: "scans");
        }
    }
}
