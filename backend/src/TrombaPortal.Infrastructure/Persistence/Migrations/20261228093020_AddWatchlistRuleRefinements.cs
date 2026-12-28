using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddWatchlistRuleRefinements : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Product",
                table: "watchlist_rules",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Vendor",
                table: "watchlist_rules",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "VersionScope",
                table: "watchlist_rules",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "AffectedVersions",
                table: "system_advisories",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "VersionMatch",
                table: "system_advisories",
                type: "character varying(20)",
                maxLength: 20,
                nullable: false,
                defaultValue: "NotScoped");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Product",
                table: "watchlist_rules");

            migrationBuilder.DropColumn(
                name: "Vendor",
                table: "watchlist_rules");

            migrationBuilder.DropColumn(
                name: "VersionScope",
                table: "watchlist_rules");

            migrationBuilder.DropColumn(
                name: "AffectedVersions",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "VersionMatch",
                table: "system_advisories");
        }
    }
}
