using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddFindingReachability : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Reachability",
                table: "findings",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "ReachabilityEvidence",
                table: "findings",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReachabilityLevel",
                table: "findings",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReachabilityReason",
                table: "findings",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "ReachabilitySymbols",
                table: "findings",
                type: "text[]",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Reachability",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReachabilityEvidence",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReachabilityLevel",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReachabilityReason",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReachabilitySymbols",
                table: "findings");
        }
    }
}
