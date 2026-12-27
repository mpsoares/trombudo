using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CompleteWatchlist : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "NotifyTeams",
                table: "watchlist_rules");

            migrationBuilder.DropColumn(
                name: "Source",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "TeamsNotifiedAt",
                table: "system_advisories");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ExploitedSince",
                table: "system_advisories",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "StartedAt",
                table: "watchlist_rules",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTimeOffset(new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)));

            migrationBuilder.AddColumn<string[]>(
                name: "Aliases",
                table: "system_advisories",
                type: "text[]",
                nullable: false,
                defaultValueSql: "'{}'::text[]");

            migrationBuilder.AddColumn<string[]>(
                name: "Sources",
                table: "system_advisories",
                type: "text[]",
                nullable: false,
                defaultValueSql: "'{}'::text[]");

            migrationBuilder.CreateTable(
                name: "watchlist_sync_states",
                columns: table => new
                {
                    RuleId = table.Column<Guid>(type: "uuid", nullable: false),
                    Source = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    LastSucceededAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastError = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    LastErrorAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_watchlist_sync_states", x => new { x.RuleId, x.Source });
                    table.ForeignKey(
                        name: "FK_watchlist_sync_states_watchlist_rules_RuleId",
                        column: x => x.RuleId,
                        principalTable: "watchlist_rules",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_watchlist_rules_Keyword",
                table: "watchlist_rules",
                column: "Keyword",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_system_advisories_Aliases",
                table: "system_advisories",
                column: "Aliases")
                .Annotation("Npgsql:IndexMethod", "gin");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "watchlist_sync_states");

            migrationBuilder.DropIndex(
                name: "IX_watchlist_rules_Keyword",
                table: "watchlist_rules");

            migrationBuilder.DropIndex(
                name: "IX_system_advisories_Aliases",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "StartedAt",
                table: "watchlist_rules");

            migrationBuilder.DropColumn(
                name: "Aliases",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "Sources",
                table: "system_advisories");

            migrationBuilder.DropColumn(
                name: "ExploitedSince",
                table: "system_advisories");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "TeamsNotifiedAt",
                table: "system_advisories",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "NotifyTeams",
                table: "watchlist_rules",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "Source",
                table: "system_advisories",
                type: "character varying(50)",
                maxLength: 50,
                nullable: false,
                defaultValue: "");
        }
    }
}
