using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddSystemAdvisoriesWatchlist : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "watchlist_rules",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Keyword = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    MinSeverity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    RequireKev = table.Column<bool>(type: "boolean", nullable: false),
                    NotifyTeams = table.Column<bool>(type: "boolean", nullable: false),
                    CreateWorkItem = table.Column<bool>(type: "boolean", nullable: false),
                    TargetAreaPath = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: true),
                    TargetTags = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: true),
                    IsEnabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_watchlist_rules", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "system_advisories",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ExternalId = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Title = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                    Summary = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    Vendor = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    Product = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    Severity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    CvssScore = table.Column<decimal>(type: "numeric(3,1)", precision: 3, scale: 1, nullable: true),
                    IsKev = table.Column<bool>(type: "boolean", nullable: false),
                    Source = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    PublishedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Status = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Notes = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: true),
                    WorkItemId = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    WorkItemUrl = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    MatchedRuleId = table.Column<Guid>(type: "uuid", nullable: true),
                    MatchedKeyword = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    TeamsNotifiedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    FirstSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_system_advisories", x => x.Id);
                    table.ForeignKey(
                        name: "FK_system_advisories_watchlist_rules_MatchedRuleId",
                        column: x => x.MatchedRuleId,
                        principalTable: "watchlist_rules",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateIndex(
                name: "IX_system_advisories_ExternalId",
                table: "system_advisories",
                column: "ExternalId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_system_advisories_MatchedRuleId",
                table: "system_advisories",
                column: "MatchedRuleId");

            migrationBuilder.CreateIndex(
                name: "IX_system_advisories_Status_FirstSeenAt",
                table: "system_advisories",
                columns: new[] { "Status", "FirstSeenAt" });

            migrationBuilder.CreateIndex(
                name: "IX_watchlist_rules_IsEnabled",
                table: "watchlist_rules",
                column: "IsEnabled");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "system_advisories");

            migrationBuilder.DropTable(
                name: "watchlist_rules");
        }
    }
}
