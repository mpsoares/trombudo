using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddProtectedBranchesAndReachabilityRevision : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string[]>(
                name: "ProtectedBranches",
                table: "projects",
                type: "text[]",
                nullable: false,
                defaultValue: new string[0]);

            // Until now only the default branch moved the baseline, so that is each existing project's protected set.
            migrationBuilder.Sql("""UPDATE projects SET "ProtectedBranches" = ARRAY["DefaultBranch"]""");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ReachabilityAnalyzedAt",
                table: "findings",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReachabilitySourceRevision",
                table: "findings",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ProtectedBranches",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "ReachabilityAnalyzedAt",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReachabilitySourceRevision",
                table: "findings");
        }
    }
}
