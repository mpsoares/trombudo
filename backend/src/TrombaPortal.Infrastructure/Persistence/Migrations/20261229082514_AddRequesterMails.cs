using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddRequesterMails : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "EmailDecisions",
                table: "users",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<bool>(
                name: "EmailReports",
                table: "users",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<Guid>(
                name: "DecisionMailId",
                table: "suppressions",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "MailId",
                table: "report_artifacts",
                type: "uuid",
                nullable: true);

            // Mark pre-upgrade decided requests and finished reports so nobody gets e-mails about old results.
            migrationBuilder.Sql("""
                UPDATE suppressions
                SET "DecisionMailId" = '00000000-0000-0000-0000-000000000000'
                WHERE "Status" IN ('Approved', 'Rejected') AND "DecisionMailId" IS NULL;

                UPDATE report_artifacts
                SET "MailId" = '00000000-0000-0000-0000-000000000000'
                WHERE "Status" IN ('Completed', 'Failed', 'Expired') AND "MailId" IS NULL;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "EmailDecisions",
                table: "users");

            migrationBuilder.DropColumn(
                name: "EmailReports",
                table: "users");

            migrationBuilder.DropColumn(
                name: "DecisionMailId",
                table: "suppressions");

            migrationBuilder.DropColumn(
                name: "MailId",
                table: "report_artifacts");
        }
    }
}
