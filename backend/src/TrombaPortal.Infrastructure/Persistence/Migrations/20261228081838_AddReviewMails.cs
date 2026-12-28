using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddReviewMails : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "EmailReviews",
                table: "users",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<Guid>(
                name: "RequestedByUserId",
                table: "suppressions",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "ReviewMailId",
                table: "suppressions",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "license_review_mails",
                columns: table => new
                {
                    Key = table.Column<string>(type: "text", nullable: false),
                    MailId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_license_review_mails", x => x.Key);
                });

            migrationBuilder.CreateIndex(
                name: "IX_suppressions_RequestedByUserId",
                table: "suppressions",
                column: "RequestedByUserId");

            migrationBuilder.AddForeignKey(
                name: "FK_suppressions_users_RequestedByUserId",
                table: "suppressions",
                column: "RequestedByUserId",
                principalTable: "users",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_suppressions_users_RequestedByUserId",
                table: "suppressions");

            migrationBuilder.DropTable(
                name: "license_review_mails");

            migrationBuilder.DropIndex(
                name: "IX_suppressions_RequestedByUserId",
                table: "suppressions");

            migrationBuilder.DropColumn(
                name: "EmailReviews",
                table: "users");

            migrationBuilder.DropColumn(
                name: "RequestedByUserId",
                table: "suppressions");

            migrationBuilder.DropColumn(
                name: "ReviewMailId",
                table: "suppressions");
        }
    }
}
