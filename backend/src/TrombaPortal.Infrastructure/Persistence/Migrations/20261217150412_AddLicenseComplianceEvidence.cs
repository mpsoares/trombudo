using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddLicenseComplianceEvidence : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "CurationAuthor",
                table: "project_dependencies",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationCatalog",
                table: "project_dependencies",
                type: "character varying(300)",
                maxLength: 300,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationDetectedLicense",
                table: "project_dependencies",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationDetectedSource",
                table: "project_dependencies",
                type: "character varying(40)",
                maxLength: 40,
                nullable: true);

            migrationBuilder.AddColumn<DateOnly>(
                name: "CurationExpires",
                table: "project_dependencies",
                type: "date",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationReason",
                table: "project_dependencies",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationReference",
                table: "project_dependencies",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationReplacement",
                table: "project_dependencies",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<DateOnly>(
                name: "CurationReviewBy",
                table: "project_dependencies",
                type: "date",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationRule",
                table: "project_dependencies",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationRuleVersion",
                table: "project_dependencies",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationStatus",
                table: "project_dependencies",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CurationWhen",
                table: "project_dependencies",
                type: "character varying(20)",
                maxLength: 20,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "License",
                table: "project_dependencies",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseSource",
                table: "project_dependencies",
                type: "character varying(40)",
                maxLength: 40,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "Obligations",
                table: "project_dependencies",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseTextSha256",
                table: "packages",
                type: "character(64)",
                fixedLength: true,
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "NoticeTextSha256",
                table: "packages",
                type: "character(64)",
                fixedLength: true,
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "license_texts",
                columns: table => new
                {
                    Sha256 = table.Column<string>(type: "character(64)", fixedLength: true, maxLength: 64, nullable: false),
                    Content = table.Column<string>(type: "text", nullable: false),
                    SizeBytes = table.Column<int>(type: "integer", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_license_texts", x => x.Sha256);
                });

            migrationBuilder.CreateIndex(
                name: "IX_project_dependencies_CurationStatus",
                table: "project_dependencies",
                column: "CurationStatus");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "license_texts");

            migrationBuilder.DropIndex(
                name: "IX_project_dependencies_CurationStatus",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationAuthor",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationCatalog",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationDetectedLicense",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationDetectedSource",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationExpires",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationReason",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationReference",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationReplacement",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationReviewBy",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationRule",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationRuleVersion",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationStatus",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "CurationWhen",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "License",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "LicenseSource",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "Obligations",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "LicenseTextSha256",
                table: "packages");

            migrationBuilder.DropColumn(
                name: "NoticeTextSha256",
                table: "packages");
        }
    }
}
