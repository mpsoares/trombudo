using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPackageHealth : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "package_health",
                columns: table => new
                {
                    PackageId = table.Column<Guid>(type: "uuid", nullable: false),
                    RegistryStatus = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    IsDeprecated = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    DeprecationMessage = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    DeprecationReasons = table.Column<string[]>(type: "text[]", nullable: true),
                    AlternativePackage = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    IsUnlisted = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    LatestVersion = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    LatestPublishedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    TyposquatOf = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    CheckedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastError = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_package_health", x => x.PackageId);
                    table.CheckConstraint("ck_package_health_registry_status", "\"RegistryStatus\" IN ('Ok', 'NotFound', 'VersionNotFound', 'Error')");
                    table.ForeignKey(
                        name: "FK_package_health_packages_PackageId",
                        column: x => x.PackageId,
                        principalTable: "packages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "package_health_settings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: true),
                    AbandonedAfterDays = table.Column<int>(type: "integer", nullable: false, defaultValue: 730),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    UpdatedAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_package_health_settings", x => x.Id);
                    table.CheckConstraint("ck_package_health_settings_abandoned_days", "\"AbandonedAfterDays\" >= 90 AND \"AbandonedAfterDays\" <= 3650");
                });

            migrationBuilder.CreateIndex(
                name: "IX_package_health_CheckedAt",
                table: "package_health",
                column: "CheckedAt");

            migrationBuilder.CreateIndex(
                name: "IX_package_health_LatestPublishedAt",
                table: "package_health",
                column: "LatestPublishedAt");

            migrationBuilder.CreateIndex(
                name: "IX_package_health_PackageId_deprecated",
                table: "package_health",
                column: "PackageId",
                filter: "\"IsDeprecated\"");

            migrationBuilder.CreateIndex(
                name: "IX_package_health_PackageId_typosquat",
                table: "package_health",
                column: "PackageId",
                filter: "\"TyposquatOf\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_package_health_PackageId_unlisted",
                table: "package_health",
                column: "PackageId",
                filter: "\"IsUnlisted\"");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "package_health");

            migrationBuilder.DropTable(
                name: "package_health_settings");
        }
    }
}
