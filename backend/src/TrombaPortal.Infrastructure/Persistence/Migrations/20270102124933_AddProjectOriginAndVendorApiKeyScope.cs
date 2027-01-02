using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddProjectOriginAndVendorApiKeyScope : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Origin",
                table: "projects",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false,
                defaultValue: "FirstParty");

            migrationBuilder.AddColumn<string>(
                name: "VendorContactEmail",
                table: "projects",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "VendorName",
                table: "projects",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "VendorProductVersion",
                table: "projects",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Scope",
                table: "api_keys",
                type: "character varying(24)",
                maxLength: 24,
                nullable: false,
                defaultValue: "Full");

            migrationBuilder.CreateIndex(
                name: "IX_projects_Origin",
                table: "projects",
                column: "Origin");

            migrationBuilder.AddCheckConstraint(
                name: "ck_projects_origin",
                table: "projects",
                sql: "\"Origin\" IN ('FirstParty', 'ThirdParty')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_api_keys_scope",
                table: "api_keys",
                sql: "\"Scope\" IN ('Full', 'VendorIngest')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_api_keys_vendor_scoped",
                table: "api_keys",
                sql: "\"Scope\" <> 'VendorIngest' OR \"ProjectId\" IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Without the scope column a vendor key would become a full pipeline key.
            migrationBuilder.Sql("""UPDATE api_keys SET "RevokedAt" = now() WHERE "Scope" = 'VendorIngest' AND "RevokedAt" IS NULL;""");

            migrationBuilder.DropIndex(
                name: "IX_projects_Origin",
                table: "projects");

            migrationBuilder.DropCheckConstraint(
                name: "ck_projects_origin",
                table: "projects");

            migrationBuilder.DropCheckConstraint(
                name: "ck_api_keys_scope",
                table: "api_keys");

            migrationBuilder.DropCheckConstraint(
                name: "ck_api_keys_vendor_scoped",
                table: "api_keys");

            migrationBuilder.DropColumn(
                name: "Origin",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "VendorContactEmail",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "VendorName",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "VendorProductVersion",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "Scope",
                table: "api_keys");
        }
    }
}
