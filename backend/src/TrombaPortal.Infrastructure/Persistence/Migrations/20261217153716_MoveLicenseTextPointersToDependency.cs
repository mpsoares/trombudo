using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class MoveLicenseTextPointersToDependency : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // packages is shared by every project, so a text pointer there let one project's API key change the text another
            // project's notices report printed. The pointer now lives on each project's own dependency row. The old columns held
            // unattributable values and were only ever written by the previous build of this feature, so they are dropped, not copied.

            migrationBuilder.DropColumn(
                name: "LicenseTextSha256",
                table: "packages");

            migrationBuilder.DropColumn(
                name: "NoticeTextSha256",
                table: "packages");

            migrationBuilder.AddColumn<string>(
                name: "LicenseTextSha256",
                table: "project_dependencies",
                type: "character(64)",
                fixedLength: true,
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "NoticeTextSha256",
                table: "project_dependencies",
                type: "character(64)",
                fixedLength: true,
                maxLength: 64,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "LicenseTextSha256",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "NoticeTextSha256",
                table: "project_dependencies");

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
        }
    }
}
