using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddReleases : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "releases",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProductId = table.Column<Guid>(type: "uuid", nullable: false),
                    Version = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    ReleasedOn = table.Column<DateOnly>(type: "date", nullable: false),
                    SupportEndsOn = table.Column<DateOnly>(type: "date", nullable: false),
                    SupportReason = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    IsSubstantialModification = table.Column<bool>(type: "boolean", nullable: false),
                    WithdrawnAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    WithdrawnReason = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_releases", x => x.Id);
                    table.ForeignKey(
                        name: "FK_releases_products_ProductId",
                        column: x => x.ProductId,
                        principalTable: "products",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "release_projects",
                columns: table => new
                {
                    ReleaseId = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    ScanId = table.Column<Guid>(type: "uuid", nullable: true),
                    CommitSha = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    UploadSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    UploadFileName = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    IsPartial = table.Column<bool>(type: "boolean", nullable: false),
                    SbomJson = table.Column<string>(type: "text", nullable: false),
                    SbomSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_release_projects", x => new { x.ReleaseId, x.ProjectId });
                    table.ForeignKey(
                        name: "FK_release_projects_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_release_projects_releases_ReleaseId",
                        column: x => x.ReleaseId,
                        principalTable: "releases",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "release_packages",
                columns: table => new
                {
                    ReleaseId = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    PackageId = table.Column<Guid>(type: "uuid", nullable: false),
                    IsTransitive = table.Column<bool>(type: "boolean", nullable: false),
                    IsDev = table.Column<bool>(type: "boolean", nullable: true),
                    License = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_release_packages", x => new { x.ReleaseId, x.ProjectId, x.PackageId });
                    table.ForeignKey(
                        name: "FK_release_packages_packages_PackageId",
                        column: x => x.PackageId,
                        principalTable: "packages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_release_packages_release_projects_ReleaseId_ProjectId",
                        columns: x => new { x.ReleaseId, x.ProjectId },
                        principalTable: "release_projects",
                        principalColumns: new[] { "ReleaseId", "ProjectId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_release_packages_PackageId",
                table: "release_packages",
                column: "PackageId");

            migrationBuilder.CreateIndex(
                name: "IX_release_projects_ProjectId",
                table: "release_projects",
                column: "ProjectId");

            migrationBuilder.CreateIndex(
                name: "IX_releases_ProductId_Version",
                table: "releases",
                columns: new[] { "ProductId", "Version" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "release_packages");

            migrationBuilder.DropTable(
                name: "release_projects");

            migrationBuilder.DropTable(
                name: "releases");
        }
    }
}
