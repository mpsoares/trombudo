using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPhase3ProjectManagement : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ArchivedAt",
                table: "projects",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CriticalityTier",
                table: "projects",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "Tier2");

            migrationBuilder.AddColumn<Guid>(
                name: "GroupId",
                table: "projects",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "IsArchived",
                table: "projects",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "OwnerEmail",
                table: "projects",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OwnerTeam",
                table: "projects",
                type: "character varying(150)",
                maxLength: 150,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TagsJson",
                table: "projects",
                type: "jsonb",
                nullable: false,
                defaultValue: "[]");

            migrationBuilder.CreateTable(
                name: "project_groups",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Slug = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: false),
                    Name = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    Description = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_groups", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_projects_GroupId",
                table: "projects",
                column: "GroupId");

            migrationBuilder.CreateIndex(
                name: "IX_projects_IsArchived",
                table: "projects",
                column: "IsArchived");

            migrationBuilder.CreateIndex(
                name: "IX_projects_OwnerTeam",
                table: "projects",
                column: "OwnerTeam");

            migrationBuilder.CreateIndex(
                name: "IX_project_groups_Slug",
                table: "project_groups",
                column: "Slug",
                unique: true);

            migrationBuilder.AddForeignKey(
                name: "FK_projects_project_groups_GroupId",
                table: "projects",
                column: "GroupId",
                principalTable: "project_groups",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_projects_project_groups_GroupId",
                table: "projects");

            migrationBuilder.DropTable(
                name: "project_groups");

            migrationBuilder.DropIndex(
                name: "IX_projects_GroupId",
                table: "projects");

            migrationBuilder.DropIndex(
                name: "IX_projects_IsArchived",
                table: "projects");

            migrationBuilder.DropIndex(
                name: "IX_projects_OwnerTeam",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "ArchivedAt",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "CriticalityTier",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "GroupId",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "IsArchived",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "OwnerEmail",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "OwnerTeam",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "TagsJson",
                table: "projects");
        }
    }
}
