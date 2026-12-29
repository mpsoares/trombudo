using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddProjectAiReviewGuidance : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "GuidanceVersion",
                table: "ai_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "project_ai_review_guidance",
                columns: table => new
                {
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Version = table.Column<int>(type: "integer", nullable: false),
                    Status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Purpose = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    TechnologyStack = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Architecture = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Authentication = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    DataSensitivity = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Exposure = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Instructions = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    ProposedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    ProposedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DecidedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    DecidedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_ai_review_guidance", x => new { x.ProjectId, x.Version });
                    table.ForeignKey(
                        name: "FK_project_ai_review_guidance_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_project_ai_review_guidance_ProjectId",
                table: "project_ai_review_guidance",
                column: "ProjectId",
                unique: true,
                filter: "\"Status\" = 'Pending'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "project_ai_review_guidance");

            migrationBuilder.DropColumn(
                name: "GuidanceVersion",
                table: "ai_reviews");
        }
    }
}
