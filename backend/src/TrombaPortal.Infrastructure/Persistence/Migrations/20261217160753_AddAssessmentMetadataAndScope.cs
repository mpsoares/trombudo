using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAssessmentMetadataAndScope : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "AssessmentId",
                table: "scans",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "AssessmentStatus",
                table: "scans",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "ReportViewFilters",
                table: "scans",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReportViewKind",
                table: "scans",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReportViewSplitKey",
                table: "scans",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ReportViewTotal",
                table: "scans",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "ReportViewVisible",
                table: "scans",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "SourceRevision",
                table: "scans",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "BaselineAssessmentStatus",
                table: "projects",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "BaselineReportView",
                table: "projects",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "BaselineScanId",
                table: "projects",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ExcludedBy",
                table: "project_dependencies",
                type: "character varying(300)",
                maxLength: 300,
                nullable: true);

            migrationBuilder.AddColumn<string[]>(
                name: "Hashes",
                table: "project_dependencies",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "IsDev",
                table: "project_dependencies",
                type: "boolean",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "IsExcluded",
                table: "project_dependencies",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "IsTestProject",
                table: "project_dependencies",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "IsUnconfirmed",
                table: "findings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateIndex(
                name: "IX_projects_BaselineAssessmentStatus",
                table: "projects",
                column: "BaselineAssessmentStatus");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_projects_BaselineAssessmentStatus",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "AssessmentId",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "AssessmentStatus",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ReportViewFilters",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ReportViewKind",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ReportViewSplitKey",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ReportViewTotal",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "ReportViewVisible",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "SourceRevision",
                table: "scans");

            migrationBuilder.DropColumn(
                name: "BaselineAssessmentStatus",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "BaselineReportView",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "BaselineScanId",
                table: "projects");

            migrationBuilder.DropColumn(
                name: "ExcludedBy",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "Hashes",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "IsDev",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "IsExcluded",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "IsTestProject",
                table: "project_dependencies");

            migrationBuilder.DropColumn(
                name: "IsUnconfirmed",
                table: "findings");
        }
    }
}
