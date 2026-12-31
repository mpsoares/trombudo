using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiFixBudgetsAndUsage : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "AiFixDailyRequestLimit",
                table: "users",
                type: "integer",
                nullable: true,
                defaultValue: 50);

            migrationBuilder.AddColumn<long>(
                name: "AiFixMonthlyTokenLimit",
                table: "users",
                type: "bigint",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.AddColumn<int>(
                name: "AiFixMaxOutputTokens",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 4000);

            migrationBuilder.AddColumn<int>(
                name: "AiFixMaxPatchFiles",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 8);

            migrationBuilder.AddColumn<int>(
                name: "AiFixMaxPayloadBytes",
                table: "ai_review_settings",
                type: "integer",
                nullable: false,
                defaultValue: 65536);

            migrationBuilder.AddColumn<string>(
                name: "AiFixModel",
                table: "ai_review_settings",
                type: "character varying(120)",
                maxLength: 120,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "AiFixMonthlyTokenLimit",
                table: "ai_review_settings",
                type: "bigint",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.CreateTable(
                name: "ai_fix_usage_logs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Scope = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Model = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    InputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    OutputTokens = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    EstimatedCostUsd = table.Column<decimal>(type: "numeric(12,6)", precision: 12, scale: 6, nullable: true),
                    Outcome = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Reason = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    DurationMs = table.Column<long>(type: "bigint", nullable: true),
                    OccurredAtUtc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_fix_usage_logs", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_fix_usage_logs_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                    table.ForeignKey(
                        name: "FK_ai_fix_usage_logs_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ai_fix_usage_logs_OccurredAtUtc",
                table: "ai_fix_usage_logs",
                column: "OccurredAtUtc",
                descending: new bool[0]);

            migrationBuilder.CreateIndex(
                name: "IX_ai_fix_usage_logs_ProjectId",
                table: "ai_fix_usage_logs",
                column: "ProjectId");

            migrationBuilder.CreateIndex(
                name: "IX_ai_fix_usage_logs_UserId_OccurredAtUtc",
                table: "ai_fix_usage_logs",
                columns: new[] { "UserId", "OccurredAtUtc" },
                descending: new[] { false, true });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ai_fix_usage_logs");

            migrationBuilder.DropColumn(
                name: "AiFixDailyRequestLimit",
                table: "users");

            migrationBuilder.DropColumn(
                name: "AiFixMonthlyTokenLimit",
                table: "users");

            migrationBuilder.DropColumn(
                name: "AiFixMaxOutputTokens",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "AiFixMaxPatchFiles",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "AiFixMaxPayloadBytes",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "AiFixModel",
                table: "ai_review_settings");

            migrationBuilder.DropColumn(
                name: "AiFixMonthlyTokenLimit",
                table: "ai_review_settings");
        }
    }
}
