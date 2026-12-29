using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddAiReviewBenchmarks : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ai_benchmark_sets",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    NameKey = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    Version = table.Column<int>(type: "integer", nullable: false),
                    Description = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    Status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false, defaultValue: "Pending"),
                    CasesJson = table.Column<string>(type: "jsonb", nullable: false),
                    CasesSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    ProposedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    ProposedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DecidedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    DecidedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_benchmark_sets", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ai_benchmark_runs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    BenchmarkSetId = table.Column<Guid>(type: "uuid", nullable: false),
                    SetName = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    SetVersion = table.Column<int>(type: "integer", nullable: false),
                    CasesSha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    PromptVersion = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    ModelsJson = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ErrorMessage = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_benchmark_runs", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_benchmark_runs_ai_benchmark_sets_BenchmarkSetId",
                        column: x => x.BenchmarkSetId,
                        principalTable: "ai_benchmark_sets",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ai_benchmark_results",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    RunId = table.Column<Guid>(type: "uuid", nullable: false),
                    Model = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    CaseId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Outcome = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    ErrorReason = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    ExpectedCount = table.Column<int>(type: "integer", nullable: false),
                    PredictedCount = table.Column<int>(type: "integer", nullable: false),
                    TruePositives = table.Column<int>(type: "integer", nullable: false),
                    FalsePositives = table.Column<int>(type: "integer", nullable: false),
                    FalseNegatives = table.Column<int>(type: "integer", nullable: false),
                    LatencyMs = table.Column<long>(type: "bigint", nullable: false),
                    InputTokens = table.Column<int>(type: "integer", nullable: false),
                    OutputTokens = table.Column<int>(type: "integer", nullable: false),
                    EstimatedCostUsd = table.Column<decimal>(type: "numeric(10,6)", precision: 10, scale: 6, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ai_benchmark_results", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ai_benchmark_results_ai_benchmark_runs_RunId",
                        column: x => x.RunId,
                        principalTable: "ai_benchmark_runs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ai_benchmark_results_RunId_Model_CaseId",
                table: "ai_benchmark_results",
                columns: new[] { "RunId", "Model", "CaseId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ai_benchmark_runs_BenchmarkSetId",
                table: "ai_benchmark_runs",
                column: "BenchmarkSetId");

            migrationBuilder.CreateIndex(
                name: "IX_ai_benchmark_runs_CreatedAt",
                table: "ai_benchmark_runs",
                column: "CreatedAt",
                descending: new bool[0]);

            migrationBuilder.CreateIndex(
                name: "IX_ai_benchmark_sets_NameKey",
                table: "ai_benchmark_sets",
                column: "NameKey",
                unique: true,
                filter: "\"Status\" = 'Pending'");

            migrationBuilder.CreateIndex(
                name: "IX_ai_benchmark_sets_NameKey_Version",
                table: "ai_benchmark_sets",
                columns: new[] { "NameKey", "Version" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ai_benchmark_results");

            migrationBuilder.DropTable(
                name: "ai_benchmark_runs");

            migrationBuilder.DropTable(
                name: "ai_benchmark_sets");
        }
    }
}
