using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPhase2IntegrationsAndOutbox : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "outbox_messages",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    EventType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    DeduplicationKey = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    PayloadJson = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ProcessedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    AttemptCount = table.Column<int>(type: "integer", nullable: false),
                    NextAttemptAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastError = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_outbox_messages", x => x.Id);
                    table.ForeignKey(
                        name: "FK_outbox_messages_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "project_azure_devops_integrations",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    OrganizationUrl = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    AzureProject = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    WorkItemType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    AreaPath = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                    IterationPath = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                    PersonalAccessToken = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    AutoCreateEnabled = table.Column<bool>(type: "boolean", nullable: false),
                    AutoCreateMinSeverity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    AutoCreateOnKev = table.Column<bool>(type: "boolean", nullable: false),
                    AutoCreateEpssThreshold = table.Column<decimal>(type: "numeric(6,5)", precision: 6, scale: 5, nullable: false),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_azure_devops_integrations", x => x.Id);
                    table.ForeignKey(
                        name: "FK_project_azure_devops_integrations_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "project_teams_integrations",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    WebhookUrl = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: false),
                    MinimumSeverity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    EpssThreshold = table.Column<decimal>(type: "numeric(6,5)", precision: 6, scale: 5, nullable: false),
                    NotifyOnSuppressionRequested = table.Column<bool>(type: "boolean", nullable: false),
                    NotifyOnSuppressionExpiringSoon = table.Column<bool>(type: "boolean", nullable: false),
                    UpdatedBy = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_project_teams_integrations", x => x.Id);
                    table.ForeignKey(
                        name: "FK_project_teams_integrations_projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_outbox_messages_DeduplicationKey",
                table: "outbox_messages",
                column: "DeduplicationKey",
                unique: true,
                filter: "\"DeduplicationKey\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_outbox_messages_ProcessedAt_NextAttemptAt",
                table: "outbox_messages",
                columns: new[] { "ProcessedAt", "NextAttemptAt" });

            migrationBuilder.CreateIndex(
                name: "IX_outbox_messages_ProjectId",
                table: "outbox_messages",
                column: "ProjectId");

            migrationBuilder.CreateIndex(
                name: "IX_project_azure_devops_integrations_ProjectId",
                table: "project_azure_devops_integrations",
                column: "ProjectId",
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "IX_project_teams_integrations_ProjectId",
                table: "project_teams_integrations",
                column: "ProjectId",
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "outbox_messages");

            migrationBuilder.DropTable(
                name: "project_azure_devops_integrations");

            migrationBuilder.DropTable(
                name: "project_teams_integrations");
        }
    }
}
