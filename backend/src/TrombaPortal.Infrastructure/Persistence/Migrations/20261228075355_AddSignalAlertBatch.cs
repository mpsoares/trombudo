using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddSignalAlertBatch : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "AlertBatchId",
                table: "exploitation_signals",
                type: "uuid",
                nullable: true);

            // Signals from before are not mailed. No e-mail has this ID.
            migrationBuilder.Sql("""UPDATE exploitation_signals SET "AlertBatchId" = '00000000-0000-0000-0000-000000000000';""");

            migrationBuilder.CreateIndex(
                name: "IX_exploitation_signals_AlertBatchId",
                table: "exploitation_signals",
                column: "AlertBatchId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_exploitation_signals_AlertBatchId",
                table: "exploitation_signals");

            migrationBuilder.DropColumn(
                name: "AlertBatchId",
                table: "exploitation_signals");
        }
    }
}
