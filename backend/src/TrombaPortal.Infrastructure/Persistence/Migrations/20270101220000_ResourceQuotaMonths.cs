using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace TrombaPortal.Infrastructure.Persistence.Migrations;

[DbContext(typeof(TrombaDbContext))]
[Migration("20270101220000_ResourceQuotaMonths")]
public sealed class ResourceQuotaMonths : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE resource_quota_months (
            month date PRIMARY KEY,
            accepted_uploads bigint NOT NULL CHECK (accepted_uploads >= 0)
        );
        """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql("DROP TABLE resource_quota_months");
}
