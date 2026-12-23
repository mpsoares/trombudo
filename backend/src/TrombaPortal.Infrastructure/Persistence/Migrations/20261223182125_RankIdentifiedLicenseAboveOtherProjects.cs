using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TrombaPortal.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RankIdentifiedLicenseAboveOtherProjects : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {

            // The query side of EffectiveLicense.Resolve. Keep the two the same.
            migrationBuilder.Sql("""
                CREATE OR REPLACE FUNCTION effective_license(dependency text, package text, identified text) RETURNS text
                LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
                    SELECT CASE
                        WHEN upper(btrim(coalesce(dependency, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN dependency
                        WHEN nullif(btrim(identified, E' \t\r\n'), '') IS NOT NULL THEN btrim(identified, E' \t\r\n')
                        WHEN upper(btrim(coalesce(package, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN package
                        ELSE coalesce(nullif(btrim(dependency, E' \t\r\n'), ''), nullif(btrim(package, E' \t\r\n'), ''))
                    END
                $$;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {

            migrationBuilder.Sql("""
                CREATE OR REPLACE FUNCTION effective_license(dependency text, package text, identified text) RETURNS text
                LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
                    SELECT CASE
                        WHEN upper(btrim(coalesce(dependency, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN dependency
                        WHEN upper(btrim(coalesce(package, ''), E' \t\r\n')) NOT IN ('', 'UNKNOWN', 'NOASSERTION', 'NONE') THEN package
                        WHEN nullif(btrim(identified, E' \t\r\n'), '') IS NOT NULL THEN btrim(identified, E' \t\r\n')
                        ELSE coalesce(nullif(btrim(dependency, E' \t\r\n'), ''), nullif(btrim(package, E' \t\r\n'), ''))
                    END
                $$;
                """);
        }
    }
}
