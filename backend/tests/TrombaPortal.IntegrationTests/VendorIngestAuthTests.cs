using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Third-party projects, and the keys with which a vendor sends SBOMs for them and can do nothing else.</summary>
public sealed class VendorIngestAuthTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private const string Sbom = """
        {"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"bom-ref":"app","type":"application","name":"vendor-app"}},
         "components":[{"bom-ref":"a","type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0","licenses":[{"license":{"id":"MIT"}}]}],"dependencies":[{"ref":"app","dependsOn":["a"]}]}
        """;

    [Fact]
    public async Task A_vendor_key_belongs_to_a_third_party_project()
    {
        var (own, vendor) = (await CreateProjectAsync("own-app", "FirstParty"), await CreateProjectAsync("vendor-app"));
        using var admin = Client(AuthRoles.Admin);

        Assert.Equal(HttpStatusCode.BadRequest, (await CreateKeyAsync(admin, null)).StatusCode);
        var refused = await CreateKeyAsync(admin, own);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("VendorIngest keys may only be scoped to ThirdParty projects.", await refused.Content.ReadAsStringAsync());

        var created = await ReadAsync(await CreateKeyAsync(admin, vendor), HttpStatusCode.Created);
        Assert.Equal("VendorIngest", created.GetProperty("scope").GetString());
        var id = created.GetProperty("id").GetGuid();
        Assert.Equal("VendorIngest", Assert.Single((await admin.GetFromJsonAsync<JsonElement>($"/api/v1/api-keys?projectId={vendor}")).EnumerateArray()).GetProperty("scope").GetString());
        Assert.Equal("VendorIngest", (await ReadAsync(await admin.PostAsJsonAsync($"/api/v1/api-keys/{id}/rotate", new { }))).GetProperty("scope").GetString());
        var audit = await WithDbAsync(db => db.AuditLogs.Where(a => a.EntityId == id.ToString()).Select(a => a.DetailsJson!).ToListAsync());
        Assert.Equal(2, audit.Count);
        Assert.All(audit, a => Assert.Contains("VendorIngest", a));
        Assert.Equal("Full", (await ReadAsync(await admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "ci", projectId = vendor }), HttpStatusCode.Created)).GetProperty("scope").GetString());
    }

    [Fact]
    public async Task A_vendor_key_sends_sboms_for_its_project_and_changes_nothing_else()
    {
        var project = await CreateProjectAsync("vendor-app");
        using var vendor = await VendorAsync(project);

        var response = await PushAsync(vendor, "vendor-app", ("productVersion", "4.2"), ("projectName", "Renamed"), ("repositoryUrl", "https://evil.example.test/x"), ("defaultBranch", "other"));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await PushAsync(vendor, "vendor-app", ("branch", "feature"), ("productVersion", "5.0-beta"))).StatusCode);
        var stored = await WithDbAsync(db => db.Projects.AsNoTracking().SingleAsync(p => p.Id == project));
        Assert.Equal(("4.2", "vendor-app", null, "main"), (stored.VendorProductVersion, stored.Name, stored.RepositoryUrl, stored.DefaultBranch));
        Assert.Equal(1, await WithDbAsync(db => db.ProjectDependencies.CountAsync(d => d.ProjectId == project)));
        Assert.Equal(HttpStatusCode.BadRequest, (await PushAsync(vendor, "vendor-app", ("productVersion", new string('1', 129)))).StatusCode);
    }

    [Fact]
    public async Task A_vendor_key_gets_the_same_answer_for_a_project_that_exists_and_one_that_does_not()
    {
        var project = await CreateProjectAsync("vendor-app");
        await CreateProjectAsync("other-vendor");
        using var vendor = await VendorAsync(project);

        var (other, missing) = (await PushAsync(vendor, "other-vendor"), await PushAsync(vendor, "no-such-project"));

        Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.Forbidden), (other.StatusCode, missing.StatusCode));
        Assert.Equal((await ReadAsync(other, HttpStatusCode.Forbidden)).GetProperty("detail").GetString(), (await ReadAsync(missing, HttpStatusCode.Forbidden)).GetProperty("detail").GetString());
        Assert.Equal(HttpStatusCode.Forbidden, (await PushAsync(vendor, "vendor-app", ("createProject", "true"))).StatusCode);
        Assert.Equal(0, await WithDbAsync(db => db.Scans.CountAsync()));
    }

    [Theory]
    [InlineData("GET", "/api/v1/policy")]
    [InlineData("GET", "/api/v1/policy?project=vendor-app")]
    [InlineData("POST", "/api/v1/policy/packages")]
    [InlineData("POST", "/api/v1/policy/sync?project=vendor-app")]
    [InlineData("POST", "/api/v1/scans")]
    [InlineData("POST", "/api/v1/projects/vendor-app/reachability")]
    [InlineData("GET", "/api/v1/projects/vendor-app/exports/sbom")]
    [InlineData("GET", "/api/v1/projects/vendor-app/exports/vex")]
    [InlineData("GET", "/api/v1/projects/vendor-app/pr-reviews/config")]
    public async Task A_vendor_key_may_do_nothing_else(string method, string path)
    {
        using var vendor = await VendorAsync(await CreateProjectAsync("vendor-app"));
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (method == "POST") request.Content = JsonContent.Create(new { });

        Assert.Equal(HttpStatusCode.Forbidden, (await vendor.SendAsync(request)).StatusCode);
    }

    [Theory]
    [InlineData("/api/v1/projects")]
    [InlineData("/api/v1/findings")]
    [InlineData("/api/v1/api-keys")]
    public async Task A_vendor_key_is_no_login(string path)
    {
        using var vendor = await VendorAsync(await CreateProjectAsync("vendor-app"));

        Assert.Contains((await vendor.GetAsync(path)).StatusCode, new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden });
    }

    [Fact]
    public async Task A_project_becomes_first_party_only_without_active_vendor_keys()
    {
        var project = await CreateProjectAsync("vendor-app");
        using var vendor = await VendorAsync(project);
        using var admin = Client(AuthRoles.Admin);

        Assert.Equal(HttpStatusCode.Conflict, (await UpdateAsync(admin, project, new { name = "x", defaultBranch = "main", origin = "FirstParty" })).StatusCode);

        // An expired key does not stop the change. Rotating it would bring it back.
        var key = await WithDbAsync(db => db.ApiKeys.Where(k => k.ProjectId == project).Select(k => k.Id).SingleAsync());
        await WithDbAsync(db => db.ApiKeys.ExecuteUpdateAsync(s => s.SetProperty(k => k.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-1))));
        var changed = await ReadAsync(await UpdateAsync(admin, project, new { name = "x", defaultBranch = "main", origin = "FirstParty", vendorName = "Acme" }));
        Assert.Equal(("FirstParty", JsonValueKind.Null), (changed.GetProperty("origin").GetString(), changed.GetProperty("vendorName").ValueKind));
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync($"/api/v1/api-keys/{key}/rotate", new { })).StatusCode);

        // Also a key that got through stops working, because the project is checked at every import.
        await WithDbAsync(db => db.ApiKeys.ExecuteUpdateAsync(s => s.SetProperty(k => k.ExpiresAt, (DateTimeOffset?)null)));
        Assert.Equal(HttpStatusCode.Forbidden, (await PushAsync(vendor, "vendor-app")).StatusCode);
    }

    [Fact]
    public async Task Vendor_data_is_checked_kept_and_shown()
    {
        var project = await CreateProjectAsync("vendor-app");
        using var admin = Client(AuthRoles.Admin);

        // A client that does not know about origins changes neither.
        var kept = await ReadAsync(await UpdateAsync(admin, project, new { name = "New name", defaultBranch = "main" }));
        Assert.Equal(("ThirdParty", "Acme 100%", "security@acme.test"), (kept.GetProperty("origin").GetString(), kept.GetProperty("vendorName").GetString(), kept.GetProperty("vendorContactEmail").GetString()));

        foreach (var wrong in new object[]
                 {
                     new { name = "x", defaultBranch = "main", origin = "ThirdParty", vendorContactEmail = "not an address" },
                     new { name = "x", defaultBranch = "main", origin = "ThirdParty", vendorName = new string('x', 201) },
                     new { name = "x", defaultBranch = "main", origin = 7 },
                     new { name = "x", defaultBranch = "main", vendorName = "Acme" }
                 })
            Assert.Equal(HttpStatusCode.BadRequest, (await UpdateAsync(admin, project, wrong)).StatusCode);

        var push = (await admin.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{project}/onboarding")).GetProperty("vendorPush");
        Assert.Contains("tromba sbom push sbom.json --portal-url", push.GetProperty("file").GetString());
        Assert.Contains("tromba sbom push --generate .", push.GetProperty("generate").GetString());
        Assert.Contains("--portal-project vendor-app", push.GetProperty("generate").GetString());
        var own = await CreateProjectAsync("own-app", "FirstParty");
        Assert.Equal(JsonValueKind.Null, (await admin.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{own}/onboarding")).GetProperty("vendorPush").ValueKind);
    }

    [Theory]
    [InlineData("", "own-app vendor-app")]
    [InlineData("?origin=first-party", "own-app")]
    [InlineData("?origin=third-party", "vendor-app")]
    [InlineData("?vendor=acme", "vendor-app")]
    [InlineData("?vendor=100%25", "vendor-app")]
    [InlineData("?vendor=1_0", "")]
    [InlineData("?origin=first-party&vendor=acme", "")]
    public async Task Projects_are_filtered_by_origin_and_vendor(string query, string slugs)
    {
        await CreateProjectAsync("own-app", "FirstParty");
        await CreateProjectAsync("vendor-app");
        using var viewer = Client(AuthRoles.Dev);

        var items = (await viewer.GetFromJsonAsync<JsonElement>("/api/v1/projects" + query)).GetProperty("items").EnumerateArray();

        Assert.Equal(slugs, string.Join(' ', items.Select(i => i.GetProperty("slug").GetString()).Order()));
        Assert.Equal(HttpStatusCode.BadRequest, (await viewer.GetAsync("/api/v1/projects?origin=other")).StatusCode);
    }

    [Fact]
    public async Task What_a_vendor_says_about_a_license_stays_in_its_project()
    {
        var (own, scan) = NewProject("own-app");
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "left-pad", Version = "1.3.0", License = "GPL-3.0-only" };
        await SeedAsync(own, scan, package, new ProjectDependency { ProjectId = own.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        var project = await CreateProjectAsync("vendor-app");
        using var vendor = await VendorAsync(project);

        Assert.Equal(HttpStatusCode.Created, (await PushAsync(vendor, "vendor-app")).StatusCode);

        Assert.Equal("GPL-3.0-only", await WithDbAsync(db => db.Packages.Select(p => p.License).SingleAsync()));
        Assert.Equal("MIT", await WithDbAsync(db => db.ProjectDependencies.Where(d => d.ProjectId == project).Select(d => d.License).SingleAsync()));
    }

    [Fact]
    public async Task A_branch_name_cannot_add_a_command_to_the_snippets()
    {
        var project = await CreateProjectAsync("vendor-app");
        using var admin = Client(AuthRoles.Admin);
        await ReadAsync(await UpdateAsync(admin, project, new { name = "x", defaultBranch = "main;echo 'x'" }));

        var snippets = await admin.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{project}/onboarding");

        Assert.EndsWith(@"--portal-branch 'main;echo '\''x'\'''", snippets.GetProperty("vendorPush").GetProperty("file").GetString());
        Assert.Contains(@"--portal-default-branch 'main;echo '\''x'\''' --no-tui", snippets.GetProperty("cliCommand").GetString());
    }

    [Fact]
    public async Task The_contact_address_is_in_no_exported_document()
    {
        var project = await CreateProjectAsync("vendor-app");
        using var vendor = await VendorAsync(project);
        Assert.Equal(HttpStatusCode.Created, (await PushAsync(vendor, "vendor-app")).StatusCode);
        using var admin = Client(AuthRoles.Admin);
        using var pipeline = WithKey((await ReadAsync(await admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "ci", projectId = project }), HttpStatusCode.Created)));

        foreach (var path in new[] { "sbom?format=cyclonedx", "sbom?format=spdx", "sbom?format=spdx3", "vex?format=cdx-vex", "vex?format=openvex" })
        {
            var response = await pipeline.GetAsync($"/api/v1/projects/vendor-app/exports/{path}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.DoesNotContain("security@acme.test", await response.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task Going_back_to_the_version_before_revokes_vendor_keys()
    {
        var schema = "vendor_mig_" + Guid.NewGuid().ToString("N");
        var connection = new NpgsqlConnectionStringBuilder(Connection) { SearchPath = schema }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
        try
        {
            await using var db = new TrombaDbContext(new DbContextOptionsBuilder<TrombaDbContext>().UseNpgsql(connection).Options);
            var migrator = db.GetService<IMigrator>();
            await migrator.MigrateAsync("AddProjectOriginAndVendorApiKeyScope");
            var (project, vendorKey, fullKey) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO projects ("Id","Slug","Name","DefaultBranch","ProtectedBranches","CriticalityTier","TagsJson","IsArchived","CreatedAt","Origin")
                VALUES ({project}, 'p', 'p', 'main', ARRAY['main'], 'Tier2', '[]', false, now(), 'ThirdParty');
                INSERT INTO api_keys ("Id","Name","KeyPrefix","KeyHash","ProjectId","CreatedBy","CreatedAt","Scope")
                VALUES ({vendorKey}, 'v', 'v', 'v', {project}, 't', now(), 'VendorIngest'), ({fullKey}, 'f', 'f', 'f', {project}, 't', now(), 'Full');
                """);
            await Assert.ThrowsAsync<PostgresException>(() => db.Database.ExecuteSqlAsync($"""UPDATE api_keys SET "ProjectId" = NULL WHERE "Id" = {vendorKey}"""));

            await migrator.MigrateAsync("AddPackageScores");
            Assert.Equal([fullKey], await db.Database.SqlQuery<Guid>($"""SELECT "Id" AS "Value" FROM api_keys WHERE "RevokedAt" IS NULL""").ToListAsync());

            await migrator.MigrateAsync();
            Assert.Equal(["Full"], await db.Database.SqlQuery<string>($"""SELECT DISTINCT "Scope" AS "Value" FROM api_keys""").ToListAsync());
        }
        finally
        {
            await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
        }
    }

    private async Task<Guid> CreateProjectAsync(string slug, string origin = "ThirdParty")
    {
        using var admin = Client(AuthRoles.Admin);
        object body = origin == "ThirdParty"
            ? new { slug, name = slug, origin, vendorName = "Acme 100%", vendorContactEmail = "security@acme.test" } : new { slug, name = slug };
        return (await ReadAsync(await admin.PostAsJsonAsync("/api/v1/projects", body), HttpStatusCode.Created)).GetProperty("id").GetGuid();
    }

    private static Task<HttpResponseMessage> CreateKeyAsync(HttpClient admin, Guid? projectId) =>
        admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "acme", projectId, scope = "VendorIngest" });

    private static Task<HttpResponseMessage> UpdateAsync(HttpClient admin, Guid project, object body) => admin.PutAsJsonAsync($"/api/v1/projects/{project}", body);

    private async Task<HttpClient> VendorAsync(Guid project)
    {
        using var admin = Client(AuthRoles.Admin);
        return WithKey(await ReadAsync(await CreateKeyAsync(admin, project), HttpStatusCode.Created));
    }

    private HttpClient WithKey(JsonElement created)
    {
        var client = App.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, created.GetProperty("rawKey").GetString());
        return client;
    }

    private static async Task<HttpResponseMessage> PushAsync(HttpClient client, string slug, params (string Name, string Value)[] fields)
    {
        using var form = new MultipartFormDataContent { { new ByteArrayContent(Encoding.UTF8.GetBytes(Sbom)), "file", "bom.json" }, { new StringContent(slug), "projectSlug" }, { new StringContent("abc1234"), "commitSha" } };
        foreach (var (name, value) in fields.Any(f => f.Name == "branch") ? fields : [("branch", "main"), .. fields]) form.Add(new StringContent(value), name);
        return await client.PostAsync("/api/v1/sbom-imports", form);
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode}: {text}");
        return JsonSerializer.Deserialize<JsonElement>(text);
    }
}
