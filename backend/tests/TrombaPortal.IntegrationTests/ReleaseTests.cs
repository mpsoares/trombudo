using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrombaPortal.Modules.Ingestion.Sbom;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/cra.md</c>, section 3.3.</summary>
public sealed class ReleaseTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Products = "/api/v1/products";
    private const int MaxUpload = 20_000;
    /// <summary>What was scanned. A pipeline can upload under another commit, such as that of a merge.</summary>
    private static readonly string Revision = new('b', 40);

    private readonly string _schema = "releases_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-releases-");
    private readonly Checks _checks = new();
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private HttpClient _admin = null!, _auditor = null!, _dev = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ScalarAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("SbomImport:MaxFileBytes", MaxUpload.ToString());
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "CraDeadlines" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IActiveScanNotifier>();
                services.AddSingleton<IActiveScanNotifier>(_checks);
            });
        });
        (_admin, _auditor, _dev) = (Client(AuthRoles.Admin), Client(AuthRoles.Auditor), Client(AuthRoles.Dev));
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ScalarAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task TheSbom_StaysTheSame_WhenEverythingBehindItChanges()
    {
        var key = await ApiKeyAsync();
        var (project, scan) = await ScanAsync(key, "lib-a", "MIT");
        var product = await ProductAsync(project);
        await ReadAsync(await _admin.PutAsJsonAsync("/api/v1/company-profile", new { name = "Before GmbH", website = "https://example.com" }));

        var created = await ReadAsync(await CreateAsync(product, Body([(project, scan)])), HttpStatusCode.Created);
        Assert.Equal(["ReleaseCreated"], _checks.Triggers);
        var release = created.GetProperty("release");
        var frozen = Assert.Single(release.GetProperty("projects").EnumerateArray());
        Assert.Equal((1, false, Revision), (frozen.GetProperty("packages").GetInt32(), frozen.GetProperty("isPartial").GetBoolean(), frozen.GetProperty("commitSha").GetString()));
        Assert.Equal("2036-01-31", release.GetProperty("keptUntil").GetString());

        var path = $"/api/v1/releases/{Id(release)}/sbom/{project}";
        var first = await _auditor.GetAsync(path);
        var bytes = await first.Content.ReadAsByteArrayAsync();
        var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        Assert.Equal(hash, frozen.GetProperty("sbomSha256").GetString());
        Assert.Equal($"\"{hash}\"", first.Headers.ETag!.Tag);
        Assert.Contains("Before GmbH", Encoding.UTF8.GetString(bytes));

        await ScanAsync(key, "lib-b", "MIT");
        await ReadAsync(await _admin.PutAsJsonAsync("/api/v1/company-profile", new { name = "After GmbH", website = "https://example.com" }));
        await ScalarAsync("UPDATE packages SET \"License\" = 'GPL-3.0-only'");
        await ReadAsync(await _admin.PostAsJsonAsync($"/api/v1/projects/{project}/archive", new { archived = true }));

        Assert.Equal(bytes, await _auditor.GetByteArrayAsync(path));
        Assert.Equal("lib-a MIT", await ScalarAsync("""SELECT p."Name" || ' ' || r."License" FROM release_packages r JOIN packages p ON p."Id" = r."PackageId" """));
        using var again = new HttpRequestMessage(HttpMethod.Get, path);
        again.Headers.IfNoneMatch.Add(first.Headers.ETag);
        Assert.Equal(HttpStatusCode.NotModified, (await _auditor.SendAsync(again)).StatusCode);
    }

    [Fact]
    public async Task AnUploadedSbom_LeavesTheProjectAlone_AndLosesItsVulnerabilities()
    {
        var (project, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT", finding: true);
        var product = await ProductAsync(project);
        const string state = """
            SELECT (SELECT "BaselineScanId"::text FROM projects) || (SELECT count(*) FROM scans) || (SELECT count(*) FROM project_dependencies)
                || (SELECT string_agg("Status" || "LastSeenAt"::text, ',') FROM findings) || (SELECT "License" FROM packages WHERE "Name" = 'lib-a')
            """;
        var before = await ScalarAsync(state);
        var file = Bom(components: """
            {"type":"library","name":"lib-a","version":"1.0.0","purl":"pkg:npm/lib-a@1.0.0","licenses":[{"license":{"id":"GPL-3.0-only"}}]},
            {"type":"library","name":"old","version":"0.9.0","purl":"pkg:npm/old@0.9.0","hashes":[{"alg":"SHA-1","content":"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"}]}
            """, rest: ""","vulnerabilities":[{"id":"CVE-2020-1"}]""");

        var created = await ReadAsync(await CreateAsync(product, Body([(project, null)], version: "0.9"), (project, file)), HttpStatusCode.Created);
        var frozen = Assert.Single(created.GetProperty("release").GetProperty("projects").EnumerateArray());
        Assert.Equal(("old.json", Convert.ToHexStringLower(SHA256.HashData(file)), 2),
            (frozen.GetProperty("uploadFileName").GetString(), frozen.GetProperty("uploadSha256").GetString(), frozen.GetProperty("packages").GetInt32()));
        Assert.Contains("vulnerabilities", Assert.Single(created.GetProperty("warnings").EnumerateArray(), w => w.GetString()!.Contains("vulnerabilities")).GetString());

        Assert.Equal(before, await ScalarAsync(state));
        Assert.Equal(DBNull.Value, await ScalarAsync("""SELECT "License" FROM packages WHERE "Name" = 'old'"""));
        var text = await _auditor.GetStringAsync($"/api/v1/releases/{Id(created.GetProperty("release"))}/sbom/{project}");
        Assert.DoesNotContain("CVE-2020-1", text);
        var sbom = JsonDocument.Parse(text).RootElement;
        Assert.Equal("0.9", sbom.GetProperty("metadata").GetProperty("component").GetProperty("version").GetString());
        // The baseline of the project was complete, but it says nothing about the file.
        Assert.False(sbom.GetProperty("metadata").TryGetProperty("properties", out _));
        Assert.Equal("unknown", sbom.GetProperty("compositions")[0].GetProperty("aggregate").GetString());
        Assert.Equal("GPL-3.0-only", sbom.GetProperty("components")[0].GetProperty("licenses")[0].GetProperty("license").GetProperty("id").GetString());
        Assert.Equal("da39a3ee5e6b4b0d3255bfef95601890afd80709", sbom.GetProperty("components")[1].GetProperty("hashes")[0].GetProperty("content").GetString());
        Assert.NotEqual(Guid.Empty, scan);
    }

    [Fact]
    public async Task AnUploadWithPackagesThatCannotBeRead_IsPartial()
    {
        var project = await SeedProjectAsync();
        var product = await ProductAsync(project);
        var file = Bom("""{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"},{"type":"library","name":"own-code","version":"1"}""");

        var refused = await ProblemAsync(await CreateAsync(product, Body([(project, null)]), (project, file)), HttpStatusCode.UnprocessableEntity);
        Assert.Contains("own-code", refused);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM releases"));
        var created = (await ReadAsync(await CreateAsync(product, Body([(project, null)], acceptPartial: true), (project, file)), HttpStatusCode.Created)).GetProperty("release");
        Assert.True(created.GetProperty("projects")[0].GetProperty("isPartial").GetBoolean());
        var sbom = await _auditor.GetFromJsonAsync<JsonElement>($"/api/v1/releases/{Id(created)}/sbom/{project}");
        Assert.Equal("incomplete", sbom.GetProperty("compositions")[0].GetProperty("aggregate").GetString());
    }

    [Fact]
    public async Task TheGapsOfEveryProject_AreNamedBeforeSomeoneAcceptsThem()
    {
        var (scanned, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT");
        await ScalarAsync("UPDATE projects SET \"BaselineAssessmentStatus\" = 'Partial'");
        var uploaded = await SeedProjectAsync();
        var product = Id(await ReadAsync(await _admin.PostAsJsonAsync(Products,
            new { name = "Both", manufacturer = "Example GmbH", scope = "Undecided", projectIds = new[] { scanned, uploaded } }), HttpStatusCode.Created));
        var file = Bom("""{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"},{"type":"library","name":"own-code","version":"1"}""");
        (Guid, Guid?)[] projects = [(scanned, scan), (uploaded, null)];

        var refused = await ProblemAsync(await CreateAsync(product, Body(projects), (uploaded, file)), HttpStatusCode.UnprocessableEntity);
        Assert.Contains("release_partial", refused);
        Assert.Contains("Demo", refused);
        Assert.Contains("own-code", refused);
        // Accepting gaps does not get around a real problem.
        await ProblemAsync(await CreateAsync(product, Body([(scanned, Guid.NewGuid()), (uploaded, null)], acceptPartial: true), (uploaded, file)), HttpStatusCode.Conflict);

        var release = (await ReadAsync(await CreateAsync(product, Body(projects, acceptPartial: true), (uploaded, file)), HttpStatusCode.Created)).GetProperty("release");
        Assert.All(release.GetProperty("projects").EnumerateArray(), p => Assert.True(p.GetProperty("isPartial").GetBoolean()));
        Assert.Equal(2, release.GetProperty("projects").GetArrayLength());
    }

    [Fact]
    public async Task ABaselineFromAnImport_HasNoMadeUpCommit()
    {
        var project = await SeedProjectAsync();
        using var form = new MultipartFormDataContent { { new ByteArrayContent(Bom("""{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}""")), "file", "a.json" } };
        var scan = (await ReadAsync(await _admin.PostAsync($"/api/v1/projects/{project}/sbom-imports", form), HttpStatusCode.Created)).GetProperty("scanId").GetGuid();
        var release = (await ReadAsync(await CreateAsync(await ProductAsync(project), Body([(project, scan)])), HttpStatusCode.Created)).GetProperty("release");
        Assert.Equal(JsonValueKind.Null, release.GetProperty("projects")[0].GetProperty("commitSha").ValueKind);
    }

    [Fact]
    public async Task AnUpload_TakesOverTheKnownSpellingOfANuGetPackage()
    {
        var project = await SeedProjectAsync();
        using (var scope = _app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Add(new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Newtonsoft.Json", Version = "13.0.1" });
            await db.SaveChangesAsync();
        }
        // NuGet ignores case. Another spelling in the shared table would rename the package in later scans of other projects.
        var file = Bom("""
            {"type":"library","name":"NEWTONSOFT.JSON","version":"13.0.1","purl":"pkg:nuget/NEWTONSOFT.JSON@13.0.1"},
            {"type":"library","name":"newtonsoft.json","version":"13.0.1","purl":"pkg:nuget/newtonsoft.json@13.0.1"}
            """);
        await ReadAsync(await CreateAsync(await ProductAsync(project), Body([(project, null)]), (project, file)), HttpStatusCode.Created);
        Assert.Equal("Newtonsoft.Json", await ScalarAsync("SELECT string_agg(\"Name\", ',') FROM packages"));
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM release_packages"));
    }

    [Fact]
    public async Task ABaseline_ThatMoved_Failed_IsMissing_OrIsPartial_IsNotTakenSilently()
    {
        var key = await ApiKeyAsync();
        var (project, old) = await ScanAsync(key, "lib-a", "MIT");
        var (_, scan) = await ScanAsync(key, "lib-b", "MIT");
        var product = await ProductAsync(project);
        await ProblemAsync(await CreateAsync(product, Body([(project, old)])), HttpStatusCode.Conflict);

        await ScalarAsync("UPDATE projects SET \"BaselineAssessmentStatus\" = 'Failed'");
        await ProblemAsync(await CreateAsync(product, Body([(project, scan)], acceptPartial: true)), HttpStatusCode.UnprocessableEntity);
        foreach (var change in new[] { "\"BaselineAssessmentStatus\" = 'Partial'", "\"BaselineAssessmentStatus\" = 'Complete', \"BaselineReportView\" = 'filtered'" })
        {
            await ScalarAsync($"UPDATE projects SET {change}");
            await ProblemAsync(await CreateAsync(product, Body([(project, scan)], version: change[..20])), HttpStatusCode.UnprocessableEntity);
            var created = await ReadAsync(await CreateAsync(product, Body([(project, scan)], version: change, acceptPartial: true)), HttpStatusCode.Created);
            Assert.True(created.GetProperty("release").GetProperty("projects")[0].GetProperty("isPartial").GetBoolean());
        }

        var empty = await SeedProjectAsync();
        await ProblemAsync(await CreateAsync(await ProductAsync(empty, "Other"), Body([(empty, Guid.NewGuid())])), HttpStatusCode.UnprocessableEntity);
    }

    [Fact]
    public async Task ABaseline_ThatIsMovingRightNow_IsWaitedFor()
    {
        var (project, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT");
        var product = await ProductAsync(project);
        await using var upload = new NpgsqlConnection(_connection);
        await upload.OpenAsync();
        await using var tx = await upload.BeginTransactionAsync();
        await new NpgsqlCommand($"UPDATE projects SET \"BaselineScanId\" = '{Guid.NewGuid()}'", upload, tx).ExecuteNonQueryAsync();

        var create = CreateAsync(product, Body([(project, scan)]));
        await Task.WhenAny(create, Task.Delay(1500));
        Assert.False(create.IsCompleted);
        await tx.CommitAsync();
        await ProblemAsync(await create, HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task WhatAReleaseContains_CannotBeDeleted()
    {
        var (project, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT");
        var product = await ProductAsync(project);
        await ReadAsync(await CreateAsync(product, Body([(project, scan)])), HttpStatusCode.Created);
        var item = Assert.Single((await _auditor.GetFromJsonAsync<JsonElement[]>(Products))!);
        Assert.Equal(1, item.GetProperty("releases").GetInt32());
        // Taking the project out of the product does not take it out of the release.
        await ReadAsync(await _admin.PutAsJsonAsync($"{Products}/{product}", new { name = "Product X", manufacturer = "Example GmbH", scope = "Undecided", version = item.GetProperty("version").GetInt32() }));

        Assert.Contains("Product X 1.0", await ProblemAsync(await _admin.DeleteAsync($"/api/v1/projects/{project}"), HttpStatusCode.Conflict));
        Assert.Contains("release", await ProblemAsync(await _admin.DeleteAsync($"{Products}/{product}"), HttpStatusCode.Conflict));
        Assert.Equal((1L, 1L, 1L), (await ScalarAsync("SELECT count(*) FROM project_dependencies"), await ScalarAsync("SELECT count(*) FROM products"), await ScalarAsync("SELECT count(*) FROM release_projects")));
    }

    [Fact]
    public async Task ARequest_WithMissingOrWrongDetails_IsRefused()
    {
        var (project, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT");
        var second = await SeedProjectAsync();
        var product = await ProductAsync(project);
        (Guid, Guid?)[] projects = [(project, scan)];
        await RefusedAsync("version", Body(projects, version: " "));
        await RefusedAsync("supportReason", Body(projects, supportEndsOn: "2031-01-30"));
        await RefusedAsync("supportEndsOn", Body(projects, supportEndsOn: "2026-01-30", reason: "Short"));
        await RefusedAsync("releasedOn", Body(projects, releasedOn: "2206-01-31", supportEndsOn: "2216-01-31"));
        await RefusedAsync("projects", Body([]));
        await RefusedAsync("projects", Body([(project, scan), (second, null)]));
        await RefusedAsync("projects", Body([(project, scan), (project, scan)]));
        await RefusedAsync("projects", Body([(project, null)]));
        await RefusedAsync("release", "{");
        await RefusedAsync("release", """{"version":"1.0","releasedOn":"2026-01-31T10:00:00"}""");
        await ProblemAsync(await CreateAsync(product, Body([(project, null)]), (project, "<bom/>"u8.ToArray())), HttpStatusCode.BadRequest);
        await ProblemAsync(await CreateAsync(product, Body(projects), (second, Bom(""))), HttpStatusCode.BadRequest);
        await ProblemAsync(await CreateAsync(product, Body([(project, null)]), (project, new byte[MaxUpload + 1])), HttpStatusCode.RequestEntityTooLarge);
        await ProblemAsync(await _admin.PostAsJsonAsync($"{Products}/{product}/releases", new { }), HttpStatusCode.UnsupportedMediaType);
        await ProblemAsync(await CreateAsync(Guid.NewGuid(), Body(projects)), HttpStatusCode.NotFound);
        await ProblemAsync(await CreateAsync(await ProductAsync(null, "Empty"), Body([])), HttpStatusCode.BadRequest);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM releases"));

        await ReadAsync(await CreateAsync(product, Body(projects, supportEndsOn: "2031-01-30", reason: "Used for four years")), HttpStatusCode.Created);
        await ProblemAsync(await CreateAsync(product, Body(projects)), HttpStatusCode.Conflict);

        async Task RefusedAsync(string field, string body) =>
            Assert.Contains($"\"{field}\"", await ProblemAsync(await CreateAsync(product, body), HttpStatusCode.BadRequest));
    }

    [Fact]
    public async Task AWithdrawnRelease_StaysVisible_AndRolesAreChecked()
    {
        var (project, scan) = await ScanAsync(await ApiKeyAsync(), "lib-a", "MIT");
        var product = await ProductAsync(project);
        var list = $"{Products}/{product}/releases";
        using (var form = Form(Body([(project, scan)]))) Assert.Equal(HttpStatusCode.Forbidden, (await _auditor.PostAsync(list, form)).StatusCode);
        var id = Id((await ReadAsync(await CreateAsync(product, Body([(project, scan)])), HttpStatusCode.Created)).GetProperty("release"));
        var withdraw = $"/api/v1/releases/{id}/withdraw";
        Assert.Equal(HttpStatusCode.Forbidden, (await _dev.GetAsync(list)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _dev.GetAsync($"/api/v1/releases/{id}/sbom/{project}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _auditor.PostAsJsonAsync(withdraw, new { reason = "x" })).StatusCode);

        await ProblemAsync(await _admin.PostAsJsonAsync(withdraw, new { reason = " " }), HttpStatusCode.BadRequest);
        await ReadAsync(await _admin.PostAsJsonAsync(withdraw, new { reason = "Wrong commit" }));
        await ProblemAsync(await _admin.PostAsJsonAsync(withdraw, new { reason = "Again" }), HttpStatusCode.Conflict);
        await ProblemAsync(await _admin.PostAsJsonAsync($"/api/v1/releases/{Guid.NewGuid()}/withdraw", new { reason = "x" }), HttpStatusCode.NotFound);

        var item = Assert.Single((await _auditor.GetFromJsonAsync<JsonElement[]>(list))!);
        Assert.Equal("Wrong commit", item.GetProperty("withdrawnReason").GetString());
        Assert.Equal(HttpStatusCode.OK, (await _auditor.GetAsync($"/api/v1/releases/{id}/sbom/{project}")).StatusCode);
        await ProblemAsync(await _auditor.GetAsync($"/api/v1/releases/{id}/sbom/{Guid.NewGuid()}"), HttpStatusCode.NotFound);
        await ProblemAsync(await _auditor.GetAsync($"{Products}/{Guid.NewGuid()}/releases"), HttpStatusCode.NotFound);
        Assert.Equal("Release.Created,Release.Withdrawn", await ScalarAsync("""SELECT string_agg("Action", ',' ORDER BY "Timestamp") FROM audit_logs WHERE "EntityType" = 'Release'"""));
    }

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"{role}@test.example");
        return client;
    }

    private static Guid Id(JsonElement item) => item.GetProperty("id").GetGuid();

    private static string Body((Guid Project, Guid? Scan)[] projects, string version = "1.0", string releasedOn = "2026-01-31",
        string supportEndsOn = "2031-01-31", string? reason = null, bool acceptPartial = false) => JsonSerializer.Serialize(new
    {
        version, releasedOn, supportEndsOn, supportReason = reason, isSubstantialModification = false, acceptPartial,
        projects = projects.Select(p => new { projectId = p.Project, scanId = p.Scan })
    });

    private static MultipartFormDataContent Form(string release, params (Guid Project, byte[] File)[] files)
    {
        var form = new MultipartFormDataContent { { new StringContent(release), "release" } };
        foreach (var (project, bytes) in files)
        {
            var part = new ByteArrayContent(bytes);
            part.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            form.Add(part, project.ToString(), @"C:\temp\old.json");
        }
        return form;
    }

    private async Task<HttpResponseMessage> CreateAsync(Guid product, string release, params (Guid, byte[])[] files)
    {
        using var form = Form(release, files);
        return await _admin.PostAsync($"{Products}/{product}/releases", form);
    }

    private static byte[] Bom(string components, string rest = "") =>
        Encoding.UTF8.GetBytes($$"""{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{{components}}]{{rest}}}""");

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, HttpStatusCode status = HttpStatusCode.OK)
    {
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == status, $"{response.StatusCode}: {text}");
        return JsonDocument.Parse(text).RootElement;
    }

    private static async Task<string> ProblemAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == status, $"{response.StatusCode}: {text}");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        return text;
    }

    private async Task<Guid> ProductAsync(Guid? project, string name = "Product X") => Id(await ReadAsync(
        await _admin.PostAsJsonAsync(Products, new { name, manufacturer = "Example GmbH", scope = "Undecided", projectIds = project is { } id ? new[] { id } : [] }), HttpStatusCode.Created));

    private async Task<string> ApiKeyAsync() =>
        (await ReadAsync(await _admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "test" }), HttpStatusCode.Created)).GetProperty("rawKey").GetString()!;

    /// <summary>A complete scan of the project "demo" through the real endpoint, with one package.</summary>
    private async Task<(Guid Project, Guid Scan)> ScanAsync(string key, string package, string license, bool finding = false)
    {
        using var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key);
        var scan = await ReadAsync(await client.PostAsJsonAsync("/api/v1/scans", new
        {
            projectSlug = "demo", projectName = "Demo", createProject = true, defaultBranch = "main", branch = "main", commitSha = "aaaa",
            assessment = new { status = "complete", sourceRevision = Revision, reportView = new { kind = "full" } }, scannedAt = DateTimeOffset.UtcNow,
            packages = new[] { new { ecosystem = "npm", name = package, version = "1.0.0", license } },
            findings = finding ? new[] { new { ecosystem = "npm", packageName = package, packageVersion = "1.0.0", type = "Vulnerability", externalId = "CVE-2026-1", severity = "High" } } : []
        }), HttpStatusCode.Created);
        return (scan.GetProperty("projectId").GetGuid(), scan.GetProperty("scanId").GetGuid());
    }

    private async Task<Guid> SeedProjectAsync()
    {
        using var scope = _app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var id = Guid.NewGuid();
        db.Add(new Project { Id = id, Slug = id.ToString("N"), Name = "Seeded", CreatedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        return id;
    }

    private async Task<object?> ScalarAsync(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        return await new NpgsqlCommand(text, sql).ExecuteScalarAsync();
    }

    private sealed class Checks : IActiveScanNotifier
    {
        public List<string> Triggers { get; } = [];

        public bool Requested(string trigger)
        {
            Triggers.Add(trigger);
            return true;
        }
    }
}
