using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>
/// P4-07: license obligations, curation evidence and SHA-256 deduplicated LICENSE/NOTICE text uploaded by the Tromba CLI, shown
/// in the cross-project inventory and the third-party notices report. Runs in its own schema.
/// </summary>
public sealed class LicenseEvidenceIngestionTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "licev_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private sealed record Harness(WebApplicationFactory<Program> App, HttpClient Client, string ApiKey);

    private async Task<Harness> StartAsync()
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        var apiKey = ApiKeyHasher.Generate();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(), Name = "licev-test", KeyPrefix = apiKey.Prefix, KeyHash = apiKey.Hash,
                CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        return new Harness(app, app.CreateClient(), apiKey.RawKey);
    }

    private static HttpRequestMessage Req(HttpMethod method, string url, string role = AuthRoles.Dev, object? body = null, string? apiKey = null)
    {
        var request = new HttpRequestMessage(method, url);
        if (apiKey is null)
        {
            request.Headers.Add(AuthHeaders.DevRole, role);
            request.Headers.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@licev.test");
        }
        else
        {
            request.Headers.Add(AuthHeaders.ApiKey, apiKey);
        }

        if (body is not null)
        {
            request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        }

        return request;
    }

    private static async Task<HttpResponseMessage> TryUploadAsync(Harness h, string slug, string branch, DateTimeOffset at,
        params ScanPackageInput[] packages)
    {
        var body = new CreateScanRequest(slug, slug, "main", "https://example.test/" + slug, branch,
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, at, packages, [], CreateProject: true);
        return await h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/scans", body: body, apiKey: h.ApiKey));
    }

    private static async Task<CreateScanResponse> UploadAsync(Harness h, string slug, params ScanPackageInput[] packages) =>
        await UploadAsync(h, slug, "main", DateTimeOffset.UtcNow.AddMinutes(-5), packages);

    private static async Task<CreateScanResponse> UploadAsync(Harness h, string slug, string branch, DateTimeOffset at, params ScanPackageInput[] packages)
    {
        var response = await TryUploadAsync(h, slug, branch, at, packages);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
    }

    private static async Task<T> Get<T>(Harness h, string url, string role = AuthRoles.Dev)
    {
        var response = await h.Client.SendAsync(Req(HttpMethod.Get, url, role));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private static async Task<List<LicenseInventoryItem>> Inventory(Harness h, string query = "") =>
        (await Get<PagedResponse<LicenseInventoryItem>>(h, "/api/v1/licenses/inventory?pageSize=200" + query)).Items.ToList();

    private static string Day(int offset) => DateOnly.FromDateTime(DateTime.UtcNow).AddDays(offset).ToString("yyyy-MM-dd");

    private const string Mit = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy";

    private static ScanPackageInput Pkg(string name, string license, IReadOnlyList<string>? obligations = null,
        LicenseCurationInput? curation = null, string? licenseText = null, string? noticeText = null, string? source = "lockfile",
        string version = "1.0.0") =>
        new("npm", name, version, License: license, LicenseSource: source, Obligations: obligations, Curation: curation,
            LicenseText: licenseText, NoticeText: noticeText);

    [Fact]
    public async Task EvidenceIsStoredAndReturnedByTheInventory_WithOverdueComputedOnRead()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        await UploadAsync(h, "lic-a",
            Pkg("plain-lib", "MIT", ["attribution"], licenseText: Mit),
            Pkg("copyleft-lib", "GPL-3.0-only", ["attribution", "disclose-source"]),
            Pkg("curated-lib", "LicenseRef-Acme", ["commercial-review"],
                new LicenseCurationInput("curated", "UNKNOWN", "lockfile", "npm:@acme/*", "1.*", ".tromba/licenses.yaml",
                    "LicenseRef-Acme", "unknown-only", "Reviewed the EULA", "legal@acme.test", "SEC-9", Day(30), Day(365)), source: "config"),
            Pkg("conflict-lib", "GPL-2.0-only", ["disclose-source"],
                new LicenseCurationInput("conflict", "GPL-2.0-only", "lockfile", "npm:conflict-lib, npm:conflict-*", Reason: "equal priority")),
            Pkg("late-lib", "Apache-2.0", ["attribution", "include-notice"],
                new LicenseCurationInput("curated", "UNKNOWN", ReviewBy: Day(-1), Expires: Day(10), Replacement: "Apache-2.0", Reason: "ok", Author: "a@b.test", Reference: "REF-1")),
            Pkg("old-lib", "MIT", ["attribution"], new LicenseCurationInput("expired", "UNKNOWN", Expires: Day(-3))),
            Pkg("bare-lib", "MIT", source: null));

        var items = (await Inventory(h)).ToDictionary(i => i.Name);
        Assert.Equal(7, items.Count);

        var plain = items["plain-lib"];
        Assert.Equal("MIT", plain.License);
        Assert.Equal("lockfile", plain.LicenseSource);
        Assert.Equal(new[] { "attribution" }, plain.Obligations);
        Assert.Null(plain.Curation);
        Assert.NotNull(plain.LicenseTextSha256);
        Assert.Null(plain.NoticeTextSha256);

        var curated = items["curated-lib"];
        Assert.Equal("config", curated.LicenseSource);
        Assert.Equal(LicenseCurationStatus.Curated, curated.Curation!.Status);
        Assert.Equal("UNKNOWN", curated.Curation.DetectedLicense);
        Assert.Equal("npm:@acme/*", curated.Curation.Rule);
        Assert.Equal("LicenseRef-Acme", curated.Curation.Replacement);
        // Evidence is readable by a plain Dev, as the owner decided: it matches how suppression justifications are shown.
        Assert.Equal("Reviewed the EULA", curated.Curation.Reason);
        Assert.Equal("legal@acme.test", curated.Curation.Author);
        Assert.Equal("SEC-9", curated.Curation.Reference);
        Assert.False(curated.Curation.ReviewOverdue);
        Assert.False(curated.Curation.ExpiryPassed);

        // Overdue and expired are worked out against today, whatever the scan said, so a rule that was fine at scan time
        // shows as overdue later without a rescan.
        Assert.True(items["late-lib"].Curation!.ReviewOverdue);
        Assert.False(items["late-lib"].Curation!.ExpiryPassed);
        Assert.True(items["old-lib"].Curation!.ExpiryPassed);
        Assert.False(items["old-lib"].Curation!.ReviewOverdue);

        Assert.Equal(LicenseCurationStatus.Conflict, items["conflict-lib"].Curation!.Status);
        // The CLI sent no obligations for this one, so the portal works them out from the license.
        Assert.Equal(new[] { "attribution" }, items["bare-lib"].Obligations);
        Assert.Null(items["bare-lib"].LicenseSource);

        // Filters.
        Assert.Equal(new[] { "conflict-lib", "copyleft-lib" }, (await Inventory(h, "&obligation=disclose-source")).Select(i => i.Name).Order());
        Assert.Equal(new[] { "conflict-lib" }, (await Inventory(h, "&curation=conflict")).Select(i => i.Name));
        Assert.Equal(new[] { "bare-lib", "copyleft-lib", "plain-lib" }, (await Inventory(h, "&curation=none")).Select(i => i.Name).Order());
        Assert.Equal(new[] { "late-lib" }, (await Inventory(h, "&reviewOverdue=true")).Select(i => i.Name));
        Assert.Equal(new[] { "old-lib" }, (await Inventory(h, "&curation=expired")).Select(i => i.Name));
        Assert.Equal(new[] { "copyleft-lib" }, (await Inventory(h, "&license=gpl-3")).Select(i => i.Name));
        Assert.Equal(new[] { "curated-lib" }, (await Inventory(h, "&search=curated")).Select(i => i.Name));
        Assert.Empty(await Inventory(h, "&projectId=" + Guid.NewGuid()));

        var summary = await Get<LicenseComplianceSummary>(h, "/api/v1/licenses/inventory/summary");
        Assert.Equal(7, summary.Packages);
        Assert.Equal(6, summary.PackagesWithEvidence);
        Assert.Equal(4, summary.WithCuration);
        Assert.Equal(1, summary.Conflicts);
        Assert.Equal(1, summary.ReviewOverdue);
        Assert.Equal(1, summary.ExpiryPassed);
        Assert.Equal(1, summary.WithLicenseText);
        Assert.Equal(5, summary.Obligations.Single(o => o.Id == "attribution").Packages);
        Assert.Equal(2, summary.Obligations.Single(o => o.Id == "disclose-source").Packages);
        Assert.Equal(0, summary.Obligations.Single(o => o.Id == "network-copyleft").Packages);
        Assert.Equal(7, summary.Obligations.Count);

        var obligations = await Get<List<LicenseObligationInfo>>(h, "/api/v1/licenses/obligations");
        Assert.Equal(7, obligations.Count);
        Assert.All(obligations, o => Assert.False(string.IsNullOrWhiteSpace(o.Meaning)));
    }

    [Fact]
    public async Task IdenticalTexts_AreStoredOnce_WhateverTheLineEndings_AndReadableByHash()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var windows = Mit.Replace("\n", "\r\n") + "\r\n";
        await UploadAsync(h, "lic-a", Pkg("one", "MIT", licenseText: Mit, noticeText: "Notice <b>one</b>"),
            Pkg("two", "MIT", licenseText: windows, noticeText: "Notice <b>one</b>\n"),
            Pkg("three", "Apache-2.0", licenseText: "Apache text\0with a NUL"));
        await UploadAsync(h, "lic-b", Pkg("one", "MIT", licenseText: Mit));

        var items = (await Inventory(h)).Where(i => i.ProjectSlug == "lic-a").ToDictionary(i => i.Name);
        Assert.Equal(items["one"].LicenseTextSha256, items["two"].LicenseTextSha256);
        Assert.NotEqual(items["one"].LicenseTextSha256, items["three"].LicenseTextSha256);
        Assert.Equal(items["one"].NoticeTextSha256, items["two"].NoticeTextSha256);

        using (var scope = h.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            // MIT (shared by three packages across two projects), the notice, and the NUL-stripped Apache text.
            Assert.Equal(3, await db.LicenseTexts.CountAsync());
        }

        var text = await Get<LicenseTextResponse>(h, "/api/v1/license-texts/" + items["one"].LicenseTextSha256);
        Assert.Equal(Mit, text.Content);
        Assert.Equal(items["one"].LicenseTextSha256, text.Sha256);
        Assert.Equal(Mit.Length, text.SizeBytes);
        Assert.Equal("Apache textwith a NUL", (await Get<LicenseTextResponse>(h, "/api/v1/license-texts/" + items["three"].LicenseTextSha256)).Content);

        Assert.Equal(HttpStatusCode.BadRequest,
            (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/license-texts/not-a-hash"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/license-texts/" + new string('0', 64)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await h.Client.GetAsync("/api/v1/license-texts/" + items["one"].LicenseTextSha256)).StatusCode);
    }

    [Fact]
    public async Task EachDefaultBranchScanReplacesTheProjectEvidence_AndOtherBranchesLeaveItAlone()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        await UploadAsync(h, "lic-a", "main", DateTimeOffset.UtcNow.AddMinutes(-30),
            Pkg("lib", "MIT", ["attribution", "include-notice"], new LicenseCurationInput("conflict", Reason: "old"), licenseText: Mit));
        var before = (await Inventory(h)).Single();
        Assert.Equal(LicenseCurationStatus.Conflict, before.Curation!.Status);

        // A feature branch scan never changes the baseline, evidence included.
        await UploadAsync(h, "lic-a", "feature/x", DateTimeOffset.UtcNow.AddMinutes(-20), Pkg("lib", "GPL-3.0-only", ["disclose-source"]));
        var afterFeature = (await Inventory(h)).Single();
        Assert.Equal(new[] { "attribution", "include-notice" }, afterFeature.Obligations);
        Assert.Equal("MIT", afterFeature.License);
        Assert.Equal(LicenseCurationStatus.Conflict, afterFeature.Curation!.Status);

        Assert.NotNull(before.LicenseTextSha256);

        // A default-branch scan with no evidence clears all of it (obligations fall back to the license), text included, so a fixed rule or a removed file cannot keep
        // showing. The text is this project's own and is replaced like the rest.
        await UploadAsync(h, "lic-a", "main", DateTimeOffset.UtcNow.AddMinutes(-10), Pkg("lib", "MIT", source: null));
        var cleared = (await Inventory(h)).Single();
        Assert.Equal(new[] { "attribution" }, cleared.Obligations);
        Assert.Null(cleared.Curation);
        Assert.Null(cleared.LicenseSource);
        Assert.Null(cleared.LicenseTextSha256);

        // And one with different evidence replaces rather than merges.
        await UploadAsync(h, "lic-a", "main", DateTimeOffset.UtcNow.AddMinutes(-5),
            Pkg("lib", "MIT", ["manual-review"], new LicenseCurationInput("preserved")));
        var replaced = (await Inventory(h)).Single();
        Assert.Equal(new[] { "manual-review" }, replaced.Obligations);
        Assert.Equal(LicenseCurationStatus.Preserved, replaced.Curation!.Status);
    }

    [Fact]
    public async Task BadEvidence_IsA400NamingTheField_AndStoresNothing()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var response = await TryUploadAsync(h, "lic-bad", "main", DateTimeOffset.UtcNow,
            Pkg("ok", "MIT", ["attribution"]),
            Pkg("bad", "MIT", ["attribution", "copyleft"], new LicenseCurationInput("approved", ReviewBy: "31/12/2026", When: "never")));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("Packages[1].Obligations[1]", body);
        Assert.Contains("Packages[1].Curation.Status", body);
        Assert.Contains("Packages[1].Curation.ReviewBy", body);
        Assert.Contains("Packages[1].Curation.When", body);
        Assert.DoesNotContain("Packages[0]", body);
        Assert.Empty(await Inventory(h));
    }

    [Fact]
    public async Task Texts_OverTheCap_AreLeftOutAndReported_NeverTruncated()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var tooBig = new string('a', LicenseEvidence.MaxTextBytes + 1);
        var ok = new string('b', 1000);

        var response = await UploadAsync(h, "lic-big", Pkg("huge", "MIT", licenseText: tooBig, noticeText: ok), Pkg("fine", "MIT", licenseText: ok));

        Assert.Equal(1, response.LicenseTextsOmitted);
        var items = (await Inventory(h)).ToDictionary(i => i.Name);
        Assert.Null(items["huge"].LicenseTextSha256);
        Assert.NotNull(items["huge"].NoticeTextSha256);
        Assert.Equal(items["fine"].LicenseTextSha256, items["huge"].NoticeTextSha256); // same content, one row
    }

    [Fact]
    public async Task TextsBeyondTheUploadBudget_AreLeftOutAndCounted_InAStableOrder()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var each = LicenseEvidence.MaxTextBytes - 100;
        var fits = LicenseEvidence.MaxTotalTextBytes / each;
        var packages = Enumerable.Range(0, fits + 3)
            .Select(i => Pkg($"pkg-{i:D3}", "MIT", licenseText: new string((char)('a' + i % 26), each - i) + i))
            .ToArray();

        var response = await UploadAsync(h, "lic-budget", packages);

        Assert.Equal(3, response.LicenseTextsOmitted);
        var withText = (await Inventory(h)).Where(i => i.LicenseTextSha256 is not null).Select(i => i.Name).Order().ToList();
        Assert.Equal(fits, withText.Count);
        Assert.Equal(packages.Take(fits).Select(p => p.Name), withText); // the first by key win, every time
    }

    [Fact]
    public async Task Evidence_NeverChangesFindingsOrTheScanSummary()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var findings = new[] { new ScanFindingInput("npm", "lib", "1.0.0", FindingType.Vulnerability, "CVE-2099-1", FindingSeverity.High, IsKev: true) };

        async Task<CreateScanResponse> Send(string slug, ScanPackageInput package)
        {
            var body = new CreateScanRequest(slug, slug, "main", null, "main", Guid.NewGuid().ToString("N").PadRight(40, '0'),
                ScanSource.CI, DateTimeOffset.UtcNow.AddMinutes(-1), [package], findings, CreateProject: true);
            var response = await h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/scans", body: body, apiKey: h.ApiKey));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
        }

        var plain = await Send("lic-plain", new ScanPackageInput("npm", "lib", "1.0.0", License: "GPL-3.0-only"));
        var rich = await Send("lic-rich", Pkg("lib", "GPL-3.0-only", ["disclose-source", "manual-review"],
            new LicenseCurationInput("conflict", ReviewBy: Day(-100), Expires: Day(-50)), licenseText: Mit));

        Assert.Equal(plain.Summary, rich.Summary);
        Assert.Equal(0, rich.LicenseTextsOmitted);
    }

    private static async Task<string> ScopedKeyAsync(Harness h, Guid projectId)
    {
        var key = ApiKeyHasher.Generate();
        using var scope = h.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(), Name = "licev-scoped", KeyPrefix = key.Prefix, KeyHash = key.Hash, ProjectId = projectId,
            CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
        return key.RawKey;
    }

    private static async Task<HttpResponseMessage> UploadWithKeyAsync(Harness h, string key, string slug, params ScanPackageInput[] packages)
    {
        var body = new CreateScanRequest(slug, slug, "main", null, "main", Guid.NewGuid().ToString("N").PadRight(40, '0'),
            ScanSource.CI, DateTimeOffset.UtcNow.AddMinutes(-1), packages, [], CreateProject: true);
        return await h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/scans", body: body, apiKey: key));
    }

    [Fact]
    public async Task OneProjectsKey_CannotChangeTheLicenseTextAnotherProjectsReportPrints()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        const string genuine = "GENUINE MIT TEXT\n\nPermission is hereby granted";
        const string forged = "FORGED TEXT planted by another project";

        // Both projects use the same package version, so they share one row in the global packages catalog.
        var projectA = (await UploadAsync(h, "lic-victim", Pkg("shared-lib", "MIT", ["attribution"], licenseText: genuine, noticeText: "GENUINE NOTICE"))).ProjectId;
        var projectB = (await UploadAsync(h, "lic-attacker", Pkg("shared-lib", "MIT", ["attribution"]))).ProjectId;

        // B can only write as B: its key is refused for A's project.
        var keyB = await ScopedKeyAsync(h, projectB);
        Assert.Equal(HttpStatusCode.Forbidden, (await UploadWithKeyAsync(h, keyB, "lic-victim", Pkg("shared-lib", "MIT", licenseText: forged))).StatusCode);

        // B uploads its own forged texts for the very same package version.
        Assert.Equal(HttpStatusCode.Created,
            (await UploadWithKeyAsync(h, keyB, "lic-attacker", Pkg("shared-lib", "MIT", ["attribution"], licenseText: forged, noticeText: "FORGED NOTICE"))).StatusCode);

        var items = (await Inventory(h)).ToDictionary(i => i.ProjectSlug);
        var victimText = await Get<LicenseTextResponse>(h, "/api/v1/license-texts/" + items["lic-victim"].LicenseTextSha256);
        Assert.Equal(genuine, victimText.Content);
        Assert.NotEqual(items["lic-victim"].LicenseTextSha256, items["lic-attacker"].LicenseTextSha256);
        Assert.NotEqual(items["lic-victim"].NoticeTextSha256, items["lic-attacker"].NoticeTextSha256);

        // A's report still prints A's text and none of B's.
        foreach (var format in new[] { "markdown", "html" })
        {
            var report = await (await h.Client.SendAsync(Req(HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectA}?format={format}")))
                .Content.ReadAsStringAsync();
            Assert.Contains("GENUINE MIT TEXT", report);
            Assert.Contains("GENUINE NOTICE", report);
            Assert.DoesNotContain("FORGED", report);
        }

        // Nothing was written to the shared package row at all.
        using var scope = h.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var columns = await db.Database.SqlQueryRaw<string>(
            "SELECT column_name AS \"Value\" FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'packages' AND column_name LIKE '%TextSha256'").ToListAsync();
        Assert.Empty(columns);
    }

    [Fact]
    public async Task TheNoticesReport_ShowsObligationsOpenReviewsAndEachTextOnce_WithoutReviewerNotes()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var apacheNotice = "Copyright 2024 Example.\nThis product includes software <script>alert(1)</script> developed at Example.";
        var projectId = (await UploadAsync(h, "lic-notice",
            Pkg("alpha", "MIT", ["attribution"], licenseText: Mit),
            Pkg("beta", "MIT", ["attribution"], licenseText: Mit.Replace("\n", "\r\n")),
            Pkg("gamma", "Apache-2.0", ["attribution", "include-notice"], noticeText: apacheNotice),
            Pkg("delta", "Apache-2.0", ["attribution", "include-notice"], noticeText: apacheNotice,
                curation: new LicenseCurationInput("conflict", Reason: "SECRET-REASON", Author: "secret-author@corp.test", Reference: "SECRET-REF-77")),
            Pkg("epsilon", "LicenseRef-Acme", ["commercial-review"],
                new LicenseCurationInput("curated", Reason: "SECRET-REASON-2", ReviewBy: Day(-2))))).ProjectId;

        var markdown = await (await h.Client.SendAsync(Req(HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectId}?format=markdown")))
            .Content.ReadAsStringAsync();
        var html = await (await h.Client.SendAsync(Req(HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectId}?format=html")))
            .Content.ReadAsStringAsync();

        Assert.Contains("## Compliance Obligations", markdown);
        Assert.Contains("| `attribution` | 4 |", markdown);
        Assert.Contains("| `include-notice` | 2 |", markdown);
        Assert.Contains("## Open License Reviews", markdown);
        Assert.Contains("| `npm:delta@1.0.0` | Apache-2.0 | Curation conflict |", markdown);
        Assert.Contains($"Review overdue since {Day(-2)}", markdown);
        Assert.Contains("| Ecosystem | Package | Version | Relationship | PURL | Obligations |", markdown);

        // Each distinct text appears once, with everything it applies to, even though two packages shipped each.
        Assert.Equal(1, Count(markdown, "Permission is hereby granted"));
        Assert.Equal(1, Count(markdown, "This product includes software"));
        Assert.Contains("Applies to: alpha@1.0.0, beta@1.0.0", markdown);
        Assert.Contains("Applies to: delta@1.0.0, gamma@1.0.0", markdown);
        Assert.Contains("## Upstream NOTICE Text", markdown);
        Assert.Contains("## License Text Appendix", markdown);

        // Reviewer notes are internal and never printed.
        foreach (var report in new[] { markdown, html })
        {
            Assert.DoesNotContain("SECRET-REASON", report);
            Assert.DoesNotContain("secret-author", report);
            Assert.DoesNotContain("SECRET-REF", report);
        }

        Assert.Contains("Compliance Obligations", html);
        Assert.Contains("Open License Reviews", html);
        Assert.Equal(1, Count(html, "Permission is hereby granted"));
        // Uploaded text is untrusted: it must be escaped, never rendered.
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
    }

    [Fact]
    public async Task WithoutEvidence_ObligationsComeFromTheEffectiveLicense_InTheListFilterSummaryAndReport()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        static ScanPackageInput Plain(string name, string? license) => new("npm", name, "1.0.0", License: license);
        var projectId = (await UploadAsync(h, "lic-plain", Plain("mit-lib", "MIT"), Plain("agpl-lib", "AGPL-3.0-only"),
            Plain("free-lib", "0BSD"), Plain("vendor-lib", "UNKNOWN"), Plain("silent-lib", null))).ProjectId;

        var items = (await Inventory(h)).ToDictionary(i => i.Name, i => string.Join(",", i.Obligations));
        Assert.Equal("attribution", items["mit-lib"]);
        Assert.Equal("attribution,disclose-source,network-copyleft", items["agpl-lib"]);
        Assert.Equal("", items["free-lib"]);
        Assert.Equal("manual-review", items["vendor-lib"]);
        Assert.Equal("manual-review", items["silent-lib"]);

        async Task<string> Named(string obligation) =>
            string.Join(",", (await Inventory(h, "&obligation=" + obligation)).Select(i => i.Name).Order());
        Assert.Equal("agpl-lib,mit-lib", await Named("attribution"));
        Assert.Equal("silent-lib,vendor-lib", await Named("manual-review"));

        // Identifying the license changes the obligations at once, without a scan.
        using (var scope = h.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.Packages.Where(p => p.Name == "vendor-lib")
                .ExecuteUpdateAsync(u => u.SetProperty(p => p.IdentifiedLicense, "LicenseRef-Vendor"));
        }

        Assert.Equal("vendor-lib", await Named("commercial-review"));
        Assert.Equal("silent-lib", await Named("manual-review"));

        var summary = await Get<LicenseComplianceSummary>(h, "/api/v1/licenses/inventory/summary?projectId=" + projectId);
        Assert.Equal(0, summary.PackagesWithEvidence);
        Assert.Equal("attribution=2,include-notice=0,disclose-source=1,dynamic-linking=0,network-copyleft=1,commercial-review=1,manual-review=1",
            string.Join(",", summary.Obligations.Select(o => $"{o.Id}={o.Packages}")));

        var markdown = await (await h.Client.SendAsync(Req(HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectId}?format=markdown")))
            .Content.ReadAsStringAsync();
        Assert.Contains("| `attribution` | 2 |", markdown);
        Assert.Contains("| Ecosystem | Package | Version | Relationship | PURL | Obligations |", markdown);
        Assert.DoesNotContain("Open License Reviews", markdown);
        Assert.DoesNotContain("Appendix", markdown);
    }

    [Fact]
    public async Task InvalidFilters_AreA400_NotAnEmptyList()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        Assert.Equal(HttpStatusCode.BadRequest,
            (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/licenses/inventory?obligation=copyleft"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/licenses/inventory?curation=approved"))).StatusCode);
    }

    private static int Count(string text, string needle)
    {
        var count = 0;
        for (var i = text.IndexOf(needle, StringComparison.Ordinal); i >= 0; i = text.IndexOf(needle, i + needle.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }
}
