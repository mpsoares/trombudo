using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

internal sealed record AffectedPackage(string Ecosystem, string Name, Func<string, bool> Matches);
internal sealed record AdvisoryEvidence(AdvisoryDetails Details, List<AffectedPackage> Packages, bool Incomplete);

public sealed class AdvisoryService(TrombaDbContext db, IDataProtectionProvider protection, IConfiguration configuration,
    IHttpClientFactory clients, IMemoryCache cache)
{
    public const string ClientName = "Advisories";
    private const string GitHub = "https://api.github.com/advisories";
    private readonly IDataProtector protector = protection.CreateProtector("TrombaPortal.GitHubAdvisories.v1");
    private readonly IDataProtector nvdProtector = protection.CreateProtector("TrombaPortal.NvdApiKey.v1");
    private string? EnvironmentNvdKey => configuration["NVD_API_KEY"]?.Trim();
    private string? EnvironmentToken => configuration["GITHUB_TOKEN"]?.Trim();

    public static bool IsSupported(string id) => id.Length <= 100 && Regex.IsMatch(id,
        @"\A(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|(?:OSV|MAL|PYSEC|RUSTSEC)-[a-z0-9]+(?:-[a-z0-9]+)*)\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private Task<string?> SavedAsync(CancellationToken ct) =>
        db.AdvisoryFeedSettings.Where(x => x.Id == 1).Select(x => x.ProtectedGitHubToken).SingleOrDefaultAsync(ct);

    public async Task<AdvisoryFeedStatus> StatusAsync(CancellationToken ct) =>
        new(await SavedAsync(ct) is not null, !string.IsNullOrEmpty(EnvironmentToken),
            await SavedNvdKeyAsync(ct) is not null, !string.IsNullOrEmpty(EnvironmentNvdKey));

    private Task<string?> SavedNvdKeyAsync(CancellationToken ct) =>
        db.AdvisoryFeedSettings.Where(x => x.Id == 1).Select(x => x.ProtectedNvdApiKey).SingleOrDefaultAsync(ct);

    /// <summary>The saved key, else the one of the server, else none. An unreadable saved key throws instead of being skipped.</summary>
    public async Task<string?> ReadNvdKeyAsync(CancellationToken ct) =>
        await SavedNvdKeyAsync(ct) is { } saved ? nvdProtector.Unprotect(saved) : EnvironmentNvdKey;

    public Task<AdvisoryFeedStatus> UpdateNvdKeyAsync(string? key, string actor, CancellationToken ct) =>
        SaveAsync(settings => settings.ProtectedNvdApiKey = key is null ? null : nvdProtector.Protect(key),
            key is null ? "Integration.NvdApiKey.Cleared" : "Integration.NvdApiKey.Updated", actor, ct);

    public Task<AdvisoryFeedStatus> UpdateAsync(string? token, string actor, CancellationToken ct) =>
        SaveAsync(settings => settings.ProtectedGitHubToken = token is null ? null : protector.Protect(token),
            token is null ? "Integration.AdvisoryFeeds.Cleared" : "Integration.AdvisoryFeeds.Updated", actor, ct);

    private async Task<AdvisoryFeedStatus> SaveAsync(Action<AdvisoryFeedSettings> change, string action, string actor, CancellationToken ct)
    {
        var settings = await db.AdvisoryFeedSettings.SingleOrDefaultAsync(x => x.Id == 1, ct);
        if (settings is null)
        {
            settings = new AdvisoryFeedSettings { Id = 1 };
            db.AdvisoryFeedSettings.Add(settings);
        }
        change(settings);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, EntityType = nameof(AdvisoryFeedSettings), EntityId = "1",
            Action = action,
            Timestamp = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync(ct);
        return await StatusAsync(ct);
    }

    private async Task<HttpRequestMessage> GitHubRequest(string suffix, CancellationToken ct)
    {
        var saved = await SavedAsync(ct);
        var token = saved is null ? EnvironmentToken : protector.Unprotect(saved);
        var request = new HttpRequestMessage(HttpMethod.Get, GitHub + suffix);
        if (!string.IsNullOrEmpty(token))
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        return request;
    }

    public async Task<bool> TestAsync(CancellationToken ct)
    {
        using var request = await GitHubRequest("?per_page=1", ct);
        var failures = new List<string>();
        var result = await Fetch(request, "GitHub", failures, ct);
        return result.ValueKind == JsonValueKind.Array;
    }

    public async Task<AdvisoryDetails> LookupAsync(string externalId, CancellationToken ct) =>
        (await EvidenceAsync(externalId, ct)).Details;

    internal async Task<AdvisoryEvidence> EvidenceAsync(string externalId, CancellationToken ct)
    {
        var id = externalId.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase)
            ? "GHSA-" + externalId[5..].ToLowerInvariant() : externalId.ToUpperInvariant();
        var key = "advisory:" + id;
        if (cache.TryGetValue<AdvisoryEvidence>(key, out var cached) && cached is not null) return cached;

        var failures = new List<string>();
        var sources = new List<string>();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.osv.dev/v1/vulns/" + id);
        var osv = await Fetch(request, "OSV", failures, ct);
        var aliases = Items(osv, "aliases").Select(StringValue).OfType<string>()
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (Text(osv, "id") is { } osvId && (id.Equals(osvId, StringComparison.OrdinalIgnoreCase) || aliases.Contains(id)))
        {
            sources.Add("OSV");
            aliases.Add(osvId);
        }
        else if (osv.ValueKind != JsonValueKind.Undefined)
        {
            failures.Add("OSV");
            aliases.Clear();
            osv = default;
        }

        var ghsa = aliases.Prepend(id).FirstOrDefault(x => x.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) && IsSupported(x));
        var cve = aliases.Prepend(id).FirstOrDefault(x => x.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) && IsSupported(x));
        JsonElement github = default;
        if (ghsa is not null || cve is not null)
        {
            using var gh = await GitHubRequest(ghsa is not null ? "/" + ghsa : "?cve_id=" + cve, ct);
            var result = await Fetch(gh, "GitHub", failures, ct);
            github = ghsa is null && result.ValueKind == JsonValueKind.Array
                ? result.EnumerateArray().FirstOrDefault(x => string.Equals(Text(x, "cve_id"), cve, StringComparison.OrdinalIgnoreCase))
                : result;
            if (Text(github, "ghsa_id") is { } githubId && (ghsa is not null
                ? ghsa.Equals(githubId, StringComparison.OrdinalIgnoreCase)
                : string.Equals(Text(github, "cve_id"), cve, StringComparison.OrdinalIgnoreCase)))
            {
                sources.Add("GitHub");
                aliases.Add(githubId);
                if (Text(github, "cve_id") is { } githubCve) aliases.Add(githubCve);
            }
            else if (result.ValueKind != JsonValueKind.Undefined &&
                !(result.ValueKind == JsonValueKind.Array && result.GetArrayLength() == 0))
            {
                failures.Add("GitHub");
                github = default;
            }
        }

        aliases.Remove(id);
        // GitHub leaves "cvss" empty when an advisory only has a v4 rating. Score and vector always come from one rating:
        // GitHub writes score 0 without a vector for "not rated", and OSV publishes vectors without scores.
        var severities = Field(github, "cvss_severities");
        var cvss = new[] { Field(github, "cvss"), Field(severities, "cvss_v4"), Field(severities, "cvss_v3") }
            .FirstOrDefault(x => !string.IsNullOrEmpty(Text(x, "vector_string")));
        var score = Field(cvss, "score");
        var vector = Text(cvss, "vector_string") ?? Items(osv, "severity")
            .Select(x => Text(x, "score")).FirstOrDefault(x => x?.StartsWith("CVSS:", StringComparison.Ordinal) == true);
        var cwes = Items(github, "cwes").Select(x => Text(x, "cwe_id"))
            .Concat(Items(Field(osv, "database_specific"), "cwe_ids").Select(StringValue));
        var refs = Items(osv, "references").Select(x => Text(x, "url"))
            .Concat(Items(github, "references").Select(StringValue)).Append(Text(github, "html_url"));
        var details = new AdvisoryDetails(id, Text(github, "summary") ?? Text(osv, "summary"),
            Text(github, "description") ?? Text(osv, "details"),
            score.ValueKind == JsonValueKind.Number && score.TryGetDecimal(out var number) ? number : null,
            vector, cwes.OfType<string>().Distinct().ToArray(), aliases.Order().ToArray(),
            Date(github, "published_at") ?? Date(osv, "published"), Date(github, "updated_at") ?? Date(osv, "modified"),
            refs.OfType<string>().Where(url => Uri.TryCreate(url, UriKind.Absolute, out var uri)
                && uri.Scheme == "https" && uri.UserInfo.Length == 0).Distinct().Take(40).ToArray(),
            sources.ToArray(), failures.ToArray());
        var evidence = ReadEvidence(details, github, osv);
        if (sources.Count > 0 && failures.Count == 0) cache.Set(key, evidence, TimeSpan.FromMinutes(30));
        return evidence;
    }

    private static AdvisoryEvidence ReadEvidence(AdvisoryDetails details, JsonElement github, JsonElement osv)
    {
        var packages = new List<AffectedPackage>();
        var incomplete = false;
        foreach (var item in Items(github, "vulnerabilities").Concat(Items(osv, "affected")))
        {
            var package = Field(item, "package");
            var ecosystem = Text(package, "ecosystem")?.ToLowerInvariant();
            var name = Text(package, "name")?.ToLowerInvariant();
            if (ecosystem is not ("nuget" or "npm") || string.IsNullOrEmpty(name)) continue;
            if (Text(item, "vulnerable_version_range") is { } range)
            {
                if (IncidentQuery.ParseRange(range) is { } match) packages.Add(new(ecosystem, name, match));
                else incomplete = true;
                continue;
            }

            var versions = Items(item, "versions").Select(StringValue).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (versions.Count > 0) packages.Add(new(ecosystem, name, versions.Contains));
            var understood = versions.Count > 0;
            foreach (var interval in Items(item, "ranges"))
            {
                if (Text(interval, "type") is not ("SEMVER" or "ECOSYSTEM")) continue;
                string? lower = null;
                foreach (var entry in Items(interval, "events"))
                {
                    if (Text(entry, "introduced") is { } start) { lower = start; continue; }
                    if (lower is null) continue;
                    var bound = Text(entry, "fixed") ?? Text(entry, "limit");
                    var upper = bound is not null ? "<" + bound :
                        Text(entry, "last_affected") is { } last ? "<=" + last : null;
                    if (upper is null) { incomplete = true; lower = null; continue; }
                    AddInterval(lower, upper);
                    lower = null;
                }
                if (lower is not null) AddInterval(lower, "");
            }
            if (!understood) incomplete = true;

            void AddInterval(string start, string end)
            {
                var rangeText = start == "0" ? (end == "" ? "*" : end) : $">={start} {end}".TrimEnd();
                if (IncidentQuery.ParseRange(rangeText) is { } match)
                {
                    packages.Add(new(ecosystem, name, match));
                    understood = true;
                }
                else incomplete = true;
            }
        }
        return new(details, packages, incomplete);
    }

    private async Task<JsonElement> Fetch(HttpRequestMessage request, string provider, List<string> failures, CancellationToken ct)
    {
        try
        {
            using var client = clients.CreateClient(ClientName);
            using var response = await client.SendAsync(request, ct);
            if (response.StatusCode == HttpStatusCode.NotFound) return default;
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            return doc.RootElement.Clone();
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            TrombaTelemetry.RecordFeedFailure(provider.Equals("GitHub", StringComparison.OrdinalIgnoreCase) ? "ghsa" : "osv");
            failures.Add(provider);
            return default;
        }
    }

    private static JsonElement Field(JsonElement obj, string key) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(key, out var field) ? field : default;
    private static string? StringValue(JsonElement field) => field.ValueKind == JsonValueKind.String ? field.GetString() : null;
    private static string? Text(JsonElement obj, string key) => StringValue(Field(obj, key));
    private static DateTimeOffset? Date(JsonElement obj, string key) =>
        DateTimeOffset.TryParse(Text(obj, key), out var value) ? value : null;
    private static IEnumerable<JsonElement> Items(JsonElement obj, string key) =>
        Field(obj, key) is { ValueKind: JsonValueKind.Array } list ? list.EnumerateArray() : [];
}
