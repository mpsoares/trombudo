using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tromba.Advisory;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Health;

/// <summary>Registry facts about one package (all versions), reduced to what the health checks need.</summary>
public sealed class PackageMetadata
{
    /// <summary>False when the registry has no such package (private feed, typo): no metadata signals are raised.</summary>
    public bool Found { get; set; } = true;
    /// <summary>Per normalized version (NuGet: normalized, case-folded; npm: exact).</summary>
    public Dictionary<string, VersionMetadata> Versions { get; set; } = new(StringComparer.Ordinal);
    public string? LatestVersion { get; set; }
    /// <summary>Most recent publish time of any listed version (UTC ISO-8601).</summary>
    public string? LatestPublished { get; set; }
    /// <summary>npm: version strings that were unpublished (time map without a versions entry).</summary>
    public bool HasUnpublished { get; set; }
}

public sealed class VersionMetadata
{
    public bool Listed { get; set; } = true;
    public string? Deprecated { get; set; }
    public List<string>? DeprecationReasons { get; set; }
    public string? Alternative { get; set; }
    public string? License { get; set; }
    public string? LicenseUrl { get; set; }
    public string? Authors { get; set; }
    public string? ProjectUrl { get; set; }
    public string? RepositoryUrl { get; set; }
}

public interface IRegistryMetadataSource
{
    string Name { get; }

    /// <summary>Metadata per (ecosystem, name) key "ecosystem/name-lower". Failures become operational errors, never throws.</summary>
    Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchAsync(IReadOnlyCollection<(string Ecosystem, string Name)> packages, CancellationToken ct);

    /// <summary>
    /// Version-scoped metadata lookup (for <c>tromba licenses --fetch-metadata</c>): avoids downloading full multi-megabyte
    /// npm packuments when only specific resolved versions are needed. Default falls back to <see cref="FetchAsync"/>.
    /// </summary>
    Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchVersionsAsync(IReadOnlyCollection<(string Ecosystem, string Name, string Version)> coordinates, CancellationToken ct) =>
        FetchAsync(coordinates.Select(c => (c.Ecosystem, c.Name)).Distinct().ToList(), ct);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(PackageMetadata))]
[JsonSerializable(typeof(VersionMetadata))]
[JsonSerializable(typeof(NpmPackument))]
internal sealed partial class RegistryJsonContext : JsonSerializerContext;

/// <summary>The packument fields the health and license checks read; everything else (readmes, dependency maps) is skipped while streaming.</summary>
internal sealed class NpmPackument
{
    [JsonPropertyName("dist-tags")]
    public Dictionary<string, JsonElement>? DistTags { get; set; }
    public Dictionary<string, NpmVersionFields?>? Versions { get; set; }
    public Dictionary<string, JsonElement>? Time { get; set; }
}

internal sealed class NpmVersionFields
{
    public JsonElement? Deprecated { get; set; }
    public JsonElement? License { get; set; }
    public JsonElement? Licenses { get; set; }
    public JsonElement? Author { get; set; }
    public JsonElement? Contributors { get; set; }
    public JsonElement? Maintainers { get; set; }
    public JsonElement? Homepage { get; set; }
    public JsonElement? Repository { get; set; }
}

/// <summary>
/// NuGet V3 registration (<c>registration5-gz-semver2</c>: listed flag, deprecation, publish dates; out-of-line pages followed
/// on the same origin) and the npm registry packument (<c>versions[v].deprecated</c>, <c>time</c>). ≤ 8 requests in flight;
/// results cached per package in the disk cache namespace <see cref="CacheNamespace"/>.
/// </summary>
public sealed class RegistryMetadataClient(AdvisoryHttp http, Action<string>? verbose = null, string? nugetBase = null, string? npmBase = null, Cache.DiskCache? cache = null) : IRegistryMetadataSource
{
    public const string CacheNamespace = "registry-meta-v2";
    public const string NpmVersionCacheNamespace = "npm-version-meta-v1";
    public const string DefaultNuGetBase = "https://api.nuget.org/v3/registration5-gz-semver2/";
    public const string DefaultNpmBase = "https://registry.npmjs.org/";
    private const int MaxConcurrency = 8;
    private const int MaxPages = 64;
    /// <summary>Packuments are streamed, not buffered, so they get a far higher bound than other responses (vite is ~40 MB).</summary>
    internal const long NpmPackumentMaxBytes = 512L * 1024 * 1024;

    private static readonly KeyValuePair<string, string>[] Headers = [new("Accept", "application/json")];

    private readonly string _nuget = Slash(string.IsNullOrWhiteSpace(nugetBase) ? DefaultNuGetBase : nugetBase.Trim());
    private readonly string _npm = Slash(string.IsNullOrWhiteSpace(npmBase) ? DefaultNpmBase : npmBase.Trim());

    public string Name => "NuGet/npm registry metadata";
    internal Cache.CacheReads Reads { get; } = new();

    public static string Key(string ecosystem, string name) => ecosystem + "/" + (ecosystem == Ecosystems.NuGet ? name.ToLowerInvariant() : name);

    public async Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchAsync(IReadOnlyCollection<(string Ecosystem, string Name)> packages, CancellationToken ct)
    {
        var result = new Dictionary<string, PackageMetadata>(StringComparer.Ordinal);
        var errors = new List<OperationalError>();
        var todo = packages.Select(p => (p.Ecosystem, p.Name, Key: Key(p.Ecosystem, p.Name))).DistinctBy(p => p.Key).OrderBy(p => p.Key, StringComparer.Ordinal).ToList();
        using var gate = new SemaphoreSlim(MaxConcurrency);
        var tasks = todo.Select(async p =>
        {
            if (cache is not null && cache.TryGet(CacheNamespace, p.Key, RegistryJsonContext.Default.PackageMetadata, out var cached, Reads))
            {
                return (p.Key, Meta: (PackageMetadata?)cached, Error: (string?)null);
            }

            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var meta = p.Ecosystem == Ecosystems.NuGet ? await NuGetAsync(p.Name, ct).ConfigureAwait(false) : await NpmAsync(p.Name, ct).ConfigureAwait(false);
                if (cache is not null && cache.Set(CacheNamespace, p.Key, meta, RegistryJsonContext.Default.PackageMetadata) is { } err)
                {
                    verbose?.Invoke($"registry metadata cache write skipped for {p.Key}: {err}");
                }

                return (p.Key, Meta: meta, Error: null);
            }
            catch (AdvisoryHttpException ex)
            {
                return (p.Key, Meta: null, Error: UrlRedaction.SanitizeErrorText(ex.Message));
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        foreach (var (key, meta, error) in await Task.WhenAll(tasks).ConfigureAwait(false))
        {
            if (meta is not null)
            {
                result[key] = meta;
            }
            else
            {
                errors.Add(new OperationalError { Code = "REGISTRY_METADATA_ERROR", Scope = key, Message = error ?? "unknown error" });
            }
        }

        verbose?.Invoke($"registry metadata: {result.Count} packages resolved, {errors.Count} failed");
        return (result, errors);
    }

    /// <summary>
    /// Uses <c>GET /&lt;pkg&gt;/&lt;version&gt;</c> (~2 KB) for npm coordinates (falling back to full packument on 404/405),
    /// and standard NuGet V3 registration for NuGet packages.
    /// </summary>
    public async Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchVersionsAsync(
        IReadOnlyCollection<(string Ecosystem, string Name, string Version)> coordinates, CancellationToken ct)
    {
        var result = new Dictionary<string, PackageMetadata>(StringComparer.Ordinal);
        var errors = new List<OperationalError>();

        var nuget = coordinates.Where(c => c.Ecosystem == Ecosystems.NuGet).Select(c => (c.Ecosystem, c.Name)).Distinct().ToList();
        if (nuget.Count > 0)
        {
            var (nuMeta, nuErrs) = await FetchAsync(nuget, ct).ConfigureAwait(false);
            foreach (var (k, v) in nuMeta) result[k] = v;
            errors.AddRange(nuErrs);
        }

        var npm = coordinates
            .Where(c => c.Ecosystem == Ecosystems.Npm)
            .Distinct()
            .OrderBy(c => c.Name, StringComparer.Ordinal)
            .ThenBy(c => c.Version, StringComparer.Ordinal)
            .ToList();
        if (npm.Count == 0)
        {
            return (result, errors);
        }

        using var gate = new SemaphoreSlim(MaxConcurrency);
        var tasks = npm.Select(async c =>
        {
            var pkgKey = Key(c.Ecosystem, c.Name);
            var verCacheKey = $"{pkgKey}@{c.Version}";
            if (cache is not null && cache.TryGet(NpmVersionCacheNamespace, verCacheKey, RegistryJsonContext.Default.VersionMetadata, out var cachedVm))
            {
                return (pkgKey, c.Version, Meta: (VersionMetadata?)cachedVm, Found: true, Error: (string?)null);
            }

            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var (vm, found) = await NpmVersionAsync(c.Name, c.Version, ct).ConfigureAwait(false);
                if (vm is not null && cache is not null && cache.Set(NpmVersionCacheNamespace, verCacheKey, vm, RegistryJsonContext.Default.VersionMetadata) is { } err)
                {
                    verbose?.Invoke($"npm version metadata cache write skipped for {verCacheKey}: {err}");
                }

                return (pkgKey, c.Version, Meta: vm, Found: found, Error: (string?)null);
            }
            catch (AdvisoryHttpException ex)
            {
                return (pkgKey, c.Version, Meta: null, Found: false, Error: UrlRedaction.SanitizeErrorText(ex.Message));
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        foreach (var (pkgKey, version, vm, found, error) in await Task.WhenAll(tasks).ConfigureAwait(false))
        {
            if (error is not null)
            {
                errors.Add(new OperationalError { Code = "REGISTRY_METADATA_ERROR", Scope = $"{pkgKey}@{version}", Message = error });
                continue;
            }

            if (!found || vm is null)
            {
                result.TryAdd(pkgKey, new PackageMetadata { Found = false });
                continue;
            }

            if (!result.TryGetValue(pkgKey, out var pm) || !pm.Found)
            {
                result[pkgKey] = pm = new PackageMetadata { Found = true };
            }

            pm.Versions[version] = vm;
        }

        verbose?.Invoke($"npm version metadata: {npm.Count} coordinate(s) queried, {errors.Count} failed");
        return (result, errors);
    }

    private async Task<(VersionMetadata? Meta, bool Found)> NpmVersionAsync(string name, string version, CancellationToken ct)
    {
        var path = NpmVersionPath(name, version);
        byte[]? body;
        try
        {
            body = (await http.SendAsync(HttpMethod.Get, _npm + path, null, Headers, ct).ConfigureAwait(false)).Body;
        }
        catch (AdvisoryHttpException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
        {
            return (null, false);
        }
        catch (AdvisoryHttpException ex) when (ex.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.BadRequest)
        {
            // Some npm mirrors reject /@scope/name/version; fall back cleanly to the packument endpoint.
            var full = await NpmAsync(name, ct).ConfigureAwait(false);
            return full.Found && full.Versions.TryGetValue(version, out var fvm) ? (fvm, true) : (null, full.Found);
        }

        using var doc = Tromba.Enrichment.KevEnricher.Parse(body, "malformed npm version metadata");
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return (null, false);
        }

        // Tolerate registries/mocks that return a full packument containing a "versions" map.
        if (root.TryGetProperty("versions", out var versions) && versions.ValueKind == JsonValueKind.Object)
        {
            if (versions.TryGetProperty(version, out var vEl) && vEl.ValueKind == JsonValueKind.Object)
            {
                return (ParseNpmVersionElement(vEl), true);
            }

            return (null, true);
        }

        return (ParseNpmVersionElement(root), true);
    }

    internal static string NpmVersionPath(string name, string version)
    {
        var ver = Uri.EscapeDataString(version);
        if (name.StartsWith('@'))
        {
            var slash = name.IndexOf('/', StringComparison.Ordinal);
            if (slash > 1 && slash < name.Length - 1)
            {
                return $"@{Uri.EscapeDataString(name[1..slash])}/{Uri.EscapeDataString(name[(slash + 1)..])}/{ver}";
            }
        }

        return $"{Uri.EscapeDataString(name)}/{ver}";
    }

    private static VersionMetadata ParseNpmVersionElement(JsonElement el)
    {
        var vm = new VersionMetadata();
        if (el.TryGetProperty("deprecated", out var d) && d.ValueKind == JsonValueKind.String && d.GetString() is { Length: > 0 } msg)
        {
            vm.Deprecated = msg.Trim();
        }

        vm.License = Engine.LocalPackageMetadataReader.ReadNpmLicenseField(el);
        vm.Authors = Engine.LocalPackageMetadataReader.ReadNpmAuthor(el);
        vm.ProjectUrl = NullIfEmpty(JsonUtil.Str(el, "homepage"));
        vm.RepositoryUrl = Engine.LocalPackageMetadataReader.ReadNpmRepository(el);
        return vm;
    }

    private async Task<PackageMetadata> NuGetAsync(string id, CancellationToken ct)
    {
        var indexUrl = _nuget + Uri.EscapeDataString(id.ToLowerInvariant()) + "/index.json";
        var body = await GetOrNullAsync(indexUrl, ct).ConfigureAwait(false);
        if (body is null)
        {
            return new PackageMetadata { Found = false };
        }

        var meta = new PackageMetadata();
        DateTimeOffset? latest = null;
        string? latestVersion = null;
        var origin = new Uri(indexUrl).GetLeftPart(UriPartial.Authority);
        using var doc = Tromba.Enrichment.KevEnricher.Parse(body, "malformed NuGet registration index");
        var pages = 0;
        foreach (var page in JsonArray(doc.RootElement, "items"))
        {
            if (JsonArray(page, "items").Any())
            {
                Leaves(page);
                continue;
            }

            // Large packages keep pages out of line: follow @id on the registration origin only.
            var pageUrl = JsonUtil.Str(page, "@id");
            if (pageUrl.Length == 0 || !pageUrl.StartsWith(origin + "/", StringComparison.OrdinalIgnoreCase) || ++pages > MaxPages)
            {
                continue;
            }

            var pageBody = await GetOrNullAsync(pageUrl, ct).ConfigureAwait(false);
            if (pageBody is null)
            {
                continue;
            }

            using var pdoc = Tromba.Enrichment.KevEnricher.Parse(pageBody, "malformed NuGet registration page");
            Leaves(pdoc.RootElement);
        }

        void Leaves(JsonElement page)
        {
            foreach (var leaf in JsonArray(page, "items"))
            {
                if (!leaf.TryGetProperty("catalogEntry", out var ce) || ce.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var version = NuGetVersion.Normalize(JsonUtil.Str(ce, "version")).ToLowerInvariant();
                if (version.Length == 0)
                {
                    continue;
                }

                var published = ParseTime(JsonUtil.Str(ce, "published"));
                // NuGet marks unlisted packages with "listed": false and a 1900-01-01 publish date.
                var listed = !(ce.TryGetProperty("listed", out var l) && l.ValueKind == JsonValueKind.False) && !(published is { Year: <= 1900 });
                var vm = new VersionMetadata
                {
                    Listed = listed,
                    License = NullIfEmpty(JsonUtil.Str(ce, "licenseExpression")),
                    LicenseUrl = NullIfEmpty(JsonUtil.Str(ce, "licenseUrl")),
                    Authors = NullIfEmpty(JsonUtil.Str(ce, "authors")),
                    ProjectUrl = NullIfEmpty(JsonUtil.Str(ce, "projectUrl")),
                };
                if (ce.TryGetProperty("deprecation", out var dep) && dep.ValueKind == JsonValueKind.Object)
                {
                    var reasons = JsonUtil.StringArray(dep, "reasons").ToList();
                    vm.DeprecationReasons = reasons.Count > 0 ? reasons : null;
                    var msg = JsonUtil.Str(dep, "message").Trim();
                    vm.Deprecated = msg.Length > 0 ? msg : reasons.Count > 0 ? string.Join(", ", reasons) : "deprecated";
                    if (dep.TryGetProperty("alternatePackage", out var alt) && alt.ValueKind == JsonValueKind.Object && JsonUtil.Str(alt, "id").Trim() is { Length: > 0 } altId)
                    {
                        vm.Alternative = altId;
                    }
                }

                meta.Versions[version] = vm;
                if (listed && published is { } pt && (latest is null || pt > latest))
                {
                    latest = pt;
                    latestVersion = version;
                }
            }
        }

        meta.LatestPublished = latest is { } lp ? Coordinates.Utc(lp) : null;
        meta.LatestVersion = latestVersion;
        return meta;
    }

    private async Task<PackageMetadata> NpmAsync(string name, CancellationToken ct)
    {
        // Scoped names keep '@' and encode the slash (registry convention).
        var path = name.StartsWith('@') ? "@" + Uri.EscapeDataString(name[1..]) : Uri.EscapeDataString(name);
        NpmPackument? doc;
        try
        {
            doc = await http.GetStreamAsync(_npm + path, Headers, NpmPackumentMaxBytes, async (stream, token) =>
            {
                try
                {
                    return await JsonSerializer.DeserializeAsync(stream, RegistryJsonContext.Default.NpmPackument, token).ConfigureAwait(false);
                }
                catch (JsonException ex)
                {
                    throw new AdvisoryHttpException($"malformed npm packument: {ex.Message}", ex);
                }
            }, ct).ConfigureAwait(false);
        }
        catch (AdvisoryHttpException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
        {
            return new PackageMetadata { Found = false };
        }

        var meta = new PackageMetadata();
        if (doc is null)
        {
            return meta;
        }

        if (doc.DistTags is { } tags && tags.TryGetValue("latest", out var lt) && lt.ValueKind == JsonValueKind.String && lt.GetString() is { Length: > 0 } lv)
        {
            meta.LatestVersion = lv;
        }

        foreach (var (v, fields) in doc.Versions ?? [])
        {
            meta.Versions[v] = fields is null ? new VersionMetadata()
                : ParseNpmVersionElement(JsonSerializer.SerializeToElement(fields, RegistryJsonContext.Default.NpmVersionFields));
        }

        DateTimeOffset? latest = null;
        foreach (var t in doc.Time ?? [])
        {
            if (t.Key is "created" or "modified")
            {
                continue;
            }

            if (t.Key == "unpublished")
            {
                meta.HasUnpublished = true;
                continue;
            }

            if (!meta.Versions.ContainsKey(t.Key))
            {
                meta.HasUnpublished = true;
                continue;
            }

            if (t.Value.ValueKind == JsonValueKind.String && ParseTime(t.Value.GetString() ?? "") is { } pt && (latest is null || pt > latest))
            {
                latest = pt;
            }
        }

        meta.LatestPublished = latest is { } lp ? Coordinates.Utc(lp) : null;
        return meta;
    }

    private async Task<byte[]?> GetOrNullAsync(string url, CancellationToken ct)
    {
        try
        {
            return (await http.SendAsync(HttpMethod.Get, url, null, Headers, ct).ConfigureAwait(false)).Body;
        }
        catch (AdvisoryHttpException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
        {
            return null;
        }
    }

    private static IEnumerable<JsonElement> JsonArray(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array ? a.EnumerateArray() : [];

    internal static DateTimeOffset? ParseTime(string s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;

    private static string Slash(string s) => s.EndsWith('/') ? s : s + "/";

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
