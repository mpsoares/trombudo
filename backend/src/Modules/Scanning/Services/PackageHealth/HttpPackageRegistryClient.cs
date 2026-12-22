using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Services.PackageHealth;

public sealed class HttpPackageRegistryClient(
    IHttpClientFactory httpClientFactory,
    IOptions<ScanningOptions> options) : IPackageRegistryClient
{
    public const string HttpClientName = "PackageRegistry";
    internal const int MaxNuGetPages = 64;
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DefaultRetryAfter = TimeSpan.FromSeconds(1);

    private static readonly JsonSerializerOptions NpmJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public async Task<RegistryPackageMetadata> FetchAsync(string ecosystem, string packageName, CancellationToken ct)
    {
        if (ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase))
        {
            return await FetchNuGetAsync(packageName, ct);
        }

        if (ecosystem.Equals("npm", StringComparison.OrdinalIgnoreCase))
        {
            return await FetchNpmAsync(packageName, ct);
        }

        return RegistryPackageMetadata.NotFound();
    }

    private async Task<RegistryPackageMetadata> FetchNuGetAsync(string packageName, CancellationToken ct)
    {
        var baseUrl = EnsureTrailingSlash(options.Value.NuGetRegistrationBaseUrl);
        var indexUrl = baseUrl + Uri.EscapeDataString(packageName.ToLowerInvariant()) + "/index.json";
        var indexOrigin = new Uri(indexUrl).GetLeftPart(UriPartial.Authority);

        var indexResult = await GetBytesAsync(indexUrl, maxBytes: null, ct);
        if (indexResult.RateLimited)
        {
            return RegistryPackageMetadata.HostRateLimited();
        }

        if (indexResult.NotFound)
        {
            return RegistryPackageMetadata.NotFound();
        }

        if (indexResult.Error is not null || indexResult.Bytes is null)
        {
            return RegistryPackageMetadata.Error(indexResult.Error ?? "Failed to fetch NuGet registration index.");
        }

        var versions = new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset? latestPublished = null;
        string? latestVersion = null;

        try
        {
            using var doc = JsonDocument.Parse(indexResult.Bytes);
            var pagesFetched = 0;

            foreach (var page in EnumerateArray(doc.RootElement, "items"))
            {
                var inlineLeaves = EnumerateArray(page, "items").ToList();
                if (inlineLeaves.Count > 0)
                {
                    ReadNuGetLeaves(inlineLeaves, versions, ref latestPublished, ref latestVersion);
                    continue;
                }

                var pageUrl = ReadString(page, "@id");
                if (string.IsNullOrWhiteSpace(pageUrl)
                    || !Uri.TryCreate(pageUrl, UriKind.Absolute, out var pageUri)
                    || !string.Equals(pageUri.GetLeftPart(UriPartial.Authority), indexOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (++pagesFetched > MaxNuGetPages)
                {
                    break;
                }

                var pageResult = await GetBytesAsync(pageUrl, maxBytes: null, ct);
                if (pageResult.RateLimited)
                {
                    return RegistryPackageMetadata.HostRateLimited();
                }

                if (pageResult.NotFound)
                {
                    continue;
                }

                if (pageResult.Error is not null || pageResult.Bytes is null)
                {
                    return RegistryPackageMetadata.Error(pageResult.Error ?? "Failed to fetch NuGet registration page.");
                }

                using var pageDoc = JsonDocument.Parse(pageResult.Bytes);
                ReadNuGetLeaves(EnumerateArray(pageDoc.RootElement, "items"), versions, ref latestPublished, ref latestVersion);
            }
        }
        catch (JsonException)
        {
            return RegistryPackageMetadata.Error("Malformed NuGet registration JSON.");
        }

        return new RegistryPackageMetadata(
            Status: PackageRegistryStatus.Ok,
            LatestVersion: Truncate(latestVersion, 128),
            LatestPublishedAt: latestPublished,
            Versions: versions);
    }

    private static void ReadNuGetLeaves(
        IEnumerable<JsonElement> leaves,
        Dictionary<string, RegistryVersionMetadata> versions,
        ref DateTimeOffset? latestPublished,
        ref string? latestVersion)
    {
        foreach (var leaf in leaves)
        {
            if (!leaf.TryGetProperty("catalogEntry", out var ce) || ce.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var rawVersion = ReadString(ce, "version");
            var normalizedVersion = NormalizeNuGetVersion(rawVersion);
            if (string.IsNullOrEmpty(normalizedVersion))
            {
                continue;
            }

            var published = ParseTimestamp(ReadString(ce, "published"));
            var listed = !(ce.TryGetProperty("listed", out var listedEl) && listedEl.ValueKind == JsonValueKind.False)
                && !(published is { Year: <= 1900 });

            var isDeprecated = false;
            string? deprecationMessage = null;
            string[]? deprecationReasons = null;
            string? alternativePackage = null;

            if (ce.TryGetProperty("deprecation", out var dep) && dep.ValueKind == JsonValueKind.Object)
            {
                isDeprecated = true;
                var reasons = EnumerateArray(dep, "reasons")
                    .Where(r => r.ValueKind == JsonValueKind.String)
                    .Select(r => r.GetString()?.Trim())
                    .Where(r => !string.IsNullOrEmpty(r))
                    .Cast<string>()
                    .ToArray();
                if (reasons.Length > 0)
                {
                    deprecationReasons = reasons;
                }

                deprecationMessage = Truncate(ReadString(dep, "message"), 500);

                if (dep.TryGetProperty("alternatePackage", out var alt) && alt.ValueKind == JsonValueKind.Object)
                {
                    alternativePackage = Truncate(ReadString(alt, "id"), 256);
                }
            }

            var rawLicense = ReadString(ce, "licenseExpression");
            var license = !string.IsNullOrWhiteSpace(rawLicense) && rawLicense.Length <= 200
                ? rawLicense
                : null;

            versions[normalizedVersion] = new RegistryVersionMetadata(
                IsDeprecated: isDeprecated,
                DeprecationMessage: deprecationMessage,
                DeprecationReasons: deprecationReasons,
                AlternativePackage: alternativePackage,
                IsUnlisted: !listed,
                License: license);

            if (listed && published is { } pt && (latestPublished is null || pt > latestPublished))
            {
                latestPublished = pt;
                latestVersion = rawVersion!.Trim();
            }
        }
    }

    private async Task<RegistryPackageMetadata> FetchNpmAsync(string packageName, CancellationToken ct)
    {
        var baseUrl = EnsureTrailingSlash(options.Value.NpmRegistryBaseUrl);
        var path = packageName.StartsWith('@')
            ? "@" + Uri.EscapeDataString(packageName[1..])
            : Uri.EscapeDataString(packageName);
        var url = baseUrl + path;
        var maxBytes = Math.Max(1024L, options.Value.PackageHealthNpmMaxBytes);

        var response = await GetBytesAsync(url, maxBytes, ct);
        if (response.RateLimited)
        {
            return RegistryPackageMetadata.HostRateLimited();
        }

        if (response.NotFound)
        {
            return RegistryPackageMetadata.NotFound();
        }

        if (response.Error is not null || response.Bytes is null)
        {
            return RegistryPackageMetadata.Error(response.Error ?? "Failed to fetch npm packument.");
        }

        NpmPackumentDto? doc;
        try
        {
            doc = JsonSerializer.Deserialize<NpmPackumentDto>(response.Bytes, NpmJsonOptions);
        }
        catch (JsonException)
        {
            return RegistryPackageMetadata.Error("Malformed npm packument JSON.");
        }

        if (doc is null)
        {
            return RegistryPackageMetadata.Error("Empty npm packument.");
        }

        if (doc.Versions is null && string.Equals(doc.Error, "Not found", StringComparison.OrdinalIgnoreCase))
        {
            return RegistryPackageMetadata.NotFound();
        }

        string? latestVersion = null;
        if (doc.DistTags is not null
            && doc.DistTags.TryGetValue("latest", out var latestTagEl)
            && latestTagEl.ValueKind == JsonValueKind.String
            && !string.IsNullOrWhiteSpace(latestTagEl.GetString()))
        {
            latestVersion = latestTagEl.GetString()!.Trim();
        }

        var versions = new Dictionary<string, RegistryVersionMetadata>(StringComparer.Ordinal);
        if (doc.Versions is not null)
        {
            foreach (var (version, fields) in doc.Versions)
            {
                string? deprecatedMsg = null;
                if (fields?.Deprecated is { ValueKind: JsonValueKind.String } depEl)
                {
                    var raw = depEl.GetString()?.Trim();
                    if (!string.IsNullOrEmpty(raw))
                    {
                        deprecatedMsg = Truncate(raw, 500);
                    }
                }

                string? license = null;
                if (fields?.License is { ValueKind: JsonValueKind.String } licEl)
                {
                    var rawLic = licEl.GetString()?.Trim();
                    if (!string.IsNullOrEmpty(rawLic) && rawLic.Length <= 200)
                    {
                        license = rawLic;
                    }
                }

                versions[version] = new RegistryVersionMetadata(
                    IsDeprecated: deprecatedMsg is not null,
                    DeprecationMessage: deprecatedMsg,
                    DeprecationReasons: null,
                    AlternativePackage: null,
                    IsUnlisted: false,
                    License: license);
            }
        }

        var timeVersions = new HashSet<string>(StringComparer.Ordinal);
        var hasUnpublishedFlag = false;
        DateTimeOffset? latestPublished = null;

        if (doc.Time is not null)
        {
            foreach (var (key, val) in doc.Time)
            {
                if (key is "created" or "modified")
                {
                    continue;
                }

                if (key == "unpublished")
                {
                    hasUnpublishedFlag = true;
                    continue;
                }

                timeVersions.Add(key);
            }

            if (latestVersion is not null
                && doc.Time.TryGetValue(latestVersion, out var latestTimeEl)
                && latestTimeEl.ValueKind == JsonValueKind.String)
            {
                latestPublished = ParseTimestamp(latestTimeEl.GetString());
            }
        }

        return new RegistryPackageMetadata(
            Status: PackageRegistryStatus.Ok,
            LatestVersion: Truncate(latestVersion, 128),
            LatestPublishedAt: latestPublished,
            Versions: versions,
            TimeVersions: timeVersions,
            HasUnpublishedFlag: hasUnpublishedFlag);
    }

    private async Task<FetchResult> GetBytesAsync(string url, long? maxBytes, CancellationToken ct)
    {
        var client = httpClientFactory.CreateClient(HttpClientName);

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                request.Headers.Accept.ParseAdd("application/json");

                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
                {
                    return FetchResult.FromNotFound();
                }

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    if (attempt == 0)
                    {
                        var delay = ParseRetryAfter(response);
                        await Task.Delay(delay, ct);
                        continue;
                    }

                    return FetchResult.FromRateLimited();
                }

                if (!response.IsSuccessStatusCode)
                {
                    return FetchResult.FromError($"HTTP {(int)response.StatusCode}");
                }

                if (maxBytes.HasValue && response.Content.Headers.ContentLength is { } cl && cl > maxBytes.Value)
                {
                    return FetchResult.FromError("packument too large");
                }

                await using var stream = await response.Content.ReadAsStreamAsync(ct);
                if (!maxBytes.HasValue)
                {
                    using var ms = new MemoryStream();
                    await stream.CopyToAsync(ms, ct);
                    return FetchResult.FromBytes(ms.ToArray());
                }

                using var bounded = new MemoryStream();
                var buffer = new byte[81920];
                long total = 0;
                while (true)
                {
                    var read = await stream.ReadAsync(buffer, ct);
                    if (read == 0)
                    {
                        break;
                    }

                    total += read;
                    if (total > maxBytes.Value)
                    {
                        return FetchResult.FromError("packument too large");
                    }

                    bounded.Write(buffer, 0, read);
                }

                return FetchResult.FromBytes(bounded.ToArray());
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (TaskCanceledException)
            {
                return FetchResult.FromError("Request timed out");
            }
            catch (HttpRequestException ex)
            {
                return FetchResult.FromError(ex.StatusCode is { } code ? $"HTTP {(int)code}" : "HTTP request failed");
            }
        }

        return FetchResult.FromRateLimited();
    }

    private static TimeSpan ParseRetryAfter(HttpResponseMessage response)
    {
        var header = response.Headers.RetryAfter;
        if (header?.Delta is { } delta)
        {
            return delta <= TimeSpan.Zero ? TimeSpan.Zero : (delta > MaxRetryAfter ? MaxRetryAfter : delta);
        }

        if (header?.Date is { } date)
        {
            var diff = date - DateTimeOffset.UtcNow;
            return diff <= TimeSpan.Zero ? TimeSpan.Zero : (diff > MaxRetryAfter ? MaxRetryAfter : diff);
        }

        return DefaultRetryAfter;
    }

    internal static string NormalizeNuGetVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var trimmed = raw.Trim();
        var plus = trimmed.IndexOf('+');
        if (plus >= 0)
        {
            trimmed = trimmed[..plus];
        }

        var dash = trimmed.IndexOf('-');
        var core = dash >= 0 ? trimmed[..dash] : trimmed;
        var suffix = dash >= 0 ? trimmed[dash..] : string.Empty;

        var parts = core.Split('.');
        if (parts.Length is >= 2 and <= 4 && parts.All(p => int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
        {
            var nums = parts.Select(p => int.Parse(p, CultureInfo.InvariantCulture)).ToList();
            while (nums.Count < 3)
            {
                nums.Add(0);
            }

            if (nums.Count == 4 && nums[3] == 0)
            {
                nums.RemoveAt(3);
            }

            core = string.Join('.', nums);
        }

        return (core + suffix).ToLowerInvariant();
    }

    private static IEnumerable<JsonElement> EnumerateArray(JsonElement obj, string property) =>
        obj.ValueKind == JsonValueKind.Object
        && obj.TryGetProperty(property, out var arr)
        && arr.ValueKind == JsonValueKind.Array
            ? arr.EnumerateArray()
            : [];

    private static string? ReadString(JsonElement obj, string property) =>
        obj.ValueKind == JsonValueKind.Object
        && obj.TryGetProperty(property, out var el)
        && el.ValueKind == JsonValueKind.String
            ? el.GetString()?.Trim()
            : null;

    private static DateTimeOffset? ParseTimestamp(string? raw) =>
        !string.IsNullOrWhiteSpace(raw)
        && DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? parsed
            : null;

    private static string EnsureTrailingSlash(string url) => url.EndsWith('/') ? url : url + "/";

    private static string? Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }

    private sealed record FetchResult(byte[]? Bytes, bool NotFound, bool RateLimited, string? Error)
    {
        public static FetchResult FromBytes(byte[] bytes) => new(bytes, false, false, null);
        public static FetchResult FromNotFound() => new(null, true, false, null);
        public static FetchResult FromRateLimited() => new(null, false, true, "HTTP 429 rate limited");
        public static FetchResult FromError(string error) => new(null, false, false, error);
    }

    private sealed class NpmPackumentDto
    {
        [JsonPropertyName("error")]
        public string? Error { get; set; }

        [JsonPropertyName("dist-tags")]
        public Dictionary<string, JsonElement>? DistTags { get; set; }

        [JsonPropertyName("versions")]
        public Dictionary<string, NpmVersionDto?>? Versions { get; set; }

        [JsonPropertyName("time")]
        public Dictionary<string, JsonElement>? Time { get; set; }
    }

    private sealed class NpmVersionDto
    {
        [JsonPropertyName("deprecated")]
        public JsonElement? Deprecated { get; set; }

        [JsonPropertyName("license")]
        public JsonElement? License { get; set; }
    }
}
