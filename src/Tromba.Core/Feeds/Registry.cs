using System.Text.Json;
using System.Text.RegularExpressions;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Feeds;

internal sealed partial class FeedClient
{
    private string? _flat;
    private string? _registration;

    [GeneratedRegex(@"^(?:@[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*/)?[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*\z")]
    private static partial Regex NpmName();

    [GeneratedRegex(@"^[a-zA-Z0-9_.-]+\z")]
    private static partial Regex NuGetName();

    [GeneratedRegex(@"^[0-9]+(?:\.[0-9]+){0,3}(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?(?:\+[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?\z")]
    private static partial Regex VersionPattern();

    internal static bool ValidVersion(string ecosystem, string version) =>
        version.Length <= 256 && VersionPattern().IsMatch(version) && SemVer.Parse(version).Valid
        && (ecosystem == Ecosystems.NuGet || version.Split('-', '+')[0].Count(c => c == '.') == 2);

    internal static bool Equal(string ecosystem, string a, string b) =>
        ecosystem == Ecosystems.NuGet ? SemVer.Compare(a.ToLowerInvariant(), b.ToLowerInvariant()) == 0 : a == b;

    private static JsonElement Field(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var value) ? value : default;

    private static string? Text(JsonElement obj, string name) =>
        Field(obj, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    // Resolve once before concurrent requests. Trust only the configured feed or its
    // GUID identity supplied by its authenticated service index.
    internal async Task InitializeAsync(CancellationToken ct)
    {
        if (_ecosystem != Ecosystems.NuGet) return;
        using var index = await ReadAsync(_root, ct);
        var resources = Field(index.RootElement, "resources");
        if (resources.ValueKind != JsonValueKind.Array) throw new FeedException("invalid-service-index");
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var view = _root.Contains('@', StringComparison.Ordinal);
        foreach (var res in resources.EnumerateArray())
        {
            if (Text(res, "@type") != (view ? "VssQualifiedFeedViewId" : "VssFeedId")
                || Text(res, "@id") is not { } urn) continue;
            // Azure Artifacts names a view as com.visualstudio.feeds.feedview:<feed>@<view>.
            var prefix = urn.StartsWith("urn:uuid:", StringComparison.Ordinal) ? "urn:uuid:"
                : view && urn.StartsWith("com.visualstudio.feeds.feedview:", StringComparison.Ordinal) ? "com.visualstudio.feeds.feedview:" : null;
            if (prefix is null) continue;
            var value = urn[prefix.Length..].Replace("%40", "@", StringComparison.Ordinal);
            var tokens = value.Split('@');
            if (tokens.Length is 1 or 2 && tokens.All(t => Guid.TryParseExact(t, "D", out _))) ids.Add(value);
        }

        foreach (var res in resources.EnumerateArray())
        {
            var type = Text(res, "@type");
            if (type is not ("PackageBaseAddress/3.0.0" or "RegistrationsBaseUrl/3.6.0" or "RegistrationsBaseUrl/3.0.0-beta")) continue;
            var url = Text(res, "@id")?.Replace("%40", "@", StringComparison.Ordinal).TrimEnd('/') + "/";
            var split = url.IndexOf("nuget/v3/", StringComparison.Ordinal);
            if (split < 0 || !TrustedRoot().IsMatch(url[..split])) continue;
            var parts = url.Split('/');
            var expected = _root.Split('/');
            if (parts.Length != expected.Length + 1 || parts[3] != expected[3] || parts.Any(x => x is "." or "..")) continue;
            if (url[..split] != _root[..^"nuget/v3/index.json".Length]
                && !(ids.Contains(parts[^5])
                    && (parts.Length == 10 || parts[4] == expected[4] || Guid.TryParseExact(parts[4], "D", out _)))) continue;
            if (type == "PackageBaseAddress/3.0.0" && parts[^2] == "flat2") _flat = url;
            else if (type.StartsWith("Registrations", StringComparison.Ordinal) && parts[^2] is "registrations" or "registrations2" or "registrations2-semver2")
                _registration = url;
        }
        if (_flat is null) throw new FeedException("untrusted-or-missing-resource");
    }

    internal async Task<bool> IsListedAsync(string name, string version, CancellationToken ct)
    {
        if (_ecosystem == Ecosystems.Npm) return true;
        if (_registration is null) return false;
        using var doc = await ReadAsync(_registration + name.ToLowerInvariant() + "/" + version.ToLowerInvariant() + ".json", ct);
        return Field(doc.RootElement, "listed").ValueKind == JsonValueKind.True;
    }

    internal async Task<string[]> VersionsAsync(string name, CancellationToken ct)
    {
        bool nuget = _ecosystem == Ecosystems.NuGet;
        if (name.Length > 256 || name is "." or ".." || !(nuget ? NuGetName() : NpmName()).IsMatch(name))
            throw new FeedException("invalid-package-name");
        var url = nuget ? (_flat ?? throw new FeedException("missing-index")) + name.ToLowerInvariant() + "/index.json"
            : _root + name.Replace("/", "%2F", StringComparison.Ordinal);
        JsonDocument doc;
        try { doc = await ReadAsync(url, ct); }
        // The service index already authenticated this identity, and Azure Artifacts has no per-package
        // permissions, so a flat container 404 means the feed has no version of this package.
        catch (FeedException ex) when (nuget && ex.Message == "unconfirmed-absence") { return []; }
        using var _ = doc;
        var root = doc.RootElement;
        var versions = Field(root, "versions");
        var result = new List<string>();
        if (nuget && versions.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in versions.EnumerateArray())
            {
                if (v.ValueKind != JsonValueKind.String) throw new FeedException("invalid-metadata");
                result.Add(v.GetString()!);
            }
        }
        else if (!nuget && Text(root, "name") == name && versions.ValueKind == JsonValueKind.Object)
        {
            foreach (var v in versions.EnumerateObject())
            {
                if (Text(v.Value, "version") != v.Name || Text(v.Value, "name") != name) throw new FeedException("invalid-metadata");
                result.Add(v.Name);
            }
        }
        if (result.Count == 0 || result.Any(v => !ValidVersion(_ecosystem, v))) throw new FeedException("invalid-metadata");
        return [.. result];
    }
}
