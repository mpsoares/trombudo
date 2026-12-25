using System.Xml;
using System.Xml.Linq;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

public static class LicenseTiers
{
    public const string Permissive = "permissive";
    public const string WeakCopyleft = "weak-copyleft";
    public const string StrongCopyleft = "strong-copyleft";
    public const string Proprietary = "proprietary";
    public const string Unknown = "unknown";

    public static bool IsKnownSpdxId(string id) => !string.IsNullOrWhiteSpace(id) && Builtin.ContainsKey(id.Trim().ToUpperInvariant());

    private static readonly Dictionary<string, string> Builtin = new(StringComparer.Ordinal)
    {
        ["MIT"] = Permissive, ["MIT-0"] = Permissive, ["MIT-MODERN-VARIANT"] = Permissive, ["ISC"] = Permissive,
        ["BSD-1-CLAUSE"] = Permissive, ["BSD-2-CLAUSE"] = Permissive, ["BSD-2-CLAUSE-PATENT"] = Permissive,
        ["BSD-3-CLAUSE"] = Permissive, ["BSD-3-CLAUSE-CLEAR"] = Permissive, ["BSD-4-CLAUSE"] = Permissive, ["BSD-4-CLAUSE-UC"] = Permissive,
        ["0BSD"] = Permissive, ["APACHE-2.0"] = Permissive, ["APACHE-1.1"] = Permissive, ["UNLICENSE"] = Permissive,
        ["CC0-1.0"] = Permissive, ["CC-BY-3.0"] = Permissive, ["CC-BY-4.0"] = Permissive,
        ["ZLIB"] = Permissive, ["ZLIB-ACKNOWLEDGEMENT"] = Permissive, ["BSL-1.0"] = Permissive, ["WTFPL"] = Permissive,
        ["BLUEOAK-1.0.0"] = Permissive, ["PYTHON-2.0"] = Permissive, ["PSF-2.0"] = Permissive,
        ["ARTISTIC-1.0"] = Permissive, ["ARTISTIC-2.0"] = Permissive, ["MS-PL"] = Permissive,
        ["AFL-2.1"] = Permissive, ["AFL-3.0"] = Permissive, ["NCSA"] = Permissive, ["POSTGRESQL"] = Permissive,
        ["JSON"] = Permissive, ["FTL"] = Permissive, ["LIBPNG"] = Permissive, ["OFL-1.1"] = Permissive,
        ["UPL-1.0"] = Permissive, ["W3C"] = Permissive, ["X11"] = Permissive, ["ZPL-2.0"] = Permissive, ["ZPL-2.1"] = Permissive,
        ["HPND"] = Permissive, ["SGI-B-2.0"] = Permissive, ["UNICODE-DFS-2016"] = Permissive, ["UNICODE-3.0"] = Permissive,
        ["ICU"] = Permissive, ["BZIP2-1.0.6"] = Permissive, ["CURL"] = Permissive, ["LIBTIFF"] = Permissive,

        ["LGPL-2.0"] = WeakCopyleft, ["LGPL-2.0-ONLY"] = WeakCopyleft, ["LGPL-2.0-OR-LATER"] = WeakCopyleft, ["LGPL-2.1"] = WeakCopyleft,
        ["LGPL-2.1-ONLY"] = WeakCopyleft, ["LGPL-2.1-OR-LATER"] = WeakCopyleft, ["LGPL-3.0"] = WeakCopyleft, ["LGPL-3.0-ONLY"] = WeakCopyleft,
        ["LGPL-3.0-OR-LATER"] = WeakCopyleft, ["MPL-1.1"] = WeakCopyleft, ["MPL-2.0"] = WeakCopyleft, ["EPL-1.0"] = WeakCopyleft, ["EPL-2.0"] = WeakCopyleft,
        ["CDDL-1.0"] = WeakCopyleft, ["CDDL-1.1"] = WeakCopyleft, ["CPL-1.0"] = WeakCopyleft, ["MS-RL"] = WeakCopyleft,
        ["CC-BY-SA-3.0"] = WeakCopyleft, ["CC-BY-SA-4.0"] = WeakCopyleft, ["IPL-1.0"] = WeakCopyleft, ["OFL-1.0"] = WeakCopyleft,

        ["GPL-2.0"] = StrongCopyleft, ["GPL-2.0-ONLY"] = StrongCopyleft, ["GPL-2.0-OR-LATER"] = StrongCopyleft, ["GPL-3.0"] = StrongCopyleft,
        ["GPL-3.0-ONLY"] = StrongCopyleft, ["GPL-3.0-OR-LATER"] = StrongCopyleft, ["AGPL-3.0"] = StrongCopyleft, ["AGPL-3.0-ONLY"] = StrongCopyleft,
        ["AGPL-3.0-OR-LATER"] = StrongCopyleft, ["SSPL-1.0"] = StrongCopyleft, ["EUPL-1.1"] = StrongCopyleft, ["EUPL-1.2"] = StrongCopyleft,
        ["OSL-3.0"] = StrongCopyleft, ["CPAL-1.0"] = StrongCopyleft, ["SLEEPYCAT"] = StrongCopyleft,
    };

    public static bool IsValid(string t) => t is Permissive or WeakCopyleft or StrongCopyleft or Proprietary or Unknown;

    /// <summary>Parses a comma-separated tier list (case-insensitive, empty items skipped); at least one tier is required.</summary>
    public static List<string> ParseList(string raw, string what, Func<string, Exception> error)
    {
        var outList = new List<string>();
        foreach (var part in raw.Split(','))
        {
            var v = part.Trim().ToLowerInvariant();
            if (v.Length == 0)
            {
                continue;
            }

            if (!IsValid(v))
            {
                throw error($"invalid {what} tier \"{v}\"; expected comma-separated list of: permissive, weak-copyleft, strong-copyleft, proprietary, unknown");
            }

            if (!outList.Contains(v, StringComparer.Ordinal))
            {
                outList.Add(v);
            }
        }

        return outList.Count > 0 ? outList : throw error($"{what} requires at least one tier (permissive, weak-copyleft, strong-copyleft, proprietary, unknown)");
    }

    /// <summary>Lower = more permissive (OR picks the minimum).</summary>
    private static int PermissiveRank(string t) => t switch { Permissive => 1, WeakCopyleft => 2, StrongCopyleft => 3, Proprietary => 4, _ => 5 };

    /// <summary>Higher = more restrictive (AND picks the maximum; unknown ranks below strong copyleft).</summary>
    public static int RestrictiveRank(string t) => t switch { Permissive => 1, WeakCopyleft => 2, StrongCopyleft => 5, Proprietary => 4, _ => 3 };

    /// <summary>
    /// SPDX expression → tier. OR takes the most permissive branch, AND the most restrictive, WITH classifies the base
    /// license; parentheses nest. Overrides (upper-cased SPDX id → tier) win over the built-in table.
    /// </summary>
    public static string Classify(string? expression, IReadOnlyDictionary<string, string>? overrides = null)
    {
        var clean = (expression ?? "").Trim();
        if (clean.Length == 0 || clean.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) || clean.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase)
            || clean.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase))
        {
            return Unknown;
        }

        return Eval(clean, overrides ?? new Dictionary<string, string>(), 0);
    }

    private static string Eval(string s, IReadOnlyDictionary<string, string> overrides, int depth)
    {
        if (depth > 64)
        {
            return Unknown;
        }

        s = StripOuterParens(s.Trim());
        if (s.Length == 0)
        {
            return Unknown;
        }

        if (SplitTopLevel(s, "OR") is { Count: > 1 } ors)
        {
            return ors.Select(p => Eval(p, overrides, depth + 1)).MinBy(PermissiveRank)!;
        }

        if (SplitTopLevel(s, "AND") is { Count: > 1 } ands)
        {
            return ands.Select(p => Eval(p, overrides, depth + 1)).MaxBy(RestrictiveRank)!;
        }

        var upper = s.ToUpperInvariant();
        var with = upper.IndexOf(" WITH ", StringComparison.Ordinal);
        if (with > 0)
        {
            upper = upper[..with].Trim();
        }

        if (overrides.TryGetValue(upper, out var o) && IsValid(o))
        {
            return o;
        }

        if (Builtin.TryGetValue(upper, out var b))
        {
            return b;
        }

        var canon = LicensePolicy.Canon(upper);
        return overrides.TryGetValue(canon, out o) && IsValid(o) ? o : Builtin.GetValueOrDefault(canon, Unknown);
    }

    public static bool IsUnknownMarker(string clean) =>
        clean.Length == 0 || clean.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) || clean.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase)
        || clean.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase);

    internal static string StripOuterParens(string s)
    {
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')')
        {
            var depth = 0;
            for (var i = 0; i < s.Length; i++)
            {
                depth += s[i] == '(' ? 1 : s[i] == ')' ? -1 : 0;
                if (depth == 0 && i < s.Length - 1)
                {
                    return s;
                }
            }

            s = s[1..^1].Trim();
        }

        return s;
    }

    internal static List<string> SplitTopLevel(string s, string op)
    {
        var parts = new List<string>();
        var needle = " " + op + " ";
        var depth = 0;
        var start = 0;
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '(') depth++;
            else if (s[i] == ')' && depth > 0) depth--;
            if (depth == 0 && string.Compare(s, i, needle, 0, needle.Length, StringComparison.OrdinalIgnoreCase) == 0)
            {
                parts.Add(s[start..i].Trim());
                start = i + needle.Length;
                i = start - 1;
            }
        }

        parts.Add(s[start..].Trim());
        return parts;
    }

    /// <summary>Map a legacy nuspec &lt;licenseUrl&gt; to an SPDX id when it is a well-known license endpoint.</summary>
    public static string? MapLicenseUrl(string? raw)
    {
        // The legacy ASP.NET Core nuspec points at this exact, versioned publisher notice.
        if (raw?.Trim() == "https://raw.githubusercontent.com/aspnet/AspNetCore/2.0.0/LICENSE.txt") return "Apache-2.0";
        var u = (raw ?? "").Trim().ToLowerInvariant();
        if (u.Length == 0)
        {
            return null;
        }

        var cut = u.IndexOfAny(['?', '#']);
        if (cut >= 0)
        {
            u = u[..cut];
        }

        u = u.TrimEnd('/');
        var nugetIdx = u.IndexOf("licenses.nuget.org/", StringComparison.Ordinal);
        if (nugetIdx >= 0)
        {
            var expr = raw!.Trim()[(nugetIdx + "licenses.nuget.org/".Length)..];
            var end = expr.IndexOfAny(['?', '#', '/']);
            expr = Uri.UnescapeDataString(end >= 0 ? expr[..end] : expr).Trim();
            return expr.Length > 0 ? expr : null;
        }

        var spdxIdx = u.IndexOf("spdx.org/licenses/", StringComparison.Ordinal);
        if (spdxIdx >= 0)
        {
            var id = raw!.Trim()[(spdxIdx + "spdx.org/licenses/".Length)..];
            var end = id.IndexOfAny(['?', '#', '/']);
            id = Uri.UnescapeDataString(end >= 0 ? id[..end] : id).Trim();
            if (id.EndsWith(".html", StringComparison.OrdinalIgnoreCase)) id = id[..^5];
            else if (id.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) id = id[..^5];
            return id.Length > 0 ? id : null;
        }

        var rawLower = (raw ?? "").Trim().ToLowerInvariant();
        if (rawLower.Contains("go.microsoft.com/fwlink/?linkid=329770", StringComparison.Ordinal)
            || rawLower.Contains("go.microsoft.com/fwlink/?linkid=529443", StringComparison.Ordinal)
            || u.Contains("dotnet.microsoft.com/dotnet_library_license", StringComparison.Ordinal)
            || u.Contains("microsoft.com/web/webpi/eula/net_library_eula", StringComparison.Ordinal))
        {
            return "MS-NET-LIBRARY";
        }

        return u switch
        {
            _ when u.Contains("opensource.org/licenses/mit", StringComparison.Ordinal) || u.EndsWith("/mit-license.php", StringComparison.Ordinal) => "MIT",
            _ when u.Contains("opensource.org/licenses/isc", StringComparison.Ordinal) => "ISC",
            _ when u.Contains("apache.org/licenses/license-2.0", StringComparison.Ordinal) || u.Contains("opensource.org/licenses/apache-2.0", StringComparison.Ordinal) => "Apache-2.0",
            _ when u.Contains("opensource.org/licenses/bsd-3-clause", StringComparison.Ordinal) => "BSD-3-Clause",
            _ when u.Contains("opensource.org/licenses/bsd-2-clause", StringComparison.Ordinal) => "BSD-2-Clause",
            _ when u.Contains("mozilla.org/en-us/mpl/2.0", StringComparison.Ordinal) || u.Contains("mozilla.org/mpl/2.0", StringComparison.Ordinal) => "MPL-2.0",
            _ when u.Contains("unlicense.org", StringComparison.Ordinal) => "Unlicense",
            _ when u.Contains("creativecommons.org/publicdomain/zero/1.0", StringComparison.Ordinal) => "CC0-1.0",
            _ when u.Contains("wtfpl.net", StringComparison.Ordinal) => "WTFPL",
            _ when u.Contains("gnu.org/licenses/lgpl-3.0", StringComparison.Ordinal) => "LGPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/lgpl-2.1", StringComparison.Ordinal) => "LGPL-2.1-only",
            _ when u.Contains("gnu.org/licenses/agpl-3.0", StringComparison.Ordinal) => "AGPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/gpl-3.0", StringComparison.Ordinal) => "GPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/gpl-2.0", StringComparison.Ordinal) => "GPL-2.0-only",
            _ => null,
        };
    }

    /// <summary>License from the first readable local .nuspec candidate (zero network). Null when none is available.</summary>
    public static string? ReadNuspecLicense(IReadOnlyList<string> candidates)
    {
        foreach (var path in candidates)
        {
            XDocument doc;
            try
            {
                if (!File.Exists(path))
                {
                    continue;
                }

                using var stream = File.OpenRead(path);
                using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
                doc = XDocument.Load(reader);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
            {
                continue;
            }

            var meta = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "metadata");
            var lic = meta?.Elements().FirstOrDefault(e => e.Name.LocalName == "license");
            if (lic is not null)
            {
                var val = lic.Value.Trim();
                if (string.Equals((string?)lic.Attribute("type"), "file", StringComparison.OrdinalIgnoreCase))
                {
                    return val.Length > 0 ? "SEE LICENSE IN " + val : "SEE LICENSE FILE";
                }

                if (val.Length > 0)
                {
                    return val;
                }
            }

            return MapLicenseUrl(meta?.Elements().FirstOrDefault(e => e.Name.LocalName == "licenseUrl")?.Value);
        }

        return null;
    }
}

public static class LicenseInventory
{
    internal static (string, string, string) Identity(string ecosystem, string name, string version) =>
        (ecosystem, Ecosystems.IsCaseInsensitive(ecosystem) ? name.ToUpperInvariant() : name, version);

    internal static Dictionary<string, string> TierOverrides(LicenseConfig? cfg) =>
        (cfg?.Tiers ?? []).ToDictionary(t => t.Key.Trim().ToUpperInvariant(), t => t.Value.Trim().ToLowerInvariant(), StringComparer.Ordinal);

    /// <summary>
    /// Annotates occurrences with License/LicenseTier (in place) and builds the deduplicated inventory plus license policy
    /// violations (<see cref="LicensePolicy"/>). Packages with an active <c>licenses.allow</c> exception never violate; expired
    /// exceptions are reported and exempt nothing; dev-only packages are skipped when <paramref name="ignoreDev"/>.
    /// </summary>
    public static LicenseSummary Build(IReadOnlyList<PackageOccurrence> occurrences, IReadOnlyCollection<string> failOnTiers, bool ignoreDev, LicenseConfig? cfg,
        IReadOnlyCollection<string>? denyLicenses = null, IReadOnlyCollection<string>? allowLicenses = null, DateTimeOffset? now = null,
        IReadOnlyDictionary<string, Health.PackageMetadata>? registryMeta = null, bool captureLocations = false)
    {
        var overrides = TierOverrides(cfg);
        var policy = new LicensePolicy(failOnTiers, denyLicenses ?? cfg?.DenyLicenses ?? [], allowLicenses ?? cfg?.AllowLicenses ?? [], overrides);
        var instant = now ?? DateTimeOffset.UtcNow;
        var (allow, expired) = SplitExpired(cfg?.Allow ?? [], instant);
        var curator = new LicenseCurationEngine(cfg?.Overrides ?? [], instant);
        var detailsCache = new Dictionary<string, PackageLicenseDetails?>(StringComparer.Ordinal);
        var agg = new Dictionary<(string, string, string), (LicenseInventoryItemBuilder B, HashSet<string> Projects)>();
        var order = new List<(string, string, string)>();

        foreach (var o in occurrences)
        {
            var details = new PackageLicenseDetails();
            PackageLicenseDetails? conflictingLocal = null;
            if (!string.IsNullOrWhiteSpace(o.RawLicense))
            {
                details.License = o.RawLicense.Trim();
                details.LicenseSource = "lockfile";
            }

            if (o.NuspecCandidates is { Count: > 0 } nuspecs)
            {
                var key = $"nuget|{o.Name.ToLowerInvariant()}|{o.ResolvedVersion.ToLowerInvariant()}|{string.Join(';', nuspecs)}";
                if (!detailsCache.TryGetValue(key, out var nuDetails))
                {
                    detailsCache[key] = nuDetails = LocalPackageMetadataReader.ReadNuspec(nuspecs);
                }

                details.MergeFrom(nuDetails);
            }

            if (o.PackageDirCandidates is { Count: > 0 } dirs)
            {
                var key = $"npm|{o.Name}|{o.ResolvedVersion}|{string.Join(';', dirs)}";
                if (!detailsCache.TryGetValue(key, out var npmDetails))
                {
                    detailsCache[key] = npmDetails = LocalPackageMetadataReader.ReadNpmPackageDir(dirs, o.ResolvedVersion);
                }

                // Keep bundled texts under their own declaration when the lockfile disagrees.
                if (npmDetails?.License is { } local && !LicenseTiers.IsUnknownMarker(local)
                    && details.License is { } locked && !LicenseTiers.IsUnknownMarker(locked)
                    && !locked.Equals(local, StringComparison.OrdinalIgnoreCase))
                    conflictingLocal = npmDetails;
                else
                    details.MergeFrom(npmDetails);
            }

            if (registryMeta is not null
                && registryMeta.TryGetValue(Health.RegistryMetadataClient.Key(o.Ecosystem, o.Name), out var pm)
                && pm.Found)
            {
                var vkey = o.Ecosystem == Ecosystems.NuGet ? Versioning.NuGetVersion.Normalize(o.ResolvedVersion).ToLowerInvariant() : o.ResolvedVersion;
                if (pm.Versions.TryGetValue(vkey, out var vm))
                {
                    var regLic = !string.IsNullOrWhiteSpace(vm.License) ? vm.License.Trim() : LicenseTiers.MapLicenseUrl(vm.LicenseUrl);
                    details.MergeFrom(new PackageLicenseDetails
                    {
                        License = regLic,
                        LicenseSource = regLic is not null ? "registry" : null,
                        Authors = vm.Authors,
                        ProjectUrl = LocalPackageMetadataReader.SafeHttpUrl(vm.ProjectUrl),
                        RepositoryUrl = LocalPackageMetadataReader.NormalizeRepoUrl(vm.RepositoryUrl),
                        LicenseUrl = LocalPackageMetadataReader.SafeHttpUrl(vm.LicenseUrl),
                    });
                }
            }

            var k = Identity(o.Ecosystem, o.Name, o.ResolvedVersion);
            if (!agg.TryGetValue(k, out var a))
            {
                var rule = MatchAllow(o.Ecosystem, o.Name, o.ResolvedVersion, allow);
                a = (new LicenseInventoryItemBuilder(o.Ecosystem, o.Name, o.ResolvedVersion, o.DependencyContext, rule), new HashSet<string>(StringComparer.Ordinal));
                agg[k] = a;
                order.Add(k);
            }

            var b = a.B;
            b.Record(details);
            if (conflictingLocal is not null) b.Record(conflictingLocal);
            o.License = details.License is { } declaration && !LicenseTiers.IsUnknownMarker(declaration) ? declaration : null;
            b.Occurrences.Add(o);

            if (o.DependencyContext == DependencyRelationships.Direct) b.Relationship = DependencyRelationships.Direct;
            if (o.IsDev is { } dev)
            {
                b.HasDev = true;
                b.AllDev &= dev;
            }
            else
            {
                b.AllDev = false;
            }

            if (o.IsOptional is { } opt)
            {
                b.HasOptional = true;
                b.AllOptional &= opt;
            }
            else
            {
                b.AllOptional = false;
            }

            var test = o.IsTestProject || TestProjectDetector.IsTestPath(o.ProjectPath);
            b.AllTest &= test;
            if (captureLocations) (b.Locations ??= []).Add(new(o.ProjectPath, o.DependencyContext, o.IsDev, test));

            if (o.ProjectPath.Length > 0) a.Projects.Add(o.ProjectPath);
        }

        var items = order.Select(k => agg[k]).Select(a => a.B.Build(a.Projects.Order(StringComparer.Ordinal).ToList(), curator, overrides, policy))
            .OrderByDescending(i => LicenseTiers.RestrictiveRank(i.Tier)).ThenBy(i => i.Ecosystem, StringComparer.Ordinal)
            .ThenBy(i => i.Name, StringComparer.Ordinal).ThenBy(i => i.ResolvedVersion, StringComparer.Ordinal).ToList();

        var summary = new LicenseSummary { CurationDiagnostics = curator.Diagnostics(), Packages = items, TotalPackages = items.Count, ExpiredExceptions = expired.Count > 0 ? expired : null };
        var violations = new List<LicenseViolation>();
        foreach (var i in items)
        {
            switch (i.Tier)
            {
                case LicenseTiers.Permissive: summary.ByTier.Permissive++; break;
                case LicenseTiers.WeakCopyleft: summary.ByTier.WeakCopyleft++; break;
                case LicenseTiers.StrongCopyleft: summary.ByTier.StrongCopyleft++; break;
                case LicenseTiers.Proprietary: summary.ByTier.Proprietary++; break;
                default: summary.ByTier.Unknown++; break;
            }

            if (!policy.IsActive || i.Allowed || (ignoreDev && i.IsDev == true))
            {
                i.PolicyExcluded = policy.IsActive && !i.Allowed;
                continue;
            }

            if (policy.Evaluate(i.License) is { Violates: true } v)
            {
                violations.Add(new LicenseViolation
                {
                    Ecosystem = i.Ecosystem, Package = i.Name, ResolvedVersion = i.ResolvedVersion, License = i.License, Tier = i.Tier, Projects = i.Projects,
                    Rule = v.Rule!, MatchedLicense = v.Matched, Reason = v.Reason!,
                });
            }
        }

        summary.PolicyViolations = violations.Count > 0 ? violations : null;
        return summary;
    }

    /// <summary>Rules whose <c>expires</c> day (UTC) has passed are dropped and reported, mirroring suppressions.</summary>
    private static (List<LicenseAllowRule> Active, List<ExpiredLicenseException> Expired) SplitExpired(IReadOnlyList<LicenseAllowRule> rules, DateTimeOffset now)
    {
        var today = now.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        var active = new List<LicenseAllowRule>();
        var expired = new List<ExpiredLicenseException>();
        foreach (var r in rules)
        {
            var exp = r.Expires?.Trim() ?? "";
            if (exp.Length > 0 && string.CompareOrdinal(today, exp) > 0)
            {
                var pkg = r.Package.Trim();
                expired.Add(new ExpiredLicenseException
                {
                    Package = pkg,
                    Reason = string.IsNullOrWhiteSpace(r.Reason) ? null : r.Reason.Trim(),
                    Author = string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim(),
                    Expires = exp,
                    Message = $"license exception for {pkg} expired on {exp} and no longer exempts it from the license policy",
                });
                continue;
            }

            active.Add(r);
        }

        return (active, expired.OrderBy(e => e.Expires, StringComparer.Ordinal).ThenBy(e => e.Package, StringComparer.Ordinal).ToList());
    }

    private static LicenseAllowRule? MatchAllow(string eco, string name, string version, IEnumerable<LicenseAllowRule> rules)
    {
        foreach (var r in rules)
        {
            var pat = r.Package.Trim();
            if (pat.Length == 0 || (r.Version is not null && !r.Version.Equals(version.Trim(), StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var colon = pat.IndexOf(':', StringComparison.Ordinal);
            var match = colon > 0
                ? string.Equals(eco, pat[..colon].Trim(), StringComparison.OrdinalIgnoreCase) && string.Equals(name, pat[(colon + 1)..].Trim(), StringComparison.OrdinalIgnoreCase)
                : string.Equals(name, pat, StringComparison.OrdinalIgnoreCase);
            if (match)
            {
                return r;
            }
        }

        return null;
    }

    private sealed class LicenseInventoryItemBuilder(string eco, string name, string version, string relationship, LicenseAllowRule? rule)
    {
        public List<PackageOccurrence> Occurrences { get; } = [];
        private readonly Dictionary<string, PackageLicenseDetails> _declarations = new(StringComparer.OrdinalIgnoreCase);
        private readonly PackageLicenseDetails _unresolved = new();
        public string Relationship { get; set; } = relationship;
        public bool HasDev { get; set; }
        public bool AllDev { get; set; } = true;
        public bool HasOptional { get; set; }
        public bool AllOptional { get; set; } = true;
        public List<LicenseLocation>? Locations { get; set; }
        public bool AllTest { get; set; } = true;
        public void Record(PackageLicenseDetails details)
        {
            if (details.License is not { } id || LicenseTiers.IsUnknownMarker(id))
            {
                _unresolved.MergeFrom(details);
                return;
            }

            // Do not mix license files, attribution or URLs across conflicting declarations.
            if (!_declarations.TryGetValue(id, out var evidence))
                _declarations[id] = evidence = new PackageLicenseDetails();
            evidence.MergeFrom(details);
        }

        public LicenseInventoryItem Build(List<string> projects, LicenseCurationEngine curator, IReadOnlyDictionary<string, string> tiers, LicensePolicy policy)
        {
            var details = _unresolved;
            List<LicenseEvidence>? additional = null;
            if (_declarations.Count == 1)
            {
                details = _declarations.Values.First();
                details.MergeFrom(_unresolved);
            }
            else if (_declarations.Count > 1)
            {
                // A permissive declaration in one project must never hide a violation in another.
                var selected = _declarations.Keys.OrderByDescending(id => policy.Evaluate(id).Violates)
                    .ThenByDescending(id => LicenseTiers.RestrictiveRank(LicenseTiers.Classify(id, tiers)))
                    .ThenBy(id => id, StringComparer.Ordinal).First();
                details = _declarations[selected];
                curator.ReportDisagreement(eco, name, version, _declarations.Keys, selected);
                additional = _declarations.Where(pair => pair.Key != selected).OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .Select(pair => new LicenseEvidence(pair.Key, pair.Value.LicenseText, pair.Value.NoticeText)).ToList();
                if (_unresolved.LicenseText is not null || _unresolved.NoticeText is not null)
                    additional.Add(new(_unresolved.License ?? "UNKNOWN", _unresolved.LicenseText, _unresolved.NoticeText));
            }
            var detected = string.IsNullOrWhiteSpace(details.License) ? "UNKNOWN" : details.License.Trim();
            var decision = curator.Resolve(eco, name, version, detected, details.LicenseSource);
            var applied = decision?.Status == "curated";
            var effective = applied ? decision!.Replacement! : detected;
            var tier = LicenseTiers.Classify(effective, tiers);
            foreach (var occurrence in Occurrences)
            {
                occurrence.License ??= effective;
                occurrence.LicenseTier = occurrence.License == effective ? tier : LicenseTiers.Classify(occurrence.License, tiers);
            }
            var obligations = LicenseObligations.For(effective, tier, tiers);
            return new()
            {
                Ecosystem = eco,
                Name = name,
                ResolvedVersion = version,
                License = effective,
                Tier = tier,
                Curation = decision,
                Relationship = Relationship,
                IsDev = HasDev ? AllDev : null,
                IsOptional = HasOptional ? AllOptional : null,
                Locations = Locations?.Distinct().ToList() ?? [],
                IsTestOnly = projects.Count > 0 && AllTest,
                Projects = projects.Count > 0 ? projects : null,
                Authors = details.Authors,
                Copyright = details.Copyright,
                ProjectUrl = details.ProjectUrl,
                RepositoryUrl = details.RepositoryUrl,
                LicenseUrl = details.LicenseUrl,
                LicenseSource = applied ? "config" : details.LicenseSource,
                AdditionalEvidence = additional ?? [],
                Obligations = obligations.Count > 0 ? obligations : null,
                Allowed = rule is not null,
                AllowReason = string.IsNullOrWhiteSpace(rule?.Reason) ? null : rule.Reason.Trim(),
                AllowAuthor = string.IsNullOrWhiteSpace(rule?.Author) ? null : rule.Author.Trim(),
                AllowExpires = string.IsNullOrWhiteSpace(rule?.Expires) ? null : rule.Expires.Trim(),
                LicenseText = details.LicenseText,
                NoticeText = details.NoticeText,
            };
        }
    }
}

/// <summary>Outcome of evaluating one license expression against the policy.</summary>
public sealed record LicenseVerdict(bool Violates, string? Rule = null, string? Matched = null, string? Reason = null)
{
    public static readonly LicenseVerdict Pass = new(false);
}

/// <summary>
/// License gate. Each SPDX leaf is judged in order: <c>deny_licenses</c> (exact "id WITH exception", then base id) violates,
/// <c>allow_licenses</c> passes, otherwise the leaf's tier violates when listed in <c>fail_on</c>. <c>OR</c> complies when any
/// branch complies (the licensee may choose), <c>AND</c> only when every branch does. Ids compare case-insensitively after
/// canonicalisation (<c>X+</c> = <c>X-or-later</c>; deprecated bare GPL/LGPL/AGPL = <c>-only</c>).
/// </summary>
public sealed class LicensePolicy
{
    public const string RuleDenyLicense = "deny-license";
    /// <summary>The portal denies the package itself, whatever its license.</summary>
    public const string RuleDenyPackage = "deny-package";
    public const string RuleFailOnTier = "fail-on-tier";

    private readonly HashSet<string> _failTiers;
    private readonly HashSet<string> _deny;
    private readonly HashSet<string> _allow;
    private readonly IReadOnlyDictionary<string, string> _overrides;

    public LicensePolicy(IEnumerable<string> failOnTiers, IEnumerable<string> denyLicenses, IEnumerable<string> allowLicenses, IReadOnlyDictionary<string, string>? overrides = null)
    {
        _failTiers = failOnTiers.Select(t => t.Trim().ToLowerInvariant()).Where(LicenseTiers.IsValid).ToHashSet(StringComparer.Ordinal);
        // A fail-on list covering all original tiers implements an explicit allow-list.
        if (_failTiers.IsSupersetOf([LicenseTiers.Permissive, LicenseTiers.WeakCopyleft, LicenseTiers.StrongCopyleft, LicenseTiers.Unknown]))
            _failTiers.Add(LicenseTiers.Proprietary);
        _deny = denyLicenses.Where(d => !string.IsNullOrWhiteSpace(d)).Select(Canon).ToHashSet(StringComparer.Ordinal);
        _allow = allowLicenses.Where(d => !string.IsNullOrWhiteSpace(d)).Select(Canon).ToHashSet(StringComparer.Ordinal);
        _overrides = overrides ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    /// <summary>A policy gates only with a tier list or a deny list; an allow list alone never fails a scan.</summary>
    public bool IsActive => _failTiers.Count > 0 || _deny.Count > 0;

    public LicenseVerdict Evaluate(string? license)
    {
        var clean = (license ?? "").Trim();
        if (LicenseTiers.IsUnknownMarker(clean))
        {
            return _failTiers.Contains(LicenseTiers.Unknown)
                ? new LicenseVerdict(true, RuleFailOnTier, clean.Length == 0 ? "UNKNOWN" : clean, "license is unknown and tier unknown is in fail_on")
                : LicenseVerdict.Pass;
        }

        return Eval(clean, 0);
    }

    private LicenseVerdict Eval(string s, int depth)
    {
        if (depth > 64)
        {
            return Leaf("UNKNOWN");
        }

        s = LicenseTiers.StripOuterParens(s.Trim());
        if (LicenseTiers.SplitTopLevel(s, "OR") is { Count: > 1 } ors)
        {
            LicenseVerdict? first = null;
            foreach (var part in ors)
            {
                var v = Eval(part, depth + 1);
                if (!v.Violates)
                {
                    return LicenseVerdict.Pass;
                }

                first ??= v;
            }

            return first! with { Reason = $"no compliant branch in \"{s}\": {first!.Reason}" };
        }

        if (LicenseTiers.SplitTopLevel(s, "AND") is { Count: > 1 } ands)
        {
            foreach (var part in ands)
            {
                if (Eval(part, depth + 1) is { Violates: true } v)
                {
                    return v;
                }
            }

            return LicenseVerdict.Pass;
        }

        return Leaf(s);
    }

    private LicenseVerdict Leaf(string leaf)
    {
        var full = Canon(leaf);
        var with = full.IndexOf(" WITH ", StringComparison.Ordinal);
        var baseId = with > 0 ? full[..with] : full;
        if (_deny.Contains(full) || (with > 0 && !_allow.Contains(full) && _deny.Contains(baseId)))
        {
            return new LicenseVerdict(true, RuleDenyLicense, leaf, $"{leaf} is listed in deny_licenses");
        }

        if (_allow.Contains(full) || _allow.Contains(baseId))
        {
            return LicenseVerdict.Pass;
        }

        var tier = LicenseTiers.Classify(leaf, _overrides);
        return _failTiers.Contains(tier)
            ? new LicenseVerdict(true, RuleFailOnTier, leaf, $"{leaf} is {tier} and tier {tier} is in fail_on")
            : LicenseVerdict.Pass;
    }

    /// <summary>Upper-cased id with "+" → "-OR-LATER" and deprecated bare GPL/LGPL/AGPL-n.n → "-ONLY"; keeps " WITH exception".</summary>
    public static string Canon(string id)
    {
        var s = id.Trim();
        string? exc = null;
        var w = s.IndexOf(" WITH ", StringComparison.OrdinalIgnoreCase);
        if (w > 0)
        {
            exc = s[(w + 6)..].Trim().ToUpperInvariant();
            s = s[..w].Trim();
        }

        var b = s.ToUpperInvariant();
        if (b.Length > 1 && b[^1] == '+')
        {
            b = b[..^1] + "-OR-LATER";
        }
        else if (IsBareGnu(b))
        {
            b += "-ONLY";
        }

        return exc is null ? b : b + " WITH " + exc;
    }

    private static bool IsBareGnu(string b)
    {
        var dash = b.IndexOf('-', StringComparison.Ordinal);
        if (dash <= 0 || b[..dash] is not ("GPL" or "LGPL" or "AGPL"))
        {
            return false;
        }

        var v = b[(dash + 1)..];
        return v.Length == 3 && char.IsAsciiDigit(v[0]) && v[1] == '.' && char.IsAsciiDigit(v[2]);
    }

    /// <summary>Null when <paramref name="raw"/> is a single SPDX id, optionally "id WITH exception"; else the error.</summary>
    public static string? ValidateId(string? raw)
    {
        var s = (raw ?? "").Trim();
        if (s.Length == 0)
        {
            return "empty SPDX identifier";
        }

        var parts = s.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var ok = parts.Length == 1 || (parts.Length == 3 && parts[1].Equals("WITH", StringComparison.OrdinalIgnoreCase));
        return ok && !s.Contains('(', StringComparison.Ordinal) && !s.Contains(')', StringComparison.Ordinal)
            ? null
            : "expected a single SPDX identifier (optionally \"<id> WITH <exception>\"), not an expression";
    }
}
