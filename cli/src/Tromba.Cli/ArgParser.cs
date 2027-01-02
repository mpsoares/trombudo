using System.Globalization;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

public sealed class UsageException(string message) : Exception(message);

public enum CliCommand
{
    Scan,
    Interactive,
    /// <summary><c>tromba tui [target]</c>: always the interactive UI (configuration screen first).</summary>
    Tui,
    Help,
    Version,
}

public sealed class ParsedArgs
{
    public CliCommand Command { get; set; } = CliCommand.Interactive;
    public ScanOptions Options { get; } = new();
    /// <summary>Flags that force non-interactive CLI output when used with the default launch.</summary>
    public bool ExplicitCliOutput { get; set; }
    public bool NoTui { get; set; }
    /// <summary>--tui: force the interactive UI and auto-run the scan, even with CLI output flags.</summary>
    public bool ForceTui { get; set; }
}

/// <summary>Strict, dependency-free argument parser: unknown flags, bad values and contradictions are usage errors (exit 2).</summary>
public static class ArgParser
{
    private static readonly HashSet<string> BoolFlags = new(StringComparer.Ordinal)
    {
        "--fail-on-unknown", "--fail-on-fixable-only", "--ignore-dev-in-policy", "--fail-on-unassessed", "--filter-affects-policy",
        "--fixable-only", "--unfixable-only", "--prod-only", "--exclude-dev", "--exclude-optional", "--exclude-test-projects",
        "--quick-wins-only", "--direct-only", "--no-color", "--html-interactive", "--verbose", "--no-tui",
        "--kev-only", "--fail-on-kev", "--fail-on-new-only", "--licenses", "--no-config", "--no-baseline", "--no-license-overrides", "--no-cache", "--check-feeds", "--allow-restore", "--tui",
        "--reachability", "--hide-unreachable", "--ignore-unreachable-in-policy", "--portal-create-project", "--sbom-clean",
    };

    private static readonly HashSet<string> CliOutputFlags = new(StringComparer.Ordinal)
    {
        "--report-scope",
        "--format", "--output", "--emit", "--output-dir", "--split-by", "--view", "--limit", "--show-coverage", "--group-by", "--max-width",
    };

    public static ParsedArgs Parse(IReadOnlyList<string> args)
    {
        var parsed = new ParsedArgs();
        var o = parsed.Options;
        if (args.Count == 0)
        {
            return parsed;
        }

        var rest = args.ToList();
        switch (rest[0])
        {
            case "-h" or "--help" or "help":
                parsed.Command = CliCommand.Help;
                return parsed;
            case "-v" or "--version":
                parsed.Command = CliCommand.Version;
                return parsed;
            case "scan":
                parsed.Command = CliCommand.Scan;
                rest.RemoveAt(0);
                break;
            case "tui":
                parsed.Command = CliCommand.Tui;
                rest.RemoveAt(0);
                break;
        }

        string? target = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < rest.Count; i++)
        {
            var arg = rest[i];
            if (arg is "-h" or "--help")
            {
                parsed.Command = CliCommand.Help;
                return parsed;
            }

            if (arg is "-v" or "--version")
            {
                parsed.Command = CliCommand.Version;
                return parsed;
            }

            if (!arg.StartsWith('-') || arg == "-")
            {
                if (target is not null)
                {
                    throw new UsageException($"unexpected extra argument \"{arg}\" (target already set to \"{target}\")");
                }

                target = arg;
                continue;
            }

            string flag = arg;
            string? inlineValue = null;
            var eq = arg.IndexOf('=', StringComparison.Ordinal);
            if (arg.StartsWith("--", StringComparison.Ordinal) && eq > 2)
            {
                flag = arg[..eq];
                inlineValue = arg[(eq + 1)..];
            }

            o.ExplicitFlags.Add(flag == "--exclude-dev" ? "--prod-only" : flag);
            if (CliOutputFlags.Contains(flag))
            {
                parsed.ExplicitCliOutput = true;
            }

            if (BoolFlags.Contains(flag))
            {
                if (inlineValue is not null)
                {
                    throw new UsageException($"{flag} does not take a value");
                }

                ApplyBool(parsed, flag);
                continue;
            }

            string Value()
            {
                if (inlineValue is not null)
                {
                    return inlineValue;
                }

                if (i + 1 >= rest.Count || (rest[i + 1].StartsWith("--", StringComparison.Ordinal) && rest[i + 1].Length > 2))
                {
                    throw new UsageException($"{flag} requires a value");
                }

                return rest[++i];
            }

            bool Single(string f) => seen.Add(f) ? true : throw new UsageException($"{f} specified more than once");

            switch (flag)
            {
                case "--ecosystem":
                    Single(flag);
                    o.Ecosystem = OneOf(flag, Value().ToLowerInvariant(), "all", "nuget", "npm");
                    break;
                case "--source":
                    foreach (var s in SplitList(Value()))
                    {
                        var lower = s.ToLowerInvariant();
                        if (lower is "osv" or "ghsa")
                        {
                            if (!o.Sources.Contains(lower, StringComparer.Ordinal))
                            {
                                o.Sources.Add(lower);
                            }

                            continue;
                        }

                        if (!lower.StartsWith("local:", StringComparison.Ordinal) || s.Length <= "local:".Length)
                        {
                            throw new UsageException($"invalid --source \"{s}\" (expected osv, ghsa, or local:<path>)");
                        }

                        if (!o.Sources.Contains(s, StringComparer.Ordinal))
                        {
                            o.Sources.Add(s);
                        }
                    }

                    break;
                case "--format":
                {
                    Single(flag);
                    var f = Value();
                    o.Format = ReportFormats.Normalize(f) ?? throw new UsageException($"invalid --format \"{f}\" (expected one of: {string.Join(", ", ReportFormats.Accepted)})");
                    break;
                }

                case "--report-scope":
                    Single(flag);
                    o.ReportScope = OneOf(flag, Value().ToLowerInvariant(), "current", "full");
                    break;
                case "--output":
                    Single(flag);
                    o.Output = NonEmpty(flag, Value());
                    break;
                case "--emit":
                {
                    // --emit <format>=<file>: an extra report rendered from the same scan (repeatable).
                    var v = Value();
                    var sep = v.IndexOf('=', StringComparison.Ordinal);
                    if (sep <= 0 || sep == v.Length - 1 || string.IsNullOrWhiteSpace(v[(sep + 1)..]))
                    {
                        throw new UsageException($"invalid --emit \"{v}\" (expected <format>=<file>, e.g. sarif=tromba.sarif)");
                    }

                    var format = v[..sep].Trim();
                    var full = format.StartsWith("full:", StringComparison.OrdinalIgnoreCase);
                    var ef = ReportFormats.Normalize(full ? format[5..] : format) ?? throw new UsageException($"invalid --emit format \"{format}\" (expected one of: {string.Join(", ", ReportFormats.Accepted)})");
                    o.Emits.Add(new ReportEmit(ef, v[(sep + 1)..], full));
                    break;
                }

                case "--vex-author":
                    Single(flag);
                    o.VexAuthor = NonEmpty(flag, Value()).Trim();
                    break;
                case "--vex-sbom-serial":
                {
                    Single(flag);
                    var raw = Value().Trim().ToLowerInvariant();
                    if (!raw.StartsWith("urn:uuid:", StringComparison.Ordinal) || !Guid.TryParseExact(raw["urn:uuid:".Length..], "D", out _))
                    {
                        throw new UsageException($"invalid --vex-sbom-serial \"{raw}\" (expected the serialNumber of a CycloneDX SBOM, urn:uuid:<uuid>)");
                    }

                    o.VexSbomSerial = raw;
                    break;
                }

                case "--output-dir":
                    Single(flag);
                    o.OutputDir = NonEmpty(flag, Value());
                    break;
                case "--split-by":
                    Single(flag);
                    o.SplitBy = OneOf(flag, Value().ToLowerInvariant(), SplitReports.ByService, SplitReports.ByPackage);
                    break;
                case "--fail-on":
                    Single(flag);
                    o.FailOn = OneOf(flag, Value().ToLowerInvariant(), "low", "medium", "high", "critical", "none");
                    break;
                case "--min-coverage":
                    Single(flag);
                    o.MinCoverage = Number(flag, Value(), 0, 100);
                    break;
                case "--severity":
                    foreach (var s in SplitList(Value()))
                    {
                        var sev = OneOf(flag, s.ToLowerInvariant(), Severities.All);
                        if (!o.Severities.Contains(sev, StringComparer.Ordinal))
                        {
                            o.Severities.Add(sev);
                        }
                    }

                    break;
                case "--min-severity":
                    Single(flag);
                    o.MinSeverity = OneOf(flag, Value().ToLowerInvariant(), "low", "medium", "high", "critical");
                    break;
                case "--exclude-advisory":
                    o.ExcludeAdvisories.AddRange(SplitList(Value()).Where(a => !o.ExcludeAdvisories.Contains(a, StringComparer.OrdinalIgnoreCase)));
                    break;
                case "--group-by":
                {
                    Single(flag);
                    var g = OneOf(flag, Value().ToLowerInvariant(), "finding", "package", "project");

                    o.GroupBy = g;
                    break;
                }

                case "--view":
                    Single(flag);
                    o.View = OneOf(flag, Value().ToLowerInvariant(), "summary", "compact", "detailed");
                    break;
                case "--sort":
                {
                    Single(flag);
                    var s = OneOf(flag, Value().ToLowerInvariant(), FindingSorter.Modes);
                    o.Sort = s;
                    break;
                }

                case "--limit":
                    Single(flag);
                    o.Limit = (int)Number(flag, Value(), 0, int.MaxValue, integer: true);
                    break;
                case "--show-coverage":
                    Single(flag);
                    o.ShowCoverage = OneOf(flag, Value().ToLowerInvariant(), "summary", "gaps", "all");
                    break;
                case "--max-width":
                {
                    Single(flag);
                    var w = (int)Number(flag, Value(), 0, 100000, integer: true);
                    if (w is > 0 and < 60)
                    {
                        throw new UsageException("--max-width must be 0 (unlimited) or at least 60");
                    }

                    o.MaxWidth = w;
                    break;
                }

                case "--exclude-path":
                    foreach (var p in SplitList(Value()).Where(p => !o.ExcludePaths.Contains(p, StringComparer.Ordinal)))
                    {
                        o.ExcludePaths.Add(p);
                    }

                    break;
                case "--exclude-package":
                    foreach (var raw in SplitList(Value()))
                    {
                        var rule = PackageExclusionRule.Parse(raw) ?? throw new UsageException($"invalid --exclude-package \"{raw}\" (expected nuget:<pattern> or npm:<pattern>)");
                        if (!o.ExcludePackages.Any(r => r.Raw == rule.Raw))
                        {
                            o.ExcludePackages.Add(rule);
                        }
                    }

                    break;
                case "--enrich":
                {
                    var list = new List<string>();
                    var cleared = false;
                    foreach (var e in SplitList(Value()).Select(e => e.ToLowerInvariant()))
                    {
                        switch (e)
                        {
                            case "none": list.Clear(); cleared = true; break;
                            case "kev" or "epss": list.Add(e); break;
                            case "all": list.Add("kev"); list.Add("epss"); break;
                            default: throw new UsageException($"invalid --enrich \"{e}\" (expected comma-separated list of: none, kev, epss, all)");
                        }
                    }

                    if (cleared)
                    {
                        o.Enrichments.Clear();
                    }

                    foreach (var e in list.Where(e => !o.Enrichments.Contains(e, StringComparer.Ordinal)))
                    {
                        o.Enrichments.Add(e);
                    }

                    break;
                }

                case "--min-epss":
                    Single(flag);
                    o.MinEpss = Number(flag, Value(), 0, 1, integer: false);
                    break;
                case "--fail-on-epss":
                    Single(flag);
                    o.FailOnEpss = Number(flag, Value(), 0, 1, integer: false);
                    break;
                case "--config":
                    Single(flag);
                    o.ConfigPath = NonEmpty(flag, Value());
                    break;
                case "--baseline":
                    Single(flag);
                    o.Baseline = NonEmpty(flag, Value());
                    break;
                case "--reachability-symbols":
                    Single(flag);
                    o.ReachabilitySymbols = NonEmpty(flag, Value());
                    break;
                case "--fail-on-license":
                    foreach (var t in LicenseTiers.ParseList(Value(), "--fail-on-license", m => new UsageException(m)))
                    {
                        if (!o.FailOnLicense.Contains(t, StringComparer.Ordinal))
                        {
                            o.FailOnLicense.Add(t);
                        }
                    }

                    o.Licenses = true;
                    break;
                case "--deny-license":
                case "--allow-license":
                {
                    var list = flag == "--deny-license" ? o.DenyLicenses : o.AllowLicenses;
                    foreach (var id in Value().Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (LicensePolicy.ValidateId(id) is { } err)
                        {
                            throw new UsageException($"{flag} \"{id}\": {err}");
                        }

                        if (!list.Contains(id, StringComparer.OrdinalIgnoreCase))
                        {
                            list.Add(id);
                        }
                    }

                    if (list.Count == 0)
                    {
                        throw new UsageException($"{flag} requires at least one SPDX identifier");
                    }

                    o.Licenses = true;
                    break;
                }

                case "--health":
                {
                    Single(flag);
                    var (kinds, err) = Tromba.Health.PackageHealth.ParseKinds(Value(), flag);
                    if (err is not null) throw new UsageException(err);
                    o.Health = kinds!;
                    break;
                }

                case "--fail-on-health":
                {
                    Single(flag);
                    var (kinds, err) = Tromba.Health.PackageHealth.ParseKinds(Value(), flag);
                    if (err is not null) throw new UsageException(err);
                    o.FailOnHealth = kinds!;
                    break;
                }

                case "--abandoned-after":
                    Single(flag);
                    o.AbandonedAfterDays = (int)Number(flag, Value(), 1, 36500, integer: true);
                    break;
                case "--trivy":
                {
                    Single(flag);
                    var cats = new List<string>();
                    foreach (var raw in SplitList(Value()))
                    {
                        var cat = raw.ToLowerInvariant();
                        if (!ManagedCategories.IsValid(cat))
                        {
                            throw new UsageException($"invalid --trivy category \"{raw}\" (expected comma-separated list of: secrets, iac, containers)");
                        }

                        if (!cats.Contains(cat, StringComparer.Ordinal))
                        {
                            cats.Add(cat);
                        }
                    }

                    o.Trivy = cats;
                    break;
                }

                case "--image":
                {
                    var raw = NonEmpty(flag, Value()).Trim();
                    try
                    {
                        raw = Managed.TrivyScanner.ValidateImageReference(raw);
                    }
                    catch (ArgumentException ex)
                    {
                        throw new UsageException(ex.Message);
                    }

                    if (!o.Images.Contains(raw, StringComparer.Ordinal))
                    {
                        o.Images.Add(raw);
                    }

                    break;
                }

                case "--image-tar":
                {
                    var raw = NonEmpty(flag, Value()).Trim();
                    if (raw.StartsWith('-'))
                    {
                        throw new UsageException($"invalid --image-tar \"{raw}\": must not start with '-'");
                    }

                    if (!o.ImageArchives.Contains(raw, StringComparer.Ordinal))
                    {
                        o.ImageArchives.Add(raw);
                    }

                    break;
                }

                case "--trivy-path":
                    Single(flag);
                    o.TrivyPath = NonEmpty(flag, Value()).Trim();
                    break;
                case "--cache-dir":
                    Single(flag);
                    o.CacheDir = NonEmpty(flag, Value()).Trim();
                    o.NoCache = false;
                    break;
                case "--cache-ttl":
                {
                    Single(flag);
                    var v = Value().Trim();
                    if (!Config.GoDuration.TryParse(v, out var ttl) || ttl <= TimeSpan.Zero)
                    {
                        throw new UsageException($"invalid --cache-ttl \"{v}\"; expected positive duration (e.g., 6h, 30m)");
                    }

                    o.CacheTtl = ttl;
                    break;
                }

                case "--timeout":
                    Single(flag);
                    o.TimeoutSeconds = (int)Number(flag, Value(), 1, 3600, integer: true);
                    break;
                case "--portal-url":
                {
                    Single(flag);
                    var raw = NonEmpty(flag, Value()).Trim();
                    if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
                        || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                    {
                        throw new UsageException($"invalid --portal-url \"{raw}\" (expected http:// or https:// URL)");
                    }

                    o.PortalUrl = raw;
                    break;
                }

                case "--api-key":
                    Single(flag);
                    o.ApiKey = NonEmpty(flag, Value()).Trim();
                    break;
                case "--portal-project":
                    Single(flag);
                    o.PortalProject = NonEmpty(flag, Value()).Trim();
                    break;
                case "--portal-branch":
                    Single(flag);
                    o.PortalBranch = NonEmpty(flag, Value()).Trim();
                    break;
                case "--portal-default-branch":
                    Single(flag);
                    o.PortalDefaultBranch = NonEmpty(flag, Value()).Trim();
                    break;
                case "--portal-strict":
                    o.PortalStrict = true;
                    break;
                default:
                    throw new UsageException($"unknown option \"{flag}\"");
            }
        }

        o.Target = target ?? ".";
        if (parsed.ForceTui && parsed.NoTui)
        {
            throw new UsageException("--tui and --no-tui cannot be used together");
        }

        if (o.FixableOnly && o.UnfixableOnly)
        {
            throw new UsageException("--fixable-only and --unfixable-only are mutually exclusive");
        }

        if (o.SplitBy is not null && o.OutputDir is null)
        {
            throw new UsageException("--split-by requires --output-dir <dir>");
        }

        if (o.OutputDir is not null && o.SplitBy is null)
        {
            throw new UsageException("--output-dir requires --split-by <service|package>");
        }

        if (o.Output is not null && o.OutputDir is not null)
        {
            throw new UsageException("--output and --output-dir cannot be used together");
        }

        if (!o.CheckFeeds && (o.Format == ReportFormats.FeedsCsv || o.Emits.Any(e => e.Format == ReportFormats.FeedsCsv)))
            throw new UsageException("feeds-csv requires --check-feeds");

        if (o.Emits.Count > 0)
        {
            if (o.SplitBy is not null)
            {
                throw new UsageException("--emit cannot be combined with --split-by");
            }

            var paths = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach (var p in o.Emits.Select(e => e.Path).Append(o.Output).OfType<string>())
            {
                if (!paths.Add(Path.GetFullPath(p)))
                {
                    throw new UsageException($"report path \"{p}\" is used more than once (--output / --emit)");
                }
            }
        }

        if (o.SplitBy is not null)
        {
            if (!seen.Contains("--format"))
            {
                o.Format = ReportFormats.ActionMarkdown;
            }
            else if (ReportFormats.IsSbomOrVex(o.Format))
            {
                throw new UsageException($"--split-by does not support --format {o.Format} (an SBOM or VEX document describes the whole target; use --output)");
            }
            else if (o.Format == ReportFormats.SuppressionsHtml)
            {
                throw new UsageException("--split-by does not support --format suppressions-html (the register covers the whole scan)");
            }
            else if (o.Format == ReportFormats.PrComment)
            {
                throw new UsageException("--split-by does not support --format pr-comment (one comment summarises the whole change; use --output)");
            }
        }

        var outputs = o.Emits.Select(e => e.Format).Append(o.Format).ToList();
        if (o.SbomClean && !outputs.Contains(ReportFormats.CycloneDx, StringComparer.Ordinal))
        {
            throw new UsageException("--sbom-clean requires cyclonedx-json as --format or --emit (the other SBOM formats never contain vulnerabilities)");
        }

        if (o.VexAuthor is not null && !outputs.Contains(ReportFormats.OpenVex, StringComparer.Ordinal))
        {
            throw new UsageException("--vex-author requires openvex as --format or --emit");
        }

        if (o.VexSbomSerial is not null && !outputs.Any(ReportFormats.IsVex))
        {
            throw new UsageException("--vex-sbom-serial requires cdx-vex or openvex as --format or --emit");
        }

        if (o.TrivyPath is not null && o.Trivy.Count == 0)
        {
            throw new UsageException("--trivy-path requires --trivy <categories>");
        }

        var hasImageTargets = o.Images.Count > 0 || o.ImageArchives.Count > 0;
        var hasContainers = o.Trivy.Contains(ManagedCategories.Containers, StringComparer.Ordinal);
        if (hasImageTargets && !hasContainers)
        {
            throw new UsageException("--image / --image-tar requires containers in --trivy (e.g. --trivy containers)");
        }

        if (hasContainers && !hasImageTargets)
        {
            throw new UsageException("--trivy containers requires at least one --image <ref> or --image-tar <path>");
        }

        if (o.Trivy.Count > 0)
        {
            if (o.SplitBy is not null)
            {
                throw new UsageException("--trivy cannot be combined with --split-by (managed findings are not partitioned per service or package)");
            }
        }

        if (o.ExplicitFlags.Contains("--no-config") && o.ConfigPath is not null)
            throw new UsageException("--config and --no-config cannot be combined");
        if (o.ExplicitFlags.Contains("--no-baseline") && o.Baseline is not null)
            throw new UsageException("--baseline and --no-baseline cannot be combined");

        if (o.Sources.Count == 0)
        {
            o.Sources.Add("osv");
        }

        // A health gate needs its check: --fail-on-health enables the named checks (added to an explicit --health list).
        foreach (var k in o.FailOnHealth.Where(k => !o.Health.Contains(k, StringComparer.Ordinal)).ToList())
        {
            o.Health.Add(k);
        }

        if (seen.Contains("--abandoned-after") && !o.Health.Contains(HealthKinds.Abandoned, StringComparer.Ordinal))
        {
            throw new UsageException("--abandoned-after requires the abandoned check (--health abandoned or --health all)");
        }

        // KEV/EPSS filters, sort and gates are meaningless without their data: enable the enrichment implicitly.
        if ((o.KevOnly || o.FailOnKev) && !o.Enrichments.Contains("kev", StringComparer.Ordinal))
        {
            o.Enrichments.Add("kev");
        }

        if ((o.MinEpss > 0 || o.FailOnEpss > 0 || o.Sort == "epss") && !o.Enrichments.Contains("epss", StringComparer.Ordinal))
        {
            o.Enrichments.Add("epss");
        }

        return parsed;
    }

    private static void ApplyBool(ParsedArgs parsed, string flag)
    {
        var o = parsed.Options;
        switch (flag)
        {
            case "--portal-create-project": o.PortalCreateProject = true; break;
            case "--fail-on-unknown": o.FailOnUnknown = true; break;
            case "--fail-on-fixable-only": o.FailOnFixableOnly = true; break;
            case "--ignore-dev-in-policy": o.IgnoreDevInPolicy = true; break;
            case "--fail-on-unassessed": o.FailOnUnassessed = true; break;
            case "--filter-affects-policy": o.FilterAffectsPolicy = true; break;
            case "--fixable-only": o.FixableOnly = true; break;
            case "--unfixable-only": o.UnfixableOnly = true; break;
            case "--prod-only" or "--exclude-dev": o.ProdOnly = true; break;
            case "--exclude-optional": o.ExcludeOptional = true; break;
            case "--exclude-test-projects": o.ExcludeTestProjects = true; break;
            case "--quick-wins-only": o.QuickWinsOnly = true; break;
            case "--direct-only": o.DirectOnly = true; break;
            case "--html-interactive": o.HtmlInteractive = true; break;
            case "--sbom-clean": o.SbomClean = true; break;
            case "--no-color": o.NoColor = true; break;
            case "--verbose": o.Verbose = true; break;
            case "--no-tui": parsed.NoTui = true; break;
            case "--tui": parsed.ForceTui = true; break;
            case "--kev-only": o.KevOnly = true; break;
            case "--fail-on-kev": o.FailOnKev = true; break;
            case "--fail-on-new-only": o.FailOnNewOnly = true; break;
            case "--licenses": o.Licenses = true; break;
            case "--no-config" or "--no-baseline" or "--no-license-overrides": break; // Read through ExplicitFlags.
            case "--no-cache": o.NoCache = true; o.CacheDir = null; break;
            case "--check-feeds": o.CheckFeeds = true; break;
            case "--allow-restore": o.AllowRestore = true; break;
            case "--reachability": o.Reachability = true; break;
            case "--hide-unreachable": o.HideUnreachable = true; break;
            case "--ignore-unreachable-in-policy": o.IgnoreUnreachableInPolicy = true; break;
        }
    }

    private static IEnumerable<string> SplitList(string v) =>
        v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) is { Length: > 0 } parts
            ? parts
            : throw new UsageException("list value must not be empty");

    private static string NonEmpty(string flag, string v) => v.Trim().Length > 0 ? v : throw new UsageException($"{flag} requires a non-empty value");

    private static string OneOf(string flag, string v, params string[] allowed) =>
        Array.IndexOf(allowed, v) >= 0 ? v : throw new UsageException($"invalid {flag} \"{v}\" (expected one of: {string.Join(", ", allowed)})");

    private static double Number(string flag, string v, double min, double max, bool integer = false)
    {
        var ok = integer
            ? long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) && (double)l is var d1 && Check(d1)
            : double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d) && Check(d);
        bool Check(double x) => x >= min && x <= max;
        if (!ok)
        {
            throw new UsageException($"invalid {flag} \"{v}\" (expected {(integer ? "an integer" : "a number")} between {min.ToString(CultureInfo.InvariantCulture)} and {max.ToString(CultureInfo.InvariantCulture)})");
        }

        return double.Parse(v, NumberStyles.Float, CultureInfo.InvariantCulture);
    }
}
