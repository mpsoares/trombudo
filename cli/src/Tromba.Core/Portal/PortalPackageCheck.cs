using System.Net;
using System.Text.Json;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Portal;

public sealed record PortalPackageQuestion(string Ecosystem, string Name, string Version, string? License);

public sealed record PortalPackageQuestions(IReadOnlyList<PortalPackageQuestion> Packages);

/// <param name="Decision">Approved, Denied or Pending. Only Denied gates.</param>
/// <param name="NeedsReview">Nobody has reviewed the package yet, whatever its license.</param>
/// <param name="DecidedBy">Package, License or None.</param>
public sealed record PortalPackageAnswer(
    string Ecosystem, string Name, string Version, string Decision, bool NeedsReview, string? EffectiveLicense, string DecidedBy, string? Reason)
{
    internal bool IsDenied => Decision == "Denied";
    internal bool ByPackage => DecidedBy == "Package";
}

public sealed record PortalPackageAnswers(IReadOnlyList<PortalPackageAnswer?>? Packages);

/// <param name="Answers">One per question, in the same order. Null when the license policy must decide instead.</param>
/// <param name="Warning">Why the check failed. Null for a portal that does not have the check.</param>
/// <param name="Rejected">The portal was reached but refused the list or did not answer it, which is not an outage.</param>
public sealed record PortalPackageCheckResult(IReadOnlyList<PortalPackageAnswer>? Answers, string? Warning, bool Rejected = false);

/// <summary>What the scan summary says about the portal's answers.</summary>
public sealed record PortalPackageSummary(int Checked, int Denied, int NeedsReview);

/// <summary>Asks the portal whether each package may be used, and turns its answers into the license verdict (decision PKG-GATE).</summary>
public static partial class PortalClient
{
    internal const string NotChecked = "package decisions were not checked; using the license policy instead";
    internal const string PackageDeniedId = "package-denied";
    private const int MaxPackagesPerCheck = 20_000;

    public static async Task<PortalPackageCheckResult> CheckPackagesAsync(
        PortalContext context, IReadOnlyList<PortalPackageQuestion> packages, bool projectMissing, HttpClient http, TimeSpan timeout,
        Action<string> verbose, CancellationToken ct, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        static PortalPackageCheckResult Failed(string why, bool rejected = false) =>
            new(null, $"portal package check failed ({why}); {NotChecked}", rejected);

        var uri = new Uri(context.BaseUri, "api/v1/policy/packages"
            + (projectMissing ? "" : $"?project={Uri.EscapeDataString(context.ProjectSlug)}"));
        var answers = new List<PortalPackageAnswer>(packages.Count);
        try
        {
            foreach (var part in packages.Chunk(MaxPackagesPerCheck))
            {
                var json = JsonSerializer.SerializeToUtf8Bytes(new PortalPackageQuestions(part), PortalJsonContext.Default.PortalPackageQuestions);
                var (status, body, _) = await PostWithApiKeyAsync(http, uri, context.ApiKey, json, timeout, delay, ct, context.UsesUserPat).ConfigureAwait(false);
                if (status is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed && !IsProjectNotFound(body))
                {
                    verbose("this portal does not answer package checks; using its license policy");
                    return new(null, null);
                }

                if (status != HttpStatusCode.OK)
                {
                    return Failed($"HTTP {(int)status}", rejected: !IsOutage(status));
                }

                var got = JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalPackageAnswers)?.Packages;
                if (got?.Count != part.Length) return Failed("incomplete answer", rejected: true);
                for (var i = 0; i < part.Length; i++)
                {
                    if (got[i] is not { Decision: "Approved" or "Denied" or "Pending" } answer || !IsAnswerTo(part[i], answer))
                        return Failed("unexpected answer", rejected: true);
                    answers.Add(answer);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            return Failed(ex switch
            {
                TaskCanceledException => $"request timed out after {(int)timeout.TotalSeconds}s",
                JsonException => "unreadable answer",
                _ => ex.Message,
            });
        }

        return new(answers, null);
    }

    /// <summary>
    /// The license the project itself declares. A local override must not look like one: it would beat the portal's rules. When
    /// projects declare different ones, the strictest by the portal's rules, so that local settings cannot choose.
    /// </summary>
    internal static string DetectedLicense(LicenseInventoryItem item, PortalLicenseRules rules)
    {
        var detected = item.Curation?.DetectedLicense ?? item.License;
        if (item.AdditionalEvidence.Count == 0) return detected;
        return item.AdditionalEvidence.Select(e => e.License).Append(detected)
            .OrderBy(LicenseTiers.IsUnknownMarker)
            .ThenBy(rules.Rank)
            .ThenByDescending(id => LicenseTiers.RestrictiveRank(LicenseTiers.Classify(id, NoTiers)))
            .ThenBy(id => id, StringComparer.Ordinal).First();
    }

    private static readonly Dictionary<string, string> NoTiers = [];

    internal static PortalPackageQuestion ToQuestion(LicenseInventoryItem item, PortalLicenseRules rules) =>
        new(item.Ecosystem.Trim().ToLowerInvariant(), item.Name.Trim(), item.ResolvedVersion.Trim(), DetectedLicense(item, rules));

    /// <summary>
    /// Replaces the local license verdict with the portal's. Approved portal suppressions still lift a denial, because the
    /// portal's answer does not consider them.
    /// </summary>
    internal static PortalPackageSummary ApplyAnswers(
        LicenseSummary licenses, IReadOnlyList<PortalPackageAnswer> answers, PortalLicenseRules rules,
        IReadOnlyDictionary<string, string> tiers, bool ignoreDev)
    {
        var packageSuppressions = rules.Suppressions("Package").Select(s => (Rule: s, Target: ParsePackageTarget(s.TargetValue)))
            .ToLookup(s => s.Target.Name, StringComparer.OrdinalIgnoreCase);
        var violations = new List<LicenseViolation>();
        var lifted = new List<LicenseViolation>();
        foreach (var (item, answer) in licenses.Packages.Zip(answers))
        {
            item.PolicyExcluded = ignoreDev && item.IsDev == true;
            item.PortalAnswer = answer;
            var license = string.IsNullOrWhiteSpace(answer.EffectiveLicense) ? DetectedLicense(item, rules) : answer.EffectiveLicense.Trim();
            var name = item.Name.Trim();
            var suppression = packageSuppressions[name].FirstOrDefault(s => s.Target.Name.Equals(name, Ecosystems.NameComparison(item.Ecosystem))
                && (s.Target.Ecosystem is null || s.Target.Ecosystem.Equals(item.Ecosystem, StringComparison.OrdinalIgnoreCase))
                && (s.Target.Version is null || s.Target.Version.Equals(item.ResolvedVersion.Trim(), StringComparison.OrdinalIgnoreCase))).Rule;
            if (suppression is null && answer is { IsDenied: true, ByPackage: false }) suppression = rules.SuppressionFor(license);
            SetException(item, suppression);
            if (!answer.IsDenied || item.PolicyExcluded) continue;

            (suppression is null ? violations : lifted).Add(new LicenseViolation
            {
                Ecosystem = item.Ecosystem,
                Package = item.Name,
                ResolvedVersion = item.ResolvedVersion,
                License = license,
                Tier = LicenseTiers.Classify(license, tiers),
                Projects = item.Projects,
                Rule = answer.ByPackage ? LicensePolicy.RuleDenyPackage : LicensePolicy.RuleDenyLicense,
                MatchedLicense = answer.ByPackage ? null : rules.DeniedId(license) ?? license,
                Reason = string.IsNullOrWhiteSpace(answer.Reason) ? "denied by the portal" : answer.Reason.Trim(),
            });
        }

        licenses.PolicyViolations = violations.Count > 0 ? violations : null;
        licenses.SuppressedViolations = lifted;
        return new(answers.Count, violations.Count, answers.Count(a => a.NeedsReview));
    }

    private static void SetException(LicenseInventoryItem item, PortalSuppressionRule? rule)
    {
        item.Allowed = rule is not null;
        item.AllowReason = rule?.Justification;
        item.AllowAuthor = rule is null ? null : "tromba-portal";
        item.AllowExpires = rule?.ExpiresAt.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// <c>[ecosystem:]name[@version]</c>, read as the portal reads it: the version separator is the last <c>@</c> that is not the
    /// first character, so scoped npm names survive.
    /// </summary>
    private static (string? Ecosystem, string Name, string? Version) ParsePackageTarget(string value)
    {
        var text = value.Trim();
        string? ecosystem = null;
        var colon = text.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0 && text[..colon].All(char.IsLetterOrDigit)) (ecosystem, text) = (text[..colon], text[(colon + 1)..]);
        string? version = null;
        var at = text.LastIndexOf('@');
        if (at > 0) (version, text) = (text[(at + 1)..].Trim(), text[..at]);
        return (ecosystem, text.Trim(), string.IsNullOrEmpty(version) ? null : version);
    }

    private static bool IsAnswerTo(PortalPackageQuestion q, PortalPackageAnswer a) =>
        string.Equals(q.Ecosystem, a.Ecosystem, StringComparison.OrdinalIgnoreCase)
        && string.Equals(q.Name, a.Name, StringComparison.OrdinalIgnoreCase)
        && string.Equals(q.Version, a.Version, StringComparison.OrdinalIgnoreCase);

    // Anything else, a server error included, can be caused by the list itself, which the repository supplies.
    private static bool IsOutage(HttpStatusCode status) => IsTransientStatus(status)
        || status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.RequestTimeout;

    // The policy endpoints say this in the title; an older portal's 404 for an unknown route does not.
    private static bool IsProjectNotFound(string body) => body.Contains("Project not found", StringComparison.OrdinalIgnoreCase);
}

/// <summary>The portal's own license rules and approved suppressions, without anything from the repository.</summary>
internal sealed class PortalLicenseRules
{
    private readonly PortalEffectivePolicy? _policy;
    private readonly DateTimeOffset _now;
    private readonly LicensePolicy _rules;
    private readonly LicensePolicy _withSuppressions;
    private readonly List<PortalSuppressionRule> _licenseSuppressions;
    private readonly HashSet<string> _approved;
    private readonly HashSet<string> _review;

    public PortalLicenseRules(PortalEffectivePolicy? policy, DateTimeOffset now)
    {
        (_policy, _now) = (policy, now);
        var denied = Ids("Denied");
        var approved = Ids("Approved");
        _licenseSuppressions = Suppressions("License");
        var suppressed = _licenseSuppressions.Select(s => LicensePolicy.Canon(s.TargetValue)).ToHashSet(StringComparer.Ordinal);
        _rules = new([], denied, approved);
        _withSuppressions = new([], denied.Where(d => !suppressed.Contains(LicensePolicy.Canon(d))), approved.Concat(suppressed));
        _approved = approved.Select(LicensePolicy.Canon).ToHashSet(StringComparer.Ordinal);
        _review = Ids("ReviewRequired").Select(id => id.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public List<PortalSuppressionRule> Suppressions(string type) => (_policy?.Suppressions ?? [])
        .Where(s => string.Equals(s.TargetType, type, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(s.TargetValue)
            && s.ExpiresAt > _now).ToList();

    /// <summary>The denied ID inside a license expression, or null when the rules do not deny it.</summary>
    public string? DeniedId(string license) => _rules.Evaluate(license) is { Violates: true } v ? v.Matched : null;

    /// <summary>The approved suppression that lifts a denial by license, if one does.</summary>
    public PortalSuppressionRule? SuppressionFor(string license) =>
        _licenseSuppressions.Count == 0 || DeniedId(license) is not { } id || _withSuppressions.Evaluate(license).Violates ? null
            : _licenseSuppressions.FirstOrDefault(s => LicensePolicy.Canon(s.TargetValue) == LicensePolicy.Canon(id)) ?? _licenseSuppressions[0];

    /// <summary>Strictest first: denied, denied but suppressed, review required, no rule, approved.</summary>
    public int Rank(string license) =>
        _withSuppressions.Evaluate(license).Violates ? 0
        : _rules.Evaluate(license).Violates ? 1
        : _review.Contains(license.Trim()) ? 2
        : _approved.Contains(LicensePolicy.Canon(license)) ? 4 : 3;

    private List<string> Ids(string decision) => (_policy?.LicenseRules ?? [])
        .Where(r => string.Equals(r.Decision, decision, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(r.SpdxId))
        .Select(r => r.SpdxId).ToList();
}
