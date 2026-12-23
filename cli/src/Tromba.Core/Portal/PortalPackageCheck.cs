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
                var (status, body, _) = await PostWithApiKeyAsync(http, uri, context.ApiKey, json, timeout, delay, ct).ConfigureAwait(false);
                if (status is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed && !IsProjectNotFound(body))
                {
                    verbose("this portal does not answer package checks; using its license policy");
                    return new(null, null);
                }

                if (status != HttpStatusCode.OK) 
                {
                    return Failed($"HTTP {(int)status}", rejected: status is HttpStatusCode.BadRequest or HttpStatusCode.RequestEntityTooLarge);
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
    internal static string DetectedLicense(LicenseInventoryItem item, LicensePolicy portalPolicy)
    {
        var detected = item.Curation?.DetectedLicense ?? item.License;
        if (item.AdditionalEvidence.Count == 0) return detected;
        return item.AdditionalEvidence.Select(e => e.License).Append(detected)
            .OrderBy(LicenseTiers.IsUnknownMarker)
            .ThenByDescending(id => portalPolicy.Evaluate(id).Violates)
            .ThenByDescending(id => LicenseTiers.RestrictiveRank(LicenseTiers.Classify(id, NoTiers)))
            .ThenBy(id => id, StringComparer.Ordinal).First();
    }

    private static readonly Dictionary<string, string> NoTiers = [];

    /// <summary>The portal's license rules alone. Without a policy nothing is denied.</summary>
    internal static LicensePolicy PortalLicensePolicy(PortalEffectivePolicy? policy) =>
        new([], LicenseIds(policy, "Denied"), LicenseIds(policy, "Approved"));

    private static List<string> LicenseIds(PortalEffectivePolicy? policy, string decision) => (policy?.LicenseRules ?? [])
        .Where(r => string.Equals(r.Decision, decision, StringComparison.OrdinalIgnoreCase)).Select(r => r.SpdxId).ToList();

    /// <summary>The packages to ask about. One without a name or version would make the portal refuse the whole list.</summary>
    internal static List<LicenseInventoryItem> PackagesToCheck(LicenseSummary licenses) =>
        licenses.Packages.Where(p => !string.IsNullOrWhiteSpace(p.Ecosystem) && !string.IsNullOrWhiteSpace(p.Name)
            && !string.IsNullOrWhiteSpace(p.ResolvedVersion)).ToList();

    internal static PortalPackageQuestion ToQuestion(LicenseInventoryItem item, LicensePolicy portalPolicy) =>
        new(item.Ecosystem.Trim().ToLowerInvariant(), item.Name.Trim(), item.ResolvedVersion.Trim(), DetectedLicense(item, portalPolicy));

    /// <summary>
    /// Replaces the local license verdict with the portal's. Approved portal suppressions still lift a denial, because the
    /// portal's answer does not consider them.
    /// </summary>
    internal static PortalPackageSummary ApplyAnswers(
        LicenseSummary licenses, IReadOnlyList<LicenseInventoryItem> items, IReadOnlyList<PortalPackageAnswer> answers,
        PortalEffectivePolicy policy, IReadOnlyDictionary<string, string> tiers, bool ignoreDev, DateTimeOffset now)
    {
        List<PortalSuppressionRule> Suppressions(string type) => policy.Suppressions
            .Where(s => string.Equals(s.TargetType, type, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(s.TargetValue)
                && s.ExpiresAt > now).ToList();

        var denied = LicenseIds(policy, "Denied");
        var approved = LicenseIds(policy, "Approved");
        var portalPolicy = PortalLicensePolicy(policy);
        var licenseSuppressions = Suppressions("License");
        var packageSuppressions = Suppressions("Package").Select(s => (Rule: s, Target: ParsePackageTarget(s.TargetValue)))
            .ToLookup(s => s.Target.Name, StringComparer.OrdinalIgnoreCase);

        PortalSuppressionRule? LicenseSuppressionFor(string license)
        {
            if (licenseSuppressions.Count == 0 || !portalPolicy.Evaluate(license).Violates) return null;
            var ids = licenseSuppressions.Select(s => LicensePolicy.Canon(s.TargetValue)).ToHashSet(StringComparer.Ordinal);
            var relaxed = new LicensePolicy([], denied.Where(d => !ids.Contains(LicensePolicy.Canon(d))), approved.Concat(ids));
            if (relaxed.Evaluate(license).Violates) return null;
            var matched = LicensePolicy.Canon(portalPolicy.Evaluate(license).Matched ?? license);
            return licenseSuppressions.FirstOrDefault(s => LicensePolicy.Canon(s.TargetValue) == matched) ?? licenseSuppressions[0];
        }

        foreach (var item in licenses.Packages)
        {
            item.PolicyExcluded = ignoreDev && item.IsDev == true;
            SetException(item, null);
        }

        var violations = new List<LicenseViolation>();
        var lifted = new List<LicenseViolation>();
        foreach (var (item, answer) in items.Zip(answers))
        {
            item.PortalAnswer = answer;
            var license = string.IsNullOrWhiteSpace(answer.EffectiveLicense) ? DetectedLicense(item, portalPolicy) : answer.EffectiveLicense.Trim();
            var suppression = packageSuppressions[item.Name.Trim()].FirstOrDefault(s =>
                (s.Target.Ecosystem is null || s.Target.Ecosystem.Equals(item.Ecosystem, StringComparison.OrdinalIgnoreCase))
                && (s.Target.Version is null || s.Target.Version.Equals(item.ResolvedVersion.Trim(), StringComparison.OrdinalIgnoreCase))).Rule;
            if (suppression is null && answer is { IsDenied: true, ByPackage: false }) suppression = LicenseSuppressionFor(license);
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
                MatchedLicense = answer.ByPackage ? null : portalPolicy.Evaluate(license).Matched ?? license,
                Reason = string.IsNullOrWhiteSpace(answer.Reason) ? "denied by the portal" : answer.Reason.Trim(),
            });
        }

        // Packages the portal could not be asked about: its license rules still apply, local exceptions still do not.
        foreach (var item in licenses.Packages.Except(items).Where(i => !i.PolicyExcluded))
        {
            var license = DetectedLicense(item, portalPolicy);
            if (portalPolicy.Evaluate(license) is not { Violates: true } verdict || LicenseSuppressionFor(license) is not null) continue;
            violations.Add(new LicenseViolation
            {
                Ecosystem = item.Ecosystem,
                Package = item.Name,
                ResolvedVersion = item.ResolvedVersion,
                License = license,
                Tier = LicenseTiers.Classify(license, tiers),
                Projects = item.Projects,
                Rule = LicensePolicy.RuleDenyLicense,
                MatchedLicense = verdict.Matched ?? license,
                Reason = $"License {verdict.Matched ?? license} is denied.",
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

    // The policy endpoints say this in the title; an older portal's 404 for an unknown route does not.
    private static bool IsProjectNotFound(string body) => body.Contains("Project not found", StringComparison.OrdinalIgnoreCase);
}
