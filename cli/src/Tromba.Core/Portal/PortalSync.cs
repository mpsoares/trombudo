using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Config;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Portal;

public sealed record PortalSyncRequest(string Branch, bool Submit, IReadOnlyList<PortalLocalSuppression> Rules);

/// <param name="State">NotRequested, Pending, Approved or Rejected.</param>
public sealed record PortalSyncRule(string TargetValue, string State);

public sealed record PortalSyncPackageDecision(string Ecosystem, string NamePattern, string? VersionPattern, string Decision, string Scope);

public sealed record PortalSyncLicense(string Ecosystem, string NamePattern, string? VersionPattern, string LicenseId);

public sealed record PortalSyncAnswer(
    int Requested,
    IReadOnlyList<PortalSyncRule?>? Rules,
    IReadOnlyList<PortalSyncPackageDecision>? PackageDecisions,
    IReadOnlyList<PortalSyncLicense>? LicenseIdentifications);

/// <param name="Rules">Every rule of the repository. State is null when the rule cannot be sent, and WhyNot says why.</param>
/// <param name="Cached">Whether scans have a copy of the policy to use when the portal cannot be reached.</param>
public sealed record PortalSyncResult(
    PortalContext Portal, PortalEffectivePolicy Policy, PortalSyncAnswer Answer, IReadOnlyList<(string Label, string? State, string? WhyNot)> Rules,
    string File, bool Changed, bool Cached);

/// <summary>The sync could not be done. Nothing in the repository was changed.</summary>
public sealed class PortalSyncException(string message) : Exception(message);

/// <summary>
/// Copies the portal's decisions into the repository for people to read, and compares the repository's own rules with them. Scans
/// ask the portal and never read the copy, because anyone who can change the repository can change it.
/// </summary>
public static class PortalSync
{
    public const string FileName = "portal-policy.yaml";

    public static async Task<PortalSyncResult> RunAsync(ScanOptions opts, ScanDependencies deps, bool push, Action<string> verbose, CancellationToken ct)
    {
        var target = Path.GetFullPath(opts.Target);
        if (!Directory.Exists(target) && !File.Exists(target)) throw new PortalSyncException($"target \"{opts.Target}\" is not accessible");

        ScanPipeline.ApplyCacheEnvironment(opts, deps.GetEnvironmentVariable);
        var located = RepoConfig.Locate(opts.Target, opts.ConfigPath);
        if (located.Path is not null) ConfigMerger.Apply(opts, located.Load(), located.Path);
        ScanPipeline.ApplyDefaultCache(opts, deps, verbose);

        var warnings = new List<string>();
        var portal = PortalContext.Resolve(opts, target, null, deps.GetEnvironmentVariable, warnings)
            ?? throw new PortalSyncException(warnings.Count > 0 ? WithoutFallback(warnings[0])
                : "sync needs a portal: set --portal-url and --api-key, or TROMBA_PORTAL_URL and TROMBA_API_KEY");

        var now = deps.Clock();
        using var http = ScanPipeline.CreateHttpClient(deps);
        var timeout = ScanPipeline.PortalTimeout(opts);
        var cache = ScanPipeline.PolicyCache(opts, deps, portal, verbose);
        var fetched = await PortalClient.FetchPolicyAsync(portal, http, timeout, cache, verbose, ct, deps.Delay).ConfigureAwait(false);
        if (fetched.ProjectMissing)
        {
            throw new PortalSyncException($"portal project \"{portal.ProjectSlug}\" does not exist (slug from {portal.ProjectSlugSource}). " +
                "Create it in the portal, or pass the right slug with --portal-project");
        }
        if (fetched.Degraded || fetched.Policy is null) throw new PortalSyncException(WithoutFallback(fetched.Warning ?? "the portal gave no policy"));

        var rules = PortalClient.MapRules(opts.Suppressions, opts.LicenseConfig?.Allow, now, r => r.Id.Trim())
            .Select(r => r.Rule is { } rule && (rule.TargetValue.Length > 300 || rule.Justification.Length > 2000)
                ? (Rule: null, r.Label, WhyNot: "longer than the portal accepts") : r).ToList();
        var sent = rules.Where(r => r.Rule is not null).Select(r => r.Rule!).ToList();
        var answer = await PortalClient.SyncRulesAsync(portal, new(portal.Branch, push, sent), http, timeout, ct, deps.Delay).ConfigureAwait(false);

        var states = new Queue<string>(answer.Rules!.Select(r => r!.State));
        var compared = rules.Select(r => (r.Label, r.Rule is null ? null : states.Dequeue(), r.WhyNot)).ToList();
        var (file, changed) = Write(target, portal, Render(portal, fetched.Policy, answer));
        return new(portal, fetched.Policy, answer, compared, file, changed, cache is not null);
    }

    internal static string WithoutFallback(string warning) => warning.Split("; continuing", 2)[0];

    private static (string File, bool Changed) Write(string target, PortalContext portal, string text)
    {
        // The nearest settings folder wins, so a new one below the repository's would hide its rules from scans.
        var folder = Path.GetDirectoryName(RepoConfig.Locate(target, null).Path) ?? Path.Combine(portal.RepoRoot!, ".tromba");
        RepoConfig.CheckFolder(folder);
        var file = Path.Combine(folder, FileName);
        if (File.Exists(file) && File.ReadAllText(file) == text) return (file, false);
        Directory.CreateDirectory(folder);
        AtomicFile.WriteText(file, text);
        return (file, true);
    }

    /// <summary>In a fixed order and without the time, so that the file changes only when a decision does.</summary>
    private static string Render(PortalContext portal, PortalEffectivePolicy policy, PortalSyncAnswer answer)
    {
        var text = new StringBuilder("""
            # Written by `tromba sync` from the portal. Do not edit it: the next sync replaces it.
            # It is for reading only. Scans never use this file; they ask the portal.

            """.ReplaceLineEndings("\n"));
        static string Value(string? s) => YamlParser.FormatScalar(TerminalText.Sanitize(s));
        static string Package(string ecosystem, string name, string? version) => $"{ecosystem}:{name}{(version is null ? "" : "@" + version)}";

        void Section<T>(string name, IEnumerable<T> items, params (string Key, Func<T, string?> Get)[] fields)
        {
            var lines = items.Select(item => "  - " + string.Join("\n    ", fields.Select(f => $"{f.Key}: {Value(f.Get(item))}")) + "\n")
                .Order(StringComparer.Ordinal).ToList();
            text.Append(name).Append(lines.Count == 0 ? ": []\n" : ":\n").AppendJoin("", lines);
        }

        text.Append("project: ").Append(Value(portal.ProjectSlug)).Append('\n');
        Section("license_rules", policy.LicenseRules, ("license", r => r.SpdxId), ("decision", r => r.Decision), ("scope", r => r.Scope));
        Section("suppressions", policy.Suppressions, ("target", s => s.TargetValue), ("type", s => s.TargetType), ("reason_type", s => s.ReasonType),
            ("reason", s => s.Justification), ("expires", s => s.ExpiresAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture)),
            ("scope", s => s.Scope));
        Section("package_decisions", answer.PackageDecisions ?? [], ("package", d => Package(d.Ecosystem, d.NamePattern, d.VersionPattern)),
            ("decision", d => d.Decision), ("scope", d => d.Scope));
        Section("license_identifications", answer.LicenseIdentifications ?? [], ("package", d => Package(d.Ecosystem, d.NamePattern, d.VersionPattern)),
            ("license", d => d.LicenseId));
        return text.ToString();
    }
}

public static partial class PortalClient
{
    /// <summary>Asks what was decided on each rule and, with <c>Submit</c>, requests the ones the portal does not know.</summary>
    internal static async Task<PortalSyncAnswer> SyncRulesAsync(
        PortalContext context, PortalSyncRequest request, HttpClient http, TimeSpan timeout, CancellationToken ct,
        Func<TimeSpan, CancellationToken, Task>? delay)
    {
        var uri = new Uri(context.BaseUri, $"api/v1/policy/sync?project={Uri.EscapeDataString(context.ProjectSlug)}");
        try
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(request, PortalJsonContext.Default.PortalSyncRequest);
            var (status, body, _) = await PostWithApiKeyAsync(http, uri, context.ApiKey, json, timeout, delay, ct).ConfigureAwait(false);
            if (status != HttpStatusCode.OK)
            {
                var why = TerminalText.Truncate(TerminalText.Sanitize(body), 300);
                throw new PortalSyncException($"the portal refused the rules (HTTP {(int)status}){(why.Length > 0 ? ": " + why : "")}");
            }

            var answer = JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalSyncAnswer);
            if (answer?.Rules?.Count == request.Rules.Count
                && answer.Rules.All(r => r is { State: "NotRequested" or "Pending" or "Approved" or "Rejected" })) return answer;
        }
        catch (JsonException)
        {
            // Reported below.
        }
        catch (Exception ex) when (ex is HttpRequestException or TimeoutException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new PortalSyncException($"portal unreachable at {context.BaseUri} ({(ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message)})");
        }

        throw new PortalSyncException("the portal gave an unexpected answer");
    }
}
