using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Portal;

/// <summary>The part of the portal's answer to an SBOM import that is shown.</summary>
public sealed record PortalSbomAnswer(
    Guid ScanId, Guid ProjectId, string ProjectSlug, string Branch, bool BaselineMoved, PortalSbomCounts Counts, IReadOnlyList<string>? Warnings);

public sealed record PortalSbomCounts(int Components, int Imported);

public sealed class PortalSbomException(string message) : Exception(message);

/// <summary>
/// Sends an SBOM to the portal. It makes one kind of request and reads nothing, so that it works with a vendor key, which may do
/// nothing else.
/// </summary>
public static class PortalSbomPush
{
    /// <summary>The portal to send to, from the same options and environment variables as a scan.</summary>
    public static PortalContext Resolve(ScanOptions opts, string target, string? commitSha, ScanDependencies deps)
    {
        var warnings = new List<string>();
        var portal = PortalContext.Resolve(opts, target, commitSha, deps.GetEnvironmentVariable, warnings)
            ?? throw new PortalSbomException(warnings.Count > 0 ? PortalSync.WithoutFallback(warnings[0])
                : "no portal to send to: set --portal-url and --api-key, or TROMBA_PORTAL_URL and TROMBA_API_KEY");

        // A scan may guess the project from the folder. Here the folder is the vendor's and the project is the customer's.
        return portal.ProjectSlugSource is "--portal-project" or "TROMBA_PORTAL_PROJECT" ? portal
            : throw new PortalSbomException("which project is this SBOM for? Set --portal-project or TROMBA_PORTAL_PROJECT to the name your customer gave you");
    }

    /// <summary>A CycloneDX SBOM without findings, from a scan that asks no portal and no advisory source.</summary>
    public static async Task<byte[]> GenerateAsync(ScanOptions opts, ScanDependencies deps, Action<string> verbose, CancellationToken ct)
    {
        opts.NoPortal = true;
        opts.LicensesOnly = true;
        var outcome = await ScanPipeline.ExecuteAsync(opts, deps, verbose, ct).ConfigureAwait(false);
        if (outcome.FatalError is { } fatal) throw new PortalSbomException(fatal);

        foreach (var warning in outcome.Warnings) verbose(TerminalText.Sanitize(warning));
        if (outcome.Report.AssessmentStatus != AssessmentStatuses.Complete)
        {
            var why = string.Join("; ", outcome.Report.OperationalErrors.Take(3).Select(e => $"[{e.Code}] {e.Scope}: {e.Message}"));
            throw new PortalSbomException("the SBOM would be incomplete, so nothing was sent" + (why.Length > 0 ? $": {why}" : "")
                + $". Run '{ToolInfo.Name} doctor' to see what is missing");
        }

        return ReportFormats.Render(outcome.FullReport(), ReportFormats.CycloneDx, new RenderSettings { SbomClean = true }, outcome.Occurrences);
    }

    public static async Task<PortalSbomAnswer> PushAsync(
        PortalContext portal, byte[] sbom, string fileName, string? productVersion, ScanOptions opts, ScanDependencies deps, CancellationToken ct)
    {
        using var http = ScanPipeline.CreateHttpClient(deps);
        var timeout = ScanPipeline.PortalTimeout(opts);

        HttpContent Form()
        {
            var form = new MultipartFormDataContent();
            void Field(string name, string value) => form.Add(new StringContent(value, Encoding.UTF8), name);
            Field("projectSlug", portal.ProjectSlug);
            Field("branch", portal.Branch);
            Field("commitSha", portal.CommitSha);
            if (productVersion is not null) Field("productVersion", productVersion);
            var file = new ByteArrayContent(sbom);
            file.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            form.Add(file, "file", fileName);
            return form;
        }

        try
        {
            var (status, body) = await PortalClient.PostAsync(
                http, new Uri(portal.BaseUri, "api/v1/sbom-imports"), portal.ApiKey, Form, timeout, deps.Delay, ct).ConfigureAwait(false);
            if (status != HttpStatusCode.Created) throw new PortalSbomException($"the portal did not accept the SBOM (HTTP {(int)status}){Reason(status, body, portal)}");
            return JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalSbomAnswer) is { ProjectSlug: not null, Branch: not null, Counts: not null } answer
                ? answer : throw new PortalSbomException("the portal gave an unexpected answer");
        }
        catch (JsonException)
        {
            throw new PortalSbomException("the portal gave an unexpected answer");
        }
        catch (Exception ex) when (ex is HttpRequestException or TimeoutException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new PortalSbomException($"portal unreachable at {portal.BaseUri} ({(ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message)})");
        }
    }

    private static string Reason(HttpStatusCode status, string body, PortalContext portal)
    {
        if (status == HttpStatusCode.Unauthorized) return ": check --api-key or TROMBA_API_KEY. The key may be expired or revoked";

        var text = "";
        try
        {
            using var problem = JsonDocument.Parse(body);
            if (problem.RootElement is { ValueKind: JsonValueKind.Object } root)
            {
                var parts = new List<string>();
                if (root.TryGetProperty("detail", out var detail) && detail.ValueKind == JsonValueKind.String) parts.Add(detail.GetString()!);
                if (root.TryGetProperty("errors", out var errors) && errors.ValueKind == JsonValueKind.Object)
                {
                    parts.AddRange(errors.EnumerateObject().Where(e => e.Value.ValueKind == JsonValueKind.Array)
                        .SelectMany(e => e.Value.EnumerateArray()).Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
                }
                text = string.Join(" ", parts);
            }
        }
        catch (JsonException)
        {
            // A proxy can answer with a page. The status says enough.
        }

        text = TerminalText.Truncate(TerminalText.Sanitize(text.Replace(portal.ApiKey, "[redacted]", StringComparison.Ordinal)), 600);
        return text.Length > 0 ? $": {text}" : "";
    }
}
