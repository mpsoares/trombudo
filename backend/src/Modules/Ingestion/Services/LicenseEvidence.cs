using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// The canonical compliance obligations, sent by a scan or derived from a package's SPDX expression. The set is closed: an unknown
/// obligation is a client error rather than something to store, so the Licenses view and the notices report only ever show
/// obligations the portal can explain.
/// </summary>
public static partial class LicenseObligations
{
    public const string Attribution = "attribution";
    public const string IncludeNotice = "include-notice";
    public const string DiscloseSource = "disclose-source";
    public const string DynamicLinking = "dynamic-linking";
    public const string NetworkCopyleft = "network-copyleft";
    public const string CommercialReview = "commercial-review";
    public const string ManualReview = "manual-review";

    /// <summary>Canonical order, from the lightest duty to the ones that need a person to decide.</summary>
    public static IReadOnlyList<(string Id, string Meaning)> All { get; } =
    [
        (Attribution, "Reproduce the copyright notice and license text in distributions and third-party notices."),
        (IncludeNotice, "Preserve the upstream NOTICE file attributions, as Apache-2.0 requires."),
        (DiscloseSource, "Make the source code, and any modifications, available. Applies to copyleft licenses."),
        (DynamicLinking, "Allow the library to be relinked or replaced by the user (LGPL)."),
        (NetworkCopyleft, "Provide source to users who interact with the software over a network (AGPL, SSPL)."),
        (CommercialReview, "Source-available, non-OSI or vendor-specific terms. Legal review needed before use or redistribution."),
        (ManualReview, "License metadata is missing or not recognised. Someone has to look at the package."),
    ];

    private static readonly Dictionary<string, int> Order = All
        .Select((o, i) => (o.Id, i))
        .ToDictionary(x => x.Id, x => x.i, StringComparer.Ordinal);

    public static bool TryParse(string? text, out string obligation)
    {
        var id = text?.Trim().ToLowerInvariant().Replace('_', '-');
        if (id is not null && Order.ContainsKey(id))
        {
            obligation = id;
            return true;
        }

        obligation = string.Empty;
        return false;
    }

    public static int Rank(string obligation) => Order.GetValueOrDefault(obligation, int.MaxValue);
}

public sealed record NormalizedLicenseText(string Sha256, string Content, int SizeBytes);

public sealed record NormalizedCuration(
    LicenseCurationStatus Status,
    string? DetectedLicense,
    string? DetectedSource,
    string? Rule,
    string? RuleVersion,
    string? Catalog,
    string? Replacement,
    string? When,
    string? Reason,
    string? Author,
    string? Reference,
    DateOnly? ReviewBy,
    DateOnly? Expires);

public sealed record NormalizedLicenseEvidence(
    string? LicenseSource,
    string[]? Obligations,
    NormalizedCuration? Curation,
    NormalizedLicenseText? LicenseText,
    NormalizedLicenseText? NoticeText,
    int OversizedTexts);

/// <summary>
/// Validates and normalizes the license evidence the CLI uploads for a package. Everything here is information for reviewers:
/// no score, SLA, alert or policy decision reads it.
/// </summary>
public static class LicenseEvidence
{
    /// <summary>One license or notice text. The longest standard text (GPL-3.0) is about 35 KB, so this leaves a wide margin.</summary>
    public const int MaxTextBytes = 256 * 1024;

    /// <summary>Distinct new text in one upload. Texts past this are left out and counted, so a scan can never fill the database.</summary>
    public const int MaxTotalTextBytes = 8 * 1024 * 1024;

    private const int MaxObligationEntries = 32;

    private static readonly string[] CurationWhenValues = ["unknown-only", "always"];

    public static IEnumerable<(string Field, string Message)> Validate(ScanPackageInput package)
    {
        if (package.Obligations is { } obligations)
        {
            if (obligations.Count > MaxObligationEntries)
            {
                yield return ("Obligations", $"Obligations must have at most {MaxObligationEntries} entries.");
            }
            else
            {
                for (var i = 0; i < obligations.Count; i++)
                {
                    if (!LicenseObligations.TryParse(obligations[i], out _))
                    {
                        yield return ($"Obligations[{i}]",
                            $"Obligation must be one of: {string.Join(", ", LicenseObligations.All.Select(o => o.Id))}.");
                    }
                }
            }
        }

        if (package.Curation is not { } c)
        {
            yield break;
        }

        if (!TryParseStatus(c.Status, out _))
        {
            yield return ("Curation.Status", "Status must be one of: curated, preserved, conflict, overdue, expired.");
        }

        if (!string.IsNullOrWhiteSpace(c.ReviewBy) && !TryParseDate(c.ReviewBy, out _))
        {
            yield return ("Curation.ReviewBy", "ReviewBy must be a date in YYYY-MM-DD format.");
        }

        if (!string.IsNullOrWhiteSpace(c.Expires) && !TryParseDate(c.Expires, out _))
        {
            yield return ("Curation.Expires", "Expires must be a date in YYYY-MM-DD format.");
        }

        if (!string.IsNullOrWhiteSpace(c.When)
            && !CurationWhenValues.Contains(c.When.Trim().ToLowerInvariant()))
        {
            yield return ("Curation.When", "When must be one of: unknown-only, always.");
        }
    }

    /// <summary>Returns null when the upload carried no evidence for this package.</summary>
    public static NormalizedLicenseEvidence? Normalize(ScanPackageInput package)
    {
        var obligations = package.Obligations is { Count: > 0 }
            ? package.Obligations
                .Select(o => LicenseObligations.TryParse(o, out var id) ? id : null)
                .Where(id => id is not null)
                .Select(id => id!)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(LicenseObligations.Rank)
                .ToArray()
            : null;

        NormalizedCuration? curation = null;
        if (package.Curation is { } c && TryParseStatus(c.Status, out var status))
        {
            curation = new NormalizedCuration(
                status,
                Bound(c.DetectedLicense, 200),
                Bound(c.DetectedSource, 40),
                Bound(c.Package, 500),
                Bound(c.Version, 100),
                Bound(c.Catalog, 300),
                Bound(c.Replacement, 200),
                string.IsNullOrWhiteSpace(c.When) ? null : c.When.Trim().ToLowerInvariant(),
                Bound(c.Reason, 1000),
                Bound(c.Author, 200),
                Bound(c.Reference, 200),
                TryParseDate(c.ReviewBy, out var reviewBy) ? reviewBy : null,
                TryParseDate(c.Expires, out var expires) ? expires : null);
        }

        var licenseText = NormalizeText(package.LicenseText, out var licenseTooLarge);
        var noticeText = NormalizeText(package.NoticeText, out var noticeTooLarge);
        var source = Bound(package.LicenseSource, 40);

        if (source is null && obligations is null && curation is null && licenseText is null && noticeText is null
            && !licenseTooLarge && !noticeTooLarge)
        {
            return null;
        }

        return new NormalizedLicenseEvidence(source, obligations, curation, licenseText, noticeText,
            (licenseTooLarge ? 1 : 0) + (noticeTooLarge ? 1 : 0));
    }

    /// <summary>
    /// Combines two entries for the same package in one upload. The curation that most needs attention wins and obligations are
    /// unioned, so combining can never make a package look more compliant than either entry did.
    /// </summary>
    public static NormalizedLicenseEvidence? Merge(NormalizedLicenseEvidence? a, NormalizedLicenseEvidence? b)
    {
        if (a is null) return b;
        if (b is null) return a;

        var obligations = a.Obligations is null && b.Obligations is null
            ? null
            : (a.Obligations ?? []).Concat(b.Obligations ?? []).Distinct(StringComparer.Ordinal).OrderBy(LicenseObligations.Rank).ToArray();

        var curation = (a.Curation, b.Curation) switch
        {
            (null, var only) => only,
            (var only, null) => only,
            (var x, var y) => AttentionRank(y!.Status) > AttentionRank(x!.Status) ? y : x
        };

        return new NormalizedLicenseEvidence(
            a.LicenseSource ?? b.LicenseSource,
            obligations,
            curation,
            a.LicenseText ?? b.LicenseText,
            a.NoticeText ?? b.NoticeText,
            a.OversizedTexts + b.OversizedTexts);
    }

    private static int AttentionRank(LicenseCurationStatus status) => status switch
    {
        LicenseCurationStatus.Conflict => 5,
        LicenseCurationStatus.Expired => 4,
        LicenseCurationStatus.Overdue => 3,
        LicenseCurationStatus.Curated => 2,
        _ => 1
    };

    /// <summary>
    /// Line endings are normalized and trailing whitespace trimmed, so the same text from Windows and Linux hashes alike. NUL
    /// characters, which PostgreSQL cannot store, and invalid UTF-16 are removed. A text over <see cref="MaxTextBytes"/> is not
    /// stored: cutting a license in half would be worse than having none.
    /// </summary>
    public static NormalizedLicenseText? NormalizeText(string? text, out bool tooLarge)
    {
        tooLarge = false;
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var cleaned = text.Replace("\0", string.Empty).Replace("\r\n", "\n").Replace('\r', '\n').TrimStart('﻿').TrimEnd();
        if (cleaned.Length == 0)
        {
            return null;
        }

        var bytes = Encoding.UTF8.GetBytes(cleaned); // lone surrogates become U+FFFD here
        if (bytes.Length > MaxTextBytes)
        {
            tooLarge = true;
            return null;
        }

        var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        return new NormalizedLicenseText(hash, Encoding.UTF8.GetString(bytes), bytes.Length);
    }

    public static bool TryParseStatus(string? text, out LicenseCurationStatus status)
    {
        switch (text?.Trim().ToLowerInvariant())
        {
            case "curated": status = LicenseCurationStatus.Curated; return true;
            case "preserved": status = LicenseCurationStatus.Preserved; return true;
            case "conflict": status = LicenseCurationStatus.Conflict; return true;
            case "overdue": status = LicenseCurationStatus.Overdue; return true;
            case "expired": status = LicenseCurationStatus.Expired; return true;
            default: status = default; return false;
        }
    }

    private static bool TryParseDate(string? text, out DateOnly date) =>
        DateOnly.TryParseExact(text?.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out date);

    private static string? Bound(string? text, int max)
    {
        var trimmed = text?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        return trimmed.Length > max ? trimmed[..max] : trimmed;
    }
}
