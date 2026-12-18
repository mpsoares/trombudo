using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Render;

namespace Tromba.Engine;

/// <summary>Extracted third-party legal/attribution metadata for one resolved package version.</summary>
public sealed class PackageLicenseDetails
{
    public string? License { get; set; }
    public string? LicenseSource { get; set; }
    public string? Authors { get; set; }
    public string? Copyright { get; set; }
    public string? ProjectUrl { get; set; }
    public string? RepositoryUrl { get; set; }
    public string? LicenseUrl { get; set; }
    public string? LicenseText { get; set; }
    public string? NoticeText { get; set; }

    public void MergeFrom(PackageLicenseDetails? other)
    {
        if (other is null)
        {
            return;
        }

        if (ShouldReplaceLicense(License, other.License))
        {
            License = other.License;
            LicenseSource = other.LicenseSource;
        }

        Authors ??= other.Authors;
        Copyright ??= other.Copyright;
        ProjectUrl ??= other.ProjectUrl;
        RepositoryUrl ??= other.RepositoryUrl;
        LicenseUrl ??= other.LicenseUrl;
        LicenseText ??= other.LicenseText;
        NoticeText ??= other.NoticeText;
    }

    private static bool ShouldReplaceLicense(string? current, string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(current) || LicenseTiers.IsUnknownMarker(current))
        {
            return !LicenseTiers.IsUnknownMarker(candidate) || string.IsNullOrWhiteSpace(current)
                || (current.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) && !candidate.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }
}

/// <summary>Canonical compliance obligations derived from an SPDX license expression.</summary>
public static class LicenseObligations
{
    public const string Attribution = "attribution";
    public const string IncludeNotice = "include-notice";
    public const string DiscloseSource = "disclose-source";
    public const string DynamicLinking = "dynamic-linking";
    public const string NetworkCopyleft = "network-copyleft";
    public const string CommercialReview = "commercial-review";
    public const string ManualReview = "manual-review";

    public static readonly IReadOnlyList<string> All =
        [NetworkCopyleft, DiscloseSource, DynamicLinking, CommercialReview, ManualReview, IncludeNotice, Attribution];

    private static readonly HashSet<string> PublicDomainNoAttribution = new(StringComparer.Ordinal)
    {
        "UNLICENSE", "CC0-1.0", "0BSD", "MIT-0", "WTFPL",
    };

    private static readonly HashSet<string> NoticeFileLicenses = new(StringComparer.Ordinal)
    {
        "APACHE-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "UPL-1.0", "MS-PL", "MS-RL",
    };

    private static readonly HashSet<string> CommercialOrSourceAvailable = new(StringComparer.Ordinal)
    {
        "BUSL-1.1", "ELASTIC-2.0", "SSPL-1.0", "MS-NET-LIBRARY", "POLYFORM-NONCOMMERCIAL-1.0.0",
        "POLYFORM-SMALL-BUSINESS-1.0.0", "FSL-1.1-MIT", "FSL-1.1-ALV2", "COMMONS-CLAUSE",
    };

    public static string Describe(string obligation) => obligation switch
    {
        Attribution => "Reproduce copyright notice and license text in distribution / third-party notices",
        IncludeNotice => "Preserve upstream NOTICE file attributions in distributions",
        DiscloseSource => "Make source code (or modifications) available under the license terms",
        DynamicLinking => "Allow recipients to relink or replace the library (or provide source)",
        NetworkCopyleft => "Provide source code to users interacting with the software over a network",
        CommercialReview => "Source-available, non-OSI, or vendor-specific terms require legal review",
        ManualReview => "License could not be identified automatically; verify package license manually",
        _ => obligation,
    };

    /// <summary>
    /// Computes obligations for an SPDX expression. For <c>OR</c>, picks the branch with the lightest compliance burden;
    /// for <c>AND</c>, unions the obligations of every branch.
    /// </summary>
    public static List<string> For(string? expression, string tier, IReadOnlyDictionary<string, string>? tiers = null)
    {
        var set = Eval((expression ?? "").Trim(), 0, tiers, tier);
        return All.Where(set.Contains).ToList();
    }

    private static HashSet<string> Eval(string s, int depth, IReadOnlyDictionary<string, string>? tiers, string? singleTier = null)
    {
        if (depth > 64)
        {
            return [ManualReview];
        }

        s = LicenseTiers.StripOuterParens(s.Trim());
        if (s.Length == 0)
        {
            return [ManualReview];
        }

        if (LicenseTiers.SplitTopLevel(s, "OR") is { Count: > 1 } ors)
        {
            return ors.Select(p => Eval(p, depth + 1, tiers)).MinBy(BurdenScore)!;
        }

        if (LicenseTiers.SplitTopLevel(s, "AND") is { Count: > 1 } ands)
        {
            var union = new HashSet<string>(StringComparer.Ordinal);
            foreach (var part in ands)
            {
                union.UnionWith(Eval(part, depth + 1, tiers));
            }

            return union;
        }

        var canon = LicensePolicy.Canon(s);
        var with = canon.IndexOf(" WITH ", StringComparison.Ordinal);
        var baseId = with > 0 ? canon[..with] : canon;
        var res = new HashSet<string>(StringComparer.Ordinal);
        var proprietary = (singleTier ?? LicenseTiers.Classify(s, tiers)) == LicenseTiers.Proprietary;
        if (baseId.StartsWith("LICENSEREF-", StringComparison.Ordinal))
            return proprietary ? [CommercialReview] : [CommercialReview, ManualReview];
        if (baseId == "UNLICENSED" || baseId.StartsWith("SEE LICENSE", StringComparison.Ordinal))
            return [CommercialReview, ManualReview];
        if (proprietary) res.Add(CommercialReview);

        if (PublicDomainNoAttribution.Contains(baseId))
        {
            return res;
        }

        if (CommercialOrSourceAvailable.Contains(baseId))
        {
            res.Add(CommercialReview);
            if (baseId == "SSPL-1.0")
            {
                res.Add(NetworkCopyleft);
                res.Add(DiscloseSource);
            }

            res.Add(Attribution);
            return res;
        }

        var leafTier = LicenseTiers.Classify(s);
        if (leafTier == LicenseTiers.Unknown)
        {
            res.Add(ManualReview);
            return res;
        }

        res.Add(Attribution);
        if (NoticeFileLicenses.Contains(baseId))
        {
            res.Add(IncludeNotice);
        }

        if (baseId.StartsWith("AGPL-", StringComparison.Ordinal))
        {
            res.Add(NetworkCopyleft);
            res.Add(DiscloseSource);
        }
        else if (baseId.StartsWith("LGPL-", StringComparison.Ordinal))
        {
            res.Add(DynamicLinking);
            res.Add(DiscloseSource);
        }
        else if (leafTier is LicenseTiers.WeakCopyleft or LicenseTiers.StrongCopyleft)
        {
            res.Add(DiscloseSource);
        }

        return res;
    }

    private static int BurdenScore(HashSet<string> s)
    {
        var score = 0;
        if (s.Contains(NetworkCopyleft)) score += 1000;
        if (s.Contains(CommercialReview)) score += 500;
        if (s.Contains(ManualReview)) score += 400;
        if (s.Contains(DiscloseSource)) score += 100;
        if (s.Contains(DynamicLinking)) score += 50;
        if (s.Contains(IncludeNotice)) score += 10;
        if (s.Contains(Attribution)) score += 1;
        return score;
    }
}

/// <summary>
/// Conservative text classifier for packaged <c>LICENSE</c> files (used when a package specifies
/// <c>&lt;license type="file"&gt;</c> or omits an SPDX identifier). Matches only unambiguous standard clauses
/// so proprietary or custom licenses are never misclassified as permissive.
/// </summary>
public static class LicenseTextClassifier
{
    public static string? Identify(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var norm = NormalizeWhitespace(text);
        if (norm.Length < 40)
        {
            return null;
        }

        if (Contains(norm, "Apache License") && Contains(norm, "Version 2.0, January 2004"))
        {
            return "Apache-2.0";
        }

        if (Contains(norm, "Mozilla Public License Version 2.0") || Contains(norm, "Mozilla Public License, v. 2.0"))
        {
            return "MPL-2.0";
        }

        if (Contains(norm, "GNU AFFERO GENERAL PUBLIC LICENSE") && Contains(norm, "Version 3, 19 November 2007"))
        {
            return "AGPL-3.0-only";
        }

        if (Contains(norm, "GNU LESSER GENERAL PUBLIC LICENSE"))
        {
            if (Contains(norm, "Version 3, 29 June 2007")) return "LGPL-3.0-only";
            if (Contains(norm, "Version 2.1, February 1999")) return "LGPL-2.1-only";
        }

        if (Contains(norm, "GNU GENERAL PUBLIC LICENSE"))
        {
            if (Contains(norm, "Version 3, 29 June 2007")) return "GPL-3.0-only";
            if (Contains(norm, "Version 2, June 1991")) return "GPL-2.0-only";
        }

        if (Contains(norm, "Permission is hereby granted, free of charge, to any person obtaining a copy")
            && Contains(norm, "without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense"))
        {
            return "MIT";
        }

        if (Contains(norm, "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted")
            && Contains(norm, "THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS ALL WARRANTIES"))
        {
            return "ISC";
        }

        if (Contains(norm, "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met"))
        {
            if (Contains(norm, "Neither the name of") || Contains(norm, "may be used to endorse or promote products derived from this software without specific prior written permission"))
            {
                return "BSD-3-Clause";
            }

            if (Contains(norm, "Redistributions of source code must retain the above copyright notice")
                && Contains(norm, "Redistributions in binary form must reproduce the above copyright notice"))
            {
                return "BSD-2-Clause";
            }
        }

        if (Contains(norm, "This is free and unencumbered software released into the public domain")
            && Contains(norm, "unlicense.org"))
        {
            return "Unlicense";
        }

        if (Contains(norm, "CC0 1.0 Universal") && Contains(norm, "Public Domain Dedication"))
        {
            return "CC0-1.0";
        }

        if (Contains(norm, "MICROSOFT SOFTWARE LICENSE TERMS") && Contains(norm, ".NET LIBRARY"))
        {
            return "MS-NET-LIBRARY";
        }

        return null;
    }

    /// <summary>Extracts the first copyright notice line (e.g. <c>Copyright (c) 2024 Acme</c>) from license text.</summary>
    public static string? ExtractCopyright(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        foreach (var raw in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').Take(40))
        {
            var line = raw.Trim().TrimStart('*', '#', '/', ' ', '\t').Trim();
            if (line.Length is < 8 or > 200)
            {
                continue;
            }

            if (line.StartsWith("Copyright", StringComparison.OrdinalIgnoreCase)
                || line.StartsWith("©", StringComparison.Ordinal)
                || line.StartsWith("(c)", StringComparison.OrdinalIgnoreCase))
            {
                // Skip boilerplate template placeholders inside license texts (e.g. "Copyright [yyyy] [name of copyright owner]").
                if (line.Contains("[yyyy]", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("<year>", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("<owner>", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("copyright holder", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                return line;
            }
        }

        return null;
    }

    private static bool Contains(string haystack, string needle) =>
        haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);

    private static string NormalizeWhitespace(string text)
    {
        var sb = new StringBuilder(Math.Min(text.Length, 8192));
        var prevSpace = false;
        var limit = Math.Min(text.Length, 16384);
        for (var i = 0; i < limit; i++)
        {
            var c = text[i];
            if (char.IsWhiteSpace(c))
            {
                if (!prevSpace)
                {
                    sb.Append(' ');
                    prevSpace = true;
                }
            }
            else
            {
                sb.Append(c);
                prevSpace = false;
            }
        }

        return sb.ToString();
    }
}

/// <summary>
/// Local package metadata readers (zero network, XXE-safe, size-bounded, path-traversal guarded) for NuGet
/// <c>.nuspec</c> + packaged license/notice files and npm/pnpm/Yarn <c>node_modules</c> directories.
/// </summary>
public static class LocalPackageMetadataReader
{
    private const int MaxTextBytes = 64 * 1024;
    private static readonly string[] LicenseFileNames = ["LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt", "LICENCE.md", "COPYING", "COPYING.txt"];
    private static readonly string[] NoticeFileNames = ["NOTICE", "NOTICE.txt", "NOTICE.md"];

    public static PackageLicenseDetails? ReadNuspec(IReadOnlyList<string> candidates)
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
            if (meta is null)
            {
                continue;
            }

            string? Elem(string local) => meta.Elements().FirstOrDefault(e => e.Name.LocalName == local)?.Value.Trim() is { Length: > 0 } v ? v : null;
            var dir = Path.GetDirectoryName(Path.GetFullPath(path));

            var details = new PackageLicenseDetails
            {
                Authors = Elem("authors") ?? Elem("owners"),
                Copyright = Elem("copyright"),
                ProjectUrl = SafeHttpUrl(Elem("projectUrl")),
                RepositoryUrl = NormalizeRepoUrl(meta.Elements().FirstOrDefault(e => e.Name.LocalName == "repository")?.Attribute("url")?.Value),
                LicenseUrl = SafeHttpUrl(Elem("licenseUrl")),
            };

            var lic = meta.Elements().FirstOrDefault(e => e.Name.LocalName == "license");
            if (lic is not null)
            {
                var val = lic.Value.Trim();
                if (string.Equals((string?)lic.Attribute("type"), "file", StringComparison.OrdinalIgnoreCase))
                {
                    details.LicenseText = dir is not null && val.Length > 0 ? ReadContainedFile(dir, val) : null;
                    if (LicenseTextClassifier.Identify(details.LicenseText) is { } detected)
                    {
                        details.License = detected;
                        details.LicenseSource = "license-file";
                    }
                    else
                    {
                        details.License = val.Length > 0 ? "SEE LICENSE IN " + val : "SEE LICENSE FILE";
                        details.LicenseSource = "nuspec";
                    }
                }
                else if (val.Length > 0)
                {
                    details.License = val;
                    details.LicenseSource = "nuspec";
                }
            }

            if (details.License is null && details.LicenseUrl is not null)
            {
                if (LicenseTiers.MapLicenseUrl(details.LicenseUrl) is { } mapped)
                {
                    details.License = mapped;
                    details.LicenseSource = "nuspec";
                }
            }

            if (dir is not null)
            {
                details.LicenseText ??= FindLocalText(dir, LicenseFileNames);
                details.NoticeText = FindLocalText(dir, NoticeFileNames);
                if (details.License is null && LicenseTextClassifier.Identify(details.LicenseText) is { } detected)
                {
                    details.License = detected;
                    details.LicenseSource = "license-file";
                }
            }

            details.Copyright ??= LicenseTextClassifier.ExtractCopyright(details.LicenseText);
            return details;
        }

        return null;
    }

    public static PackageLicenseDetails? ReadNpmPackageDir(IReadOnlyList<string> candidates, string? expectedVersion = null)
    {
        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            if (candidate.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                if (File.Exists(candidate) && ReadNpmZipArchive(candidate, expectedVersion) is { } zipDetails)
                {
                    return zipDetails;
                }

                continue;
            }

            if (!Directory.Exists(candidate))
            {
                continue;
            }

            var pkgJson = Path.Combine(candidate, "package.json");
            if (!File.Exists(pkgJson))
            {
                continue;
            }

            var details = new PackageLicenseDetails();
            try
            {
                using var doc = JsonDocument.Parse(FileUtil.ReadStripped(pkgJson), JsonUtil.DocOptions);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object)
                {
                    if (!string.IsNullOrEmpty(expectedVersion))
                    {
                        var foundVer = JsonUtil.Str(root, "version").Trim();
                        if (foundVer.Length > 0 && !string.Equals(foundVer, expectedVersion, StringComparison.Ordinal))
                        {
                            continue;
                        }
                    }

                    var lic = ReadNpmLicenseField(root);
                    if (!string.IsNullOrWhiteSpace(lic))
                    {
                        details.License = lic;
                        details.LicenseSource = "node_modules";
                    }

                    details.Authors = ReadNpmAuthor(root);
                    details.ProjectUrl = SafeHttpUrl(JsonUtil.Str(root, "homepage"));
                    details.RepositoryUrl = ReadNpmRepository(root);
                }
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                continue;
            }

            details.LicenseText = FindLocalText(candidate, LicenseFileNames);
            details.NoticeText = FindLocalText(candidate, NoticeFileNames);
            if ((details.License is null || LicenseTiers.IsUnknownMarker(details.License))
                && LicenseTextClassifier.Identify(details.LicenseText) is { } detected)
            {
                details.License = detected;
                details.LicenseSource = "license-file";
            }

            details.Copyright ??= LicenseTextClassifier.ExtractCopyright(details.LicenseText);
            return details;
        }

        return null;
    }

    /// <summary>
    /// Reads <c>package.json</c>, <c>LICENSE*</c> and <c>NOTICE*</c> from a Yarn Berry PnP zip archive
    /// (<c>.yarn/cache/*.zip</c>), with bounded decompression (64 KiB per entry).
    /// </summary>
    internal static PackageLicenseDetails? ReadNpmZipArchive(string zipPath, string? expectedVersion = null)
    {
        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            // Locate node_modules/<pkg>/package.json (shortest path under node_modules/).
            ZipArchiveEntry? pkgEntry = null;
            var bestDepth = int.MaxValue;
            foreach (var e in archive.Entries)
            {
                var full = e.FullName.Replace('\\', '/');
                if (!full.EndsWith("/package.json", StringComparison.OrdinalIgnoreCase) && !full.Equals("package.json", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var depth = full.Count(c => c == '/');
                if (depth < bestDepth)
                {
                    bestDepth = depth;
                    pkgEntry = e;
                }
            }

            if (pkgEntry is null)
            {
                return null;
            }

            var pkgBytes = ReadBoundedZipBytes(pkgEntry);
            if (pkgBytes is null)
            {
                return null;
            }

            var details = new PackageLicenseDetails();
            using (var doc = JsonDocument.Parse(pkgBytes, JsonUtil.DocOptions))
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                if (!string.IsNullOrEmpty(expectedVersion))
                {
                    var foundVer = JsonUtil.Str(root, "version").Trim();
                    if (foundVer.Length > 0 && !string.Equals(foundVer, expectedVersion, StringComparison.Ordinal))
                    {
                        return null;
                    }
                }

                var lic = ReadNpmLicenseField(root);
                if (!string.IsNullOrWhiteSpace(lic))
                {
                    details.License = lic;
                    details.LicenseSource = "yarn-cache";
                }

                details.Authors = ReadNpmAuthor(root);
                details.ProjectUrl = SafeHttpUrl(JsonUtil.Str(root, "homepage"));
                details.RepositoryUrl = ReadNpmRepository(root);
            }

            var pkgFull = pkgEntry.FullName.Replace('\\', '/');
            var prefix = pkgFull.Contains('/', StringComparison.Ordinal) ? pkgFull[..(pkgFull.LastIndexOf('/') + 1)] : "";
            details.LicenseText = FindZipText(archive, prefix, LicenseFileNames);
            details.NoticeText = FindZipText(archive, prefix, NoticeFileNames);
            if ((details.License is null || LicenseTiers.IsUnknownMarker(details.License))
                && LicenseTextClassifier.Identify(details.LicenseText) is { } detected)
            {
                details.License = detected;
                details.LicenseSource = "license-file";
            }

            details.Copyright ??= LicenseTextClassifier.ExtractCopyright(details.LicenseText);
            return details;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            return null;
        }
    }

    private static string? FindZipText(ZipArchive archive, string prefix, string[] names)
    {
        foreach (var name in names)
        {
            var target = prefix + name;
            var entry = archive.Entries.FirstOrDefault(e => string.Equals(e.FullName.Replace('\\', '/'), target, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                continue;
            }

            var bytes = ReadBoundedZipBytes(entry);
            if (bytes is null || bytes.Length == 0)
            {
                continue;
            }

            var span = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? bytes.AsSpan(3) : bytes.AsSpan();
            var text = Encoding.UTF8.GetString(span).Trim();
            if (text.Length > 0)
            {
                return text;
            }
        }

        return null;
    }

    private static byte[]? ReadBoundedZipBytes(ZipArchiveEntry entry)
    {
        using var stream = entry.Open();
        using var ms = new MemoryStream();
        var buf = new byte[4096];
        var remaining = MaxTextBytes;
        while (remaining > 0)
        {
            var read = stream.Read(buf, 0, Math.Min(buf.Length, remaining));
            if (read <= 0) break;
            ms.Write(buf, 0, read);
            remaining -= read;
        }

        return ms.Length > 0 ? ms.ToArray() : null;
    }

    internal static string? ReadNpmLicenseField(JsonElement root)
    {
        if (root.TryGetProperty("license", out var l))
        {
            var v = l.ValueKind switch
            {
                JsonValueKind.String => l.GetString(),
                JsonValueKind.Object => JsonUtil.Str(l, "type"),
                _ => null,
            };
            if (!string.IsNullOrWhiteSpace(v))
            {
                return NormalizeLegacyLicense(v);
            }
        }

        if (root.TryGetProperty("licenses", out var ls) && ls.ValueKind == JsonValueKind.Array)
        {
            var types = ls.EnumerateArray()
                .Select(e => e.ValueKind == JsonValueKind.Object ? JsonUtil.Str(e, "type").Trim() : e.ValueKind == JsonValueKind.String ? (e.GetString() ?? "").Trim() : "")
                .Where(s => s.Length > 0)
                .Select(NormalizeLegacyLicense)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (types.Count == 1) return types[0];
            if (types.Count > 1) return "(" + string.Join(" OR ", types) + ")";
        }

        return null;
    }

    /// <summary>Normalizes common legacy non-SPDX npm license strings into canonical SPDX identifiers.</summary>
    public static string NormalizeLegacyLicense(string raw)
    {
        var s = raw.Trim();
        return s.ToUpperInvariant() switch
        {
            "MIT/X11" or "MIT LICENSE" or "THE MIT LICENSE" => "MIT",
            "ISC LICENSE" => "ISC",
            "APACHE 2" or "APACHE 2.0" or "APACHE-2" or "APACHE LICENSE 2.0" or "APACHE LICENSE, VERSION 2.0" or "APACHE V2" => "Apache-2.0",
            "BSD 3-CLAUSE" or "BSD-3" or "NEW BSD" or "MODIFIED BSD" or "BSD 3-CLAUSE LICENSE" => "BSD-3-Clause",
            "BSD 2-CLAUSE" or "BSD-2" or "SIMPLIFIED BSD" or "FREEBSD" or "BSD 2-CLAUSE LICENSE" => "BSD-2-Clause",
            "GPLV2" or "GPL 2" or "GPL 2.0" => "GPL-2.0-only",
            "GPLV2+" => "GPL-2.0-or-later",
            "GPLV3" or "GPL 3" or "GPL 3.0" => "GPL-3.0-only",
            "GPLV3+" => "GPL-3.0-or-later",
            "LGPLV2.1" or "LGPL 2.1" => "LGPL-2.1-only",
            "LGPLV3" or "LGPL 3" or "LGPL 3.0" => "LGPL-3.0-only",
            "AGPLV3" or "AGPL 3" or "AGPL 3.0" => "AGPL-3.0-only",
            "MPL 2.0" or "MPL V2.0" => "MPL-2.0",
            _ => s,
        };
    }

    internal static string? ReadNpmAuthor(JsonElement root)
    {
        static string? PersonName(JsonElement el) => el.ValueKind switch
        {
            JsonValueKind.String => el.GetString()?.Trim() is { Length: > 0 } s ? s : null,
            JsonValueKind.Object => JsonUtil.Str(el, "name").Trim() is { Length: > 0 } n ? n : null,
            _ => null,
        };

        if (root.TryGetProperty("author", out var a) && PersonName(a) is { } authorName)
        {
            return authorName;
        }

        foreach (var prop in new[] { "contributors", "maintainers" })
        {
            if (root.TryGetProperty(prop, out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                var names = arr.EnumerateArray()
                    .Select(PersonName)
                    .Where(n => n is not null)
                    .Select(n => n!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(3)
                    .ToList();
                if (names.Count > 0)
                {
                    return string.Join(", ", names);
                }
            }
        }

        return null;
    }

    internal static string? ReadNpmRepository(JsonElement root)
    {
        if (!root.TryGetProperty("repository", out var r))
        {
            return null;
        }

        var raw = r.ValueKind switch
        {
            JsonValueKind.String => r.GetString(),
            JsonValueKind.Object => JsonUtil.Str(r, "url"),
            _ => null,
        };
        return NormalizeRepoUrl(raw);
    }

    internal static string? NormalizeRepoUrl(string? raw)
    {
        var s = (raw ?? "").Trim();
        if (s.Length == 0)
        {
            return null;
        }

        if (s.StartsWith("git+", StringComparison.OrdinalIgnoreCase))
        {
            s = s[4..];
        }

        if (s.StartsWith("git://", StringComparison.OrdinalIgnoreCase))
        {
            s = "https://" + s[6..];
        }
        else if (s.StartsWith("github:", StringComparison.OrdinalIgnoreCase))
        {
            s = "https://github.com/" + s[7..].TrimStart('/');
        }
        else if (!s.Contains("://", StringComparison.Ordinal) && s.Count(c => c == '/') == 1 && !s.Contains(' ', StringComparison.Ordinal))
        {
            s = "https://github.com/" + s;
        }

        if (s.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^4];
        }

        return SafeHttpUrl(s);
    }

    internal static string? SafeHttpUrl(string? raw) => ReportText.SafeUrl(raw);

    private static string? FindLocalText(string dir, string[] names)
    {
        foreach (var name in names)
        {
            if (ReadContainedFile(dir, name) is { } text)
            {
                return text;
            }
        }

        return null;
    }

    private static string? ReadContainedFile(string baseDir, string relativePath)
    {
        try
        {
            var fullBase = Path.GetFullPath(baseDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var full = Path.GetFullPath(Path.Combine(baseDir, relativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(fullBase, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal) || !File.Exists(full))
            {
                return null;
            }

            using var fs = File.OpenRead(full);
            var len = (int)Math.Min(fs.Length, MaxTextBytes);
            if (len <= 0)
            {
                return null;
            }

            var buf = new byte[len];
            var read = fs.Read(buf, 0, len);
            if (read <= 0)
            {
                return null;
            }

            var span = read >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF ? buf.AsSpan(3, read - 3) : buf.AsSpan(0, read);
            var text = Encoding.UTF8.GetString(span).Trim();
            return text.Length > 0 ? text : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}

/// <summary>Locates the local NuGet global packages folder (zero network) for <c>packages.lock.json</c> inventories.</summary>
public static class NuGetGlobalPackages
{
    public static List<string> ResolveFolders(Func<string, string?>? env = null)
    {
        env ??= Environment.GetEnvironmentVariable;
        var list = new List<string>();
        if (env("NUGET_PACKAGES") is { Length: > 0 } explicitDir && Directory.Exists(explicitDir.Trim()))
        {
            list.Add(Path.GetFullPath(explicitDir.Trim()));
        }

        var home = env("USERPROFILE") ?? env("HOME");
        if (!string.IsNullOrWhiteSpace(home))
        {
            var def = Path.Combine(home.Trim(), ".nuget", "packages");
            if (Directory.Exists(def) && !list.Contains(def, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(Path.GetFullPath(def));
            }
        }

        return list;
    }
}
