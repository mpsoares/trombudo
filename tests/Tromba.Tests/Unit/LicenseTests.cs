using Tromba.Engine;

namespace Tromba.Tests.Unit;

public sealed class LicenseTests
{
    [Theory]
    [InlineData("MIT", "permissive")]
    [InlineData("mit", "permissive")]
    [InlineData("Apache-2.0", "permissive")]
    [InlineData("LGPL-2.1-or-later", "weak-copyleft")]
    [InlineData("GPL-3.0-only", "strong-copyleft")]
    [InlineData("AGPL-3.0", "strong-copyleft")]
    [InlineData("GPL-2.0 OR MIT", "permissive")]
    [InlineData("MIT AND GPL-3.0", "strong-copyleft")]
    [InlineData("MIT AND Foo-Unknown", "unknown")]
    [InlineData("GPL-3.0 AND Foo-Unknown", "strong-copyleft")]
    [InlineData("(MIT OR GPL-3.0) AND LGPL-2.1", "weak-copyleft")]
    [InlineData("((GPL-2.0))", "strong-copyleft")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "strong-copyleft")]
    [InlineData("Apache-2.0 WITH LLVM-exception", "permissive")]
    [InlineData("", "unknown")]
    [InlineData("UNLICENSED", "unknown")]
    [InlineData("SEE LICENSE IN LICENSE.txt", "unknown")]
    [InlineData("LicenseRef-Proprietary", "unknown")]
    public void Classifies_spdx_expressions(string expr, string tier) => Assert.Equal(tier, LicenseTiers.Classify(expr));

    [Fact]
    public void Overrides_win_over_builtin_table()
    {
        var o = new Dictionary<string, string>(StringComparer.Ordinal) { ["LICENSEREF-CORP"] = "permissive", ["MPL-2.0"] = "strong-copyleft" };
        Assert.Equal("permissive", LicenseTiers.Classify("LicenseRef-Corp", o));
        Assert.Equal("strong-copyleft", LicenseTiers.Classify("MPL-2.0", o));
    }

    [Theory]
    [InlineData("https://licenses.nuget.org/MIT", "MIT")]
    [InlineData("https://licenses.nuget.org/Apache-2.0%20OR%20MIT", "Apache-2.0 OR MIT")]
    [InlineData("http://opensource.org/licenses/MIT", "MIT")]
    [InlineData("https://www.apache.org/licenses/LICENSE-2.0.html", "Apache-2.0")]
    [InlineData("https://www.gnu.org/licenses/lgpl-3.0.html", "LGPL-3.0-only")]
    [InlineData("https://github.com/acme/lib/blob/main/LICENSE", null)]
    [InlineData("", null)]
    public void Maps_well_known_license_urls(string url, string? expected) => Assert.Equal(expected, LicenseTiers.MapLicenseUrl(url));

    [Fact]
    public void Nuspec_reader_is_xxe_safe_and_handles_file_licenses()
    {
        var dir = TestSupport.NewTempDir();
        var xxe = Path.Combine(dir, "xxe.nuspec");
        File.WriteAllText(xxe, "<?xml version=\"1.0\"?><!DOCTYPE p [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><package><metadata><license type=\"expression\">&x;</license></metadata></package>");
        var file = Path.Combine(dir, "file.nuspec");
        File.WriteAllText(file, "<package><metadata><license type=\"file\">LICENSE.md</license></metadata></package>");

        Assert.Null(LicenseTiers.ReadNuspecLicense([xxe]));
        Assert.Equal("SEE LICENSE IN LICENSE.md", LicenseTiers.ReadNuspecLicense([Path.Combine(dir, "missing.nuspec"), file]));
        Assert.Equal("unknown", LicenseTiers.Classify(LicenseTiers.ReadNuspecLicense([file])));
    }

    [Fact]
    public void ParseList_validates_and_dedupes()
    {
        Assert.Equal(["unknown", "permissive"], LicenseTiers.ParseList(" Unknown,permissive,unknown,", "x", m => new ArgumentException(m)));
        Assert.Throws<ArgumentException>(() => LicenseTiers.ParseList("gpl", "x", m => new ArgumentException(m)));
        Assert.Throws<ArgumentException>(() => LicenseTiers.ParseList(" , ", "x", m => new ArgumentException(m)));
    }

    [Theory]
    // tier gate only
    [InlineData("GPL-3.0-only", "strong-copyleft", "", "", "fail-on-tier")]
    [InlineData("MIT", "strong-copyleft", "", "", null)]
    [InlineData("GPL-2.0 OR MIT", "strong-copyleft", "", "", null)]
    [InlineData("MIT AND GPL-3.0", "strong-copyleft", "", "", "fail-on-tier")]
    [InlineData("UNKNOWN", "unknown", "", "", "fail-on-tier")]
    [InlineData("", "unknown", "", "", "fail-on-tier")]
    [InlineData("SEE LICENSE IN LICENSE", "strong-copyleft", "", "", null)]
    // deny list beats tiers and is case-insensitive / canonicalised
    [InlineData("mit", "", "MIT", "", "deny-license")]
    [InlineData("GPL-3.0", "", "GPL-3.0-only", "", "deny-license")]
    [InlineData("GPL-2.0+", "", "GPL-2.0-or-later", "", "deny-license")]
    [InlineData("MIT OR AGPL-3.0-only", "", "AGPL-3.0-only", "", null)]
    [InlineData("MIT AND AGPL-3.0-only", "", "AGPL-3.0-only", "", "deny-license")]
    [InlineData("(Apache-2.0 OR MIT) AND SSPL-1.0", "", "SSPL-1.0", "", "deny-license")]
    // allow list exempts a leaf from the tier gate but never from deny
    [InlineData("LGPL-2.1", "weak-copyleft", "", "LGPL-2.1-only", null)]
    [InlineData("LicenseRef-Corp", "unknown", "", "LicenseRef-Corp", null)]
    [InlineData("LGPL-2.1 AND GPL-3.0", "weak-copyleft,strong-copyleft", "", "LGPL-2.1-only", "fail-on-tier")]
    // WITH: exact "id WITH exception" entries win over base-id entries
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "", "GPL-2.0-only", "", "deny-license")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "", "GPL-2.0-only", "GPL-2.0-only WITH Classpath-exception-2.0", null)]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "strong-copyleft", "", "GPL-2.0-only", null)]
    public void Policy_evaluates_spdx_leaves(string license, string tiers, string deny, string allow, string? expectedRule)
    {
        static string[] Split(string s) => s.Split(',', StringSplitOptions.RemoveEmptyEntries);
        var v = new LicensePolicy(Split(tiers), Split(deny), Split(allow)).Evaluate(license);
        Assert.Equal(expectedRule is not null, v.Violates);
        Assert.Equal(expectedRule, v.Rule);
        if (v.Violates)
        {
            Assert.False(string.IsNullOrEmpty(v.Reason));
            Assert.False(string.IsNullOrEmpty(v.Matched));
        }
    }

    [Fact]
    public void Policy_is_inactive_with_only_an_allow_list()
    {
        Assert.False(new LicensePolicy([], [], ["MIT"]).IsActive);
        Assert.True(new LicensePolicy([], ["MIT"], []).IsActive);
        Assert.True(new LicensePolicy(["unknown"], [], []).IsActive);
    }

    [Theory]
    [InlineData("mit", "MIT")]
    [InlineData("GPL-2.0", "GPL-2.0-ONLY")]
    [InlineData("LGPL-2.1+", "LGPL-2.1-OR-LATER")]
    [InlineData("AGPL-3.0", "AGPL-3.0-ONLY")]
    [InlineData("GPL-2.0-or-later", "GPL-2.0-OR-LATER")]
    [InlineData("Apache-2.0 with LLVM-exception", "APACHE-2.0 WITH LLVM-EXCEPTION")]
    [InlineData("MPL-2.0", "MPL-2.0")]
    public void Canonicalises_spdx_ids(string id, string expected) => Assert.Equal(expected, LicensePolicy.Canon(id));

    [Theory]
    [InlineData("MIT", true)]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", true)]
    [InlineData("", false)]
    [InlineData("MIT OR Apache-2.0", false)]
    [InlineData("(MIT)", false)]
    [InlineData("MIT Apache-2.0", false)]
    public void Validates_policy_ids(string id, bool ok) => Assert.Equal(ok, LicensePolicy.ValidateId(id) is null);

    [Fact]
    public void Classify_canonicalises_plus_suffix() => Assert.Equal("strong-copyleft", LicenseTiers.Classify("GPL-2.0+"));

    [Theory]
    [InlineData("https://spdx.org/licenses/BSD-3-Clause.html", "BSD-3-Clause")]
    [InlineData("https://go.microsoft.com/fwlink/?LinkId=329770", "MS-NET-LIBRARY")]
    [InlineData("https://opensource.org/licenses/ISC", "ISC")]
    [InlineData("https://unlicense.org/", "Unlicense")]
    public void Maps_extended_license_urls(string url, string expected) => Assert.Equal(expected, LicenseTiers.MapLicenseUrl(url));

    [Theory]
    [InlineData("MIT", "permissive", new[] { "attribution" })]
    [InlineData("Apache-2.0", "permissive", new[] { "include-notice", "attribution" })]
    [InlineData("Unlicense", "permissive", new string[0])]
    [InlineData("LGPL-2.1-only", "weak-copyleft", new[] { "disclose-source", "dynamic-linking", "attribution" })]
    [InlineData("AGPL-3.0-only", "strong-copyleft", new[] { "network-copyleft", "disclose-source", "attribution" })]
    [InlineData("GPL-3.0-only OR MIT", "permissive", new[] { "attribution" })]
    [InlineData("MIT AND Apache-2.0", "permissive", new[] { "include-notice", "attribution" })]
    [InlineData("MS-NET-LIBRARY", "unknown", new[] { "commercial-review", "attribution" })]
    [InlineData("UNKNOWN", "unknown", new[] { "manual-review" })]
    public void Computes_compliance_obligations(string expr, string tier, string[] expected) =>
        Assert.Equal(expected, LicenseObligations.For(expr, tier));

    [Fact]
    public void License_text_classifier_identifies_standard_licenses_and_ignores_custom()
    {
        var mit = "MIT License\nCopyright (c) 2026 Jane Doe\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software, without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense.";
        Assert.Equal("MIT", LicenseTextClassifier.Identify(mit));
        Assert.Equal("Copyright (c) 2026 Jane Doe", LicenseTextClassifier.ExtractCopyright(mit));

        var custom = "Proprietary Commercial License Agreement. All rights reserved by Example Corp. No redistribution permitted.";
        Assert.Null(LicenseTextClassifier.Identify(custom));
    }

    [Theory]
    [InlineData("MIT/X11", "MIT")]
    [InlineData("Apache 2.0", "Apache-2.0")]
    [InlineData("Apache License, Version 2.0", "Apache-2.0")]
    [InlineData("BSD 3-Clause", "BSD-3-Clause")]
    [InlineData("Simplified BSD", "BSD-2-Clause")]
    [InlineData("GPLv3", "GPL-3.0-only")]
    [InlineData("LGPLv2.1", "LGPL-2.1-only")]
    [InlineData("MPL 2.0", "MPL-2.0")]
    [InlineData("BSD", "BSD")] // ambiguous BSD is preserved, not guessed
    public void Normalizes_legacy_npm_license_strings(string raw, string expected) =>
        Assert.Equal(expected, LocalPackageMetadataReader.NormalizeLegacyLicense(raw));
}
