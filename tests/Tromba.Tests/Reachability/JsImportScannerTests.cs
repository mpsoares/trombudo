using Tromba.Reachability;

namespace Tromba.Tests.Reachability;

public sealed class JsImportScannerTests
{
    private static JsPackageUse Use(string src, string pkg)
    {
        var r = JsImportScanner.Scan(src);
        Assert.True(r.Packages.TryGetValue(pkg, out var u), $"{pkg} not found; got: {string.Join(", ", r.Packages.Keys)}");
        return u!;
    }

    private static void Absent(string src, string pkg) => Assert.DoesNotContain(pkg, JsImportScanner.Scan(src).Packages.Keys);

    [Fact]
    public void Es_named_default_and_namespace_imports()
    {
        var u = Use("import _, { merge as m, pick } from 'lodash';\n_.template('x'); m({}, {});", "lodash");
        Assert.Equal(["merge", "pick", "template"], u.Members.Order(StringComparer.Ordinal));
        Assert.False(u.Escaped);

        var ns = Use("import * as fs from \"fs-extra\"; fs.copy(a, b); fs?.remove(c); fs['move'](d)", "fs-extra");
        Assert.Equal(["copy", "move", "remove"], ns.Members.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Binding_used_as_a_value_escapes()
    {
        Assert.True(Use("import axios from 'axios'; axios('/x');", "axios").Escaped);
        Assert.True(Use("import _ from 'lodash'; helper(_);", "lodash").Escaped);
        Assert.False(Use("import _ from 'lodash'; const o = { _: 1 }; _.map(x);", "lodash").Escaped);
    }

    [Fact]
    public void CommonJs_require_forms()
    {
        Assert.Equal(["template"], Use("const t = require('lodash').template;", "lodash").Members);
        Assert.Equal(["a", "b"], Use("const { a, b: c } = require('pkg');", "pkg").Members.Order(StringComparer.Ordinal));
        var ns = Use("\nvar q = require(\"qs\");\nq.parse(s);", "qs");
        Assert.Equal(["parse"], ns.Members);
        Assert.Equal(2, ns.Line);
        Assert.True(Use("module.exports = require('x');", "x").Escaped);
        Assert.True(Use("require.resolve('y')", "y").Escaped);
        Absent("function require(m) {} obj.require('z')", "z");
    }

    [Fact]
    public void Deep_imports_scoped_packages_side_effects_reexports_and_dynamic_import()
    {
        Assert.Equal(["template"], Use("import t from 'lodash/template.js'", "lodash").Subpaths);
        Assert.Equal(["core/x"], Use("import { a } from '@scope/pkg/core/x'", "@scope/pkg").Subpaths);
        Use("import 'polyfill-lib';", "polyfill-lib");
        Assert.Equal(["a"], Use("export { a as b } from 'reexp'", "reexp").Members);
        Assert.True(Use("export * from 'star'", "star").Escaped);
        Assert.True(Use("const m = await import(`dyn`);", "dyn").Escaped);
        Use("import x = require('ts-legacy'); x.y();", "ts-legacy");
    }

    [Fact]
    public void Type_only_relative_builtin_and_url_imports_are_ignored()
    {
        Absent("import type { X } from 'types-only';", "types-only");
        Absent("export type { X } from 'types-only';", "types-only");
        Assert.Empty(Use("import { type T, real } from 'mixed'", "mixed").Members.Except(["real"]));
        Absent("import a from './local'; import b from '../up'; import c from 'node:fs'; import d from 'https://cdn/x.js'; import e from '/abs';", "local");
        Assert.Empty(JsImportScanner.Scan("import a from './local'; import c from 'node:fs'; import d from 'https://cdn/x.js';").Packages);
    }

    [Fact]
    public void Comments_strings_templates_and_regex_do_not_produce_imports()
    {
        const string src = """
            // import a from 'in-line-comment'
            /* require('in-block-comment') */
            const s = "require('in-string')";
            const t = `import x from 'in-template' ${ value } require('also-template')`;
            const re = /import y from 'in-regex'/g;
            const d = a / b; const e = c / d; // division, not regex
            import real from 'real-pkg';
            """;
        var r = JsImportScanner.Scan(src);
        Assert.Equal(["real-pkg"], r.Packages.Keys);
        Assert.Equal(7, r.Packages["real-pkg"].Line);
        Assert.Contains("require('in-string')", r.Strings.Keys);
    }

    [Theory]
    [InlineData("lodash", "lodash", null)]
    [InlineData("lodash/fp/map", "lodash", "fp/map")]
    [InlineData("@a/b", "@a/b", null)]
    [InlineData("@a/b/c.mjs", "@a/b", "c")]
    public void Package_of_bare_specifiers(string spec, string pkg, string? sub)
    {
        Assert.Equal((pkg, sub), JsImportScanner.PackageOf(spec));
    }

    [Theory]
    [InlineData("./x")]
    [InlineData("node:fs")]
    [InlineData("@scope")]
    [InlineData("~/alias")]
    [InlineData("#internal")]
    [InlineData("")]
    public void Non_package_specifiers(string spec) => Assert.Null(JsImportScanner.PackageOf(spec));
}
