using System.Text;

namespace Tromba.Reachability;

/// <summary>How one source file uses one package.</summary>
public sealed class JsPackageUse
{
    /// <summary>Export names touched: named imports, re-exports, destructured requires and member accesses on a namespace/default binding.</summary>
    public HashSet<string> Members { get; } = new(StringComparer.Ordinal);
    /// <summary>Deep-import subpaths ("lodash/template" → "template").</summary>
    public HashSet<string> Subpaths { get; } = new(StringComparer.Ordinal);
    /// <summary>A binding escapes (passed around, called directly, dynamic import, export *): member use is not decidable.</summary>
    public bool Escaped { get; set; }
    /// <summary>First import/require site line (1-based).</summary>
    public int Line { get; set; }
}

/// <summary>Imports found in one file.</summary>
public sealed class JsFileImports
{
    /// <summary>Import specifier package name ("lodash", "@scope/pkg") → use.</summary>
    public Dictionary<string, JsPackageUse> Packages { get; } = new(StringComparer.Ordinal);
    /// <summary>String literals (for plugin-by-name conventions), with first line.</summary>
    public Dictionary<string, int> Strings { get; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Dependency-free JavaScript/TypeScript import extractor: a comment/string/template/regex-aware tokenizer plus
/// pattern matching for ES <c>import</c>/<c>export … from</c>, dynamic <c>import()</c>, CommonJS <c>require()</c> and
/// TypeScript <c>import x = require()</c>. Type-only imports are ignored (erased at compile time).
/// It is not a parser: unusual syntax degrades to "escaped" (conservative), never to "not used".
/// </summary>
public static class JsImportScanner
{
    private enum Kind
    {
        Ident,
        Str,
        Punct,
        Template,
    }

    private readonly record struct Token(Kind Kind, string Text, int Line);

    private static readonly HashSet<string> RegexAfterKeyword = new(StringComparer.Ordinal)
    {
        "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "instanceof", "yield", "await",
    };

    public static JsFileImports Scan(string source)
    {
        var tokens = Tokenize(source);
        var result = new JsFileImports();
        var bindings = new Dictionary<string, (string Package, int DeclIndex)>(StringComparer.Ordinal);

        JsPackageUse Use(string spec, int line, out string pkg)
        {
            pkg = "";
            if (PackageOf(spec) is not var (name, sub))
            {
                return new JsPackageUse();
            }

            pkg = name;
            if (!result.Packages.TryGetValue(name, out var u))
            {
                result.Packages[name] = u = new JsPackageUse { Line = line };
            }

            if (sub is not null)
            {
                u.Subpaths.Add(sub);
            }

            return u;
        }

        for (var i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i];
            if (t.Kind == Kind.Str)
            {
                result.Strings.TryAdd(t.Text, t.Line);
                continue;
            }

            if (t.Kind != Kind.Ident || (i > 0 && IsPunct(tokens[i - 1], ".") ))
            {
                continue;
            }

            switch (t.Text)
            {
                case "import":
                    i = ParseImport(tokens, i, Use, bindings);
                    break;
                case "export":
                    i = ParseExportFrom(tokens, i, Use);
                    break;
                case "require":
                    ParseRequire(tokens, i, Use, bindings);
                    break;
            }
        }

        // Member accesses on namespace/default bindings.
        foreach (var (name, (pkg, declIndex)) in bindings)
        {
            if (!result.Packages.TryGetValue(pkg, out var use))
            {
                continue;
            }

            for (var i = 0; i < tokens.Count; i++)
            {
                if (i == declIndex || tokens[i].Kind != Kind.Ident || tokens[i].Text != name)
                {
                    continue;
                }

                if (i > 0 && (IsPunct(tokens[i - 1], ".") || IsPunct(tokens[i - 1], "?.")))
                {
                    continue; // property of something else
                }

                if (i + 2 < tokens.Count && (IsPunct(tokens[i + 1], ".") || IsPunct(tokens[i + 1], "?.")) && tokens[i + 2].Kind == Kind.Ident)
                {
                    use.Members.Add(tokens[i + 2].Text);
                }
                else if (i + 3 < tokens.Count && IsPunct(tokens[i + 1], "[") && tokens[i + 2].Kind == Kind.Str && IsPunct(tokens[i + 3], "]"))
                {
                    use.Members.Add(tokens[i + 2].Text);
                }
                else if (i + 1 < tokens.Count && (IsPunct(tokens[i + 1], ":") || IsPunct(tokens[i + 1], "=")) && i > 0 && (IsPunct(tokens[i - 1], "{") || IsPunct(tokens[i - 1], ",")))
                {
                    // object literal key / default-param name: not a use of the binding
                }
                else
                {
                    use.Escaped = true;
                }
            }
        }

        return result;
    }

    /// <summary>Bare specifier → (package, subpath). Relative, absolute, URL and node: builtins → null.</summary>
    public static (string Package, string? Subpath)? PackageOf(string spec)
    {
        var s = spec.Trim();
        if (s.Length == 0 || s[0] is '.' or '/' or '#' or '~' || s.Contains(':', StringComparison.Ordinal) || s.Contains('\\', StringComparison.Ordinal))
        {
            return null;
        }

        var parts = s.Split('/');
        if (s[0] == '@')
        {
            if (parts.Length < 2 || parts[0].Length < 2 || parts[1].Length == 0)
            {
                return null;
            }

            var name = parts[0] + "/" + parts[1];
            return (name, parts.Length > 2 ? Sub(string.Join('/', parts[2..])) : null);
        }

        return (parts[0], parts.Length > 1 ? Sub(string.Join('/', parts[1..])) : null);

        static string? Sub(string sub)
        {
            foreach (var ext in (string[])[".js", ".mjs", ".cjs"])
            {
                if (sub.EndsWith(ext, StringComparison.Ordinal))
                {
                    sub = sub[..^ext.Length];
                }
            }

            sub = sub.TrimEnd('/');
            return sub.Length == 0 ? null : sub;
        }
    }

    private static bool IsPunct(Token t, string p) => t.Kind == Kind.Punct && t.Text == p;

    private static bool IsIdent(Token t, string s) => t.Kind == Kind.Ident && t.Text == s;

    private delegate JsPackageUse UseFn(string spec, int line, out string pkg);

    private static int ParseImport(List<Token> tk, int i, UseFn use, Dictionary<string, (string, int)> bindings)
    {
        var j = i + 1;
        if (j >= tk.Count)
        {
            return i;
        }

        // import("x") / import(`x`)
        if (IsPunct(tk[j], "("))
        {
            if (j + 1 < tk.Count && tk[j + 1].Kind == Kind.Str)
            {
                use(tk[j + 1].Text, tk[j + 1].Line, out _).Escaped = true;
            }

            return i;
        }

        // import.meta
        if (IsPunct(tk[j], "."))
        {
            return i;
        }

        // import "x"
        if (tk[j].Kind == Kind.Str)
        {
            use(tk[j].Text, tk[j].Line, out _);
            return j;
        }

        // import type { X } from "y" (TS, erased) — but "import type from 'y'" binds a default named "type".
        if (IsIdent(tk[j], "type") && j + 1 < tk.Count && !IsIdent(tk[j + 1], "from") && !IsPunct(tk[j + 1], ","))
        {
            return SkipToFrom(tk, j);
        }

        string? defaultName = null;
        string? nsName = null;
        int defaultIdx = -1, nsIdx = -1;
        var named = new List<(string Imported, bool TypeOnly)>();
        while (j < tk.Count)
        {
            var t = tk[j];
            if (IsIdent(t, "from") && j + 1 < tk.Count && tk[j + 1].Kind == Kind.Str)
            {
                break;
            }

            if (t.Kind == Kind.Ident && defaultName is null && nsName is null && named.Count == 0)
            {
                defaultName = t.Text;
                defaultIdx = j;
                // TS: import x = require("y")
                if (j + 4 < tk.Count && IsPunct(tk[j + 1], "=") && IsIdent(tk[j + 2], "require") && IsPunct(tk[j + 3], "(") && tk[j + 4].Kind == Kind.Str)
                {
                    use(tk[j + 4].Text, tk[j + 4].Line, out var p);
                    bindings.TryAdd(defaultName, (p, j));
                    return j + 4;
                }

                j++;
                continue;
            }

            if (IsPunct(t, "*") && j + 2 < tk.Count && IsIdent(tk[j + 1], "as") && tk[j + 2].Kind == Kind.Ident)
            {
                nsName = tk[j + 2].Text;
                nsIdx = j + 2;
                j += 3;
                continue;
            }

            if (IsPunct(t, "{"))
            {
                j++;
                while (j < tk.Count && !IsPunct(tk[j], "}"))
                {
                    var typeOnly = false;
                    if (IsIdent(tk[j], "type") && j + 1 < tk.Count && (tk[j + 1].Kind is Kind.Ident or Kind.Str) && !IsIdent(tk[j + 1], "as"))
                    {
                        typeOnly = true;
                        j++;
                    }

                    if (tk[j].Kind is Kind.Ident or Kind.Str)
                    {
                        named.Add((tk[j].Text, typeOnly));
                        j++;
                        if (j + 1 < tk.Count && IsIdent(tk[j], "as"))
                        {
                            j += 2;
                        }

                        continue;
                    }

                    j++;
                }

                j++;
                continue;
            }

            if (IsPunct(t, ",") )
            {
                j++;
                continue;
            }

            // Not an import declaration we understand (e.g. a property named "import").
            return i;
        }

        if (j + 1 >= tk.Count)
        {
            return i;
        }

        var specTok = tk[j + 1];
        var u = use(specTok.Text, specTok.Line, out var pkg);
        if (pkg.Length == 0)
        {
            return j + 1;
        }

        foreach (var (imported, typeOnly) in named)
        {
            if (!typeOnly)
            {
                u.Members.Add(imported);
            }
        }

        if (defaultName is not null)
        {
            bindings.TryAdd(defaultName, (pkg, defaultIdx));
        }

        if (nsName is not null)
        {
            bindings.TryAdd(nsName, (pkg, nsIdx));
        }

        return j + 1;
    }

    private static int SkipToFrom(List<Token> tk, int j)
    {
        for (; j < tk.Count; j++)
        {
            if (IsIdent(tk[j], "from") && j + 1 < tk.Count && tk[j + 1].Kind == Kind.Str)
            {
                return j + 1;
            }

            if (IsPunct(tk[j], ";"))
            {
                return j;
            }
        }

        return j;
    }

    private static int ParseExportFrom(List<Token> tk, int i, UseFn use)
    {
        var j = i + 1;
        if (j >= tk.Count)
        {
            return i;
        }

        if (IsIdent(tk[j], "type"))
        {
            return i; // export type { X } from "y": erased
        }

        var star = false;
        var named = new List<string>();
        if (IsPunct(tk[j], "*"))
        {
            star = true;
            j++;
            if (j + 1 < tk.Count && IsIdent(tk[j], "as"))
            {
                j += 2;
            }
        }
        else if (IsPunct(tk[j], "{"))
        {
            j++;
            while (j < tk.Count && !IsPunct(tk[j], "}"))
            {
                if (tk[j].Kind is Kind.Ident or Kind.Str && !IsIdent(tk[j], "type"))
                {
                    named.Add(tk[j].Text);
                    j++;
                    if (j + 1 < tk.Count && IsIdent(tk[j], "as"))
                    {
                        j += 2;
                    }

                    continue;
                }

                j++;
            }

            j++;
        }
        else
        {
            return i;
        }

        if (j + 1 < tk.Count && IsIdent(tk[j], "from") && tk[j + 1].Kind == Kind.Str)
        {
            var u = use(tk[j + 1].Text, tk[j + 1].Line, out _);
            u.Escaped |= star;
            u.Members.UnionWith(named);
            return j + 1;
        }

        return i;
    }

    private static void ParseRequire(List<Token> tk, int i, UseFn use, Dictionary<string, (string, int)> bindings)
    {
        if (i > 0 && IsIdent(tk[i - 1], "function"))
        {
            return;
        }

        // require.resolve("x") / require("x")
        var j = i + 1;
        var resolveOnly = false;
        if (j + 1 < tk.Count && IsPunct(tk[j], ".") && tk[j + 1].Kind == Kind.Ident)
        {
            resolveOnly = true;
            j += 2;
        }

        if (j + 2 >= tk.Count || !IsPunct(tk[j], "(") || tk[j + 1].Kind != Kind.Str || !IsPunct(tk[j + 2], ")"))
        {
            return;
        }

        var u = use(tk[j + 1].Text, tk[j + 1].Line, out var pkg);
        if (pkg.Length == 0)
        {
            return;
        }

        if (resolveOnly)
        {
            u.Escaped = true;
            return;
        }

        var after = j + 3;
        // require("x").member
        if (after + 1 < tk.Count && IsPunct(tk[after], ".") && tk[after + 1].Kind == Kind.Ident)
        {
            u.Members.Add(tk[after + 1].Text);
            return;
        }

        // const X = require("x")   |   const { a, b: c } = require("x")
        if (i >= 2 && IsPunct(tk[i - 1], "="))
        {
            if (tk[i - 2].Kind == Kind.Ident && i >= 3 && tk[i - 3].Kind == Kind.Ident && tk[i - 3].Text is "const" or "let" or "var")
            {
                bindings.TryAdd(tk[i - 2].Text, (pkg, i - 2));
                return;
            }

            if (IsPunct(tk[i - 2], "}"))
            {
                var k = i - 3;
                var names = new List<string>();
                var depth = 0;
                for (; k >= 0; k--)
                {
                    if (IsPunct(tk[k], "}"))
                    {
                        depth++;
                    }
                    else if (IsPunct(tk[k], "{"))
                    {
                        if (depth == 0)
                        {
                            break;
                        }

                        depth--;
                    }
                    else if (depth == 0 && tk[k].Kind == Kind.Ident && (IsPunct(tk[k + 1], ",") || IsPunct(tk[k + 1], ":") || IsPunct(tk[k + 1], "}") || IsPunct(tk[k + 1], "=")))
                    {
                        if (k == 0 || !IsPunct(tk[k - 1], ":"))
                        {
                            names.Add(tk[k].Text);
                        }
                    }
                    else if (depth == 0 && IsPunct(tk[k], "..."))
                    {
                        u.Escaped = true;
                    }
                }

                if (k >= 0)
                {
                    u.Members.UnionWith(names);
                    return;
                }
            }
        }

        u.Escaped = true;
    }

    private static List<Token> Tokenize(string s)
    {
        var tokens = new List<Token>();
        var line = 1;
        var braceStack = new Stack<int>(); // template nesting: brace depth at which a ${ ... } closes
        var depth = 0;
        var i = 0;

        bool RegexAllowed()
        {
            if (tokens.Count == 0)
            {
                return true;
            }

            var p = tokens[^1];
            return p.Kind switch
            {
                Kind.Punct => p.Text is not (")" or "]" or "}"),
                Kind.Ident => RegexAfterKeyword.Contains(p.Text),
                _ => false,
            };
        }

        while (i < s.Length)
        {
            var c = s[i];
            if (c == '\n')
            {
                line++;
                i++;
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            if (c == '/' && i + 1 < s.Length && s[i + 1] == '/')
            {
                while (i < s.Length && s[i] != '\n')
                {
                    i++;
                }

                continue;
            }

            if (c == '/' && i + 1 < s.Length && s[i + 1] == '*')
            {
                i += 2;
                while (i < s.Length && !(s[i] == '*' && i + 1 < s.Length && s[i + 1] == '/'))
                {
                    if (s[i] == '\n')
                    {
                        line++;
                    }

                    i++;
                }

                i += 2;
                continue;
            }

            if (c is '"' or '\'')
            {
                var startLine = line;
                var sb = new StringBuilder();
                i++;
                while (i < s.Length && s[i] != c && s[i] != '\n')
                {
                    if (s[i] == '\\' && i + 1 < s.Length)
                    {
                        if (s[i + 1] == '\n')
                        {
                            line++;
                        }

                        sb.Append(s[i + 1]);
                        i += 2;
                        continue;
                    }

                    sb.Append(s[i]);
                    i++;
                }

                i++;
                tokens.Add(new Token(Kind.Str, sb.ToString(), startLine));
                continue;
            }

            if (c == '`' || (c == '}' && braceStack.Count > 0 && braceStack.Peek() == depth))
            {
                if (c == '}')
                {
                    braceStack.Pop();
                }

                // Template literal chunk: up to closing backtick or "${".
                var startLine = line;
                var sb = new StringBuilder();
                i++;
                var closed = false;
                while (i < s.Length)
                {
                    if (s[i] == '\\' && i + 1 < s.Length)
                    {
                        sb.Append(s[i + 1]);
                        i += 2;
                        continue;
                    }

                    if (s[i] == '`')
                    {
                        i++;
                        closed = true;
                        break;
                    }

                    if (s[i] == '$' && i + 1 < s.Length && s[i + 1] == '{')
                    {
                        i += 2;
                        braceStack.Push(depth);
                        break;
                    }

                    if (s[i] == '\n')
                    {
                        line++;
                    }

                    sb.Append(s[i]);
                    i++;
                }

                // A whole no-substitution template is a usable string (import(`x`)).
                tokens.Add(closed && c == '`' ? new Token(Kind.Str, sb.ToString(), startLine) : new Token(Kind.Template, "", startLine));
                continue;
            }

            if (c == '/' && RegexAllowed())
            {
                i++;
                var inClass = false;
                while (i < s.Length && s[i] != '\n')
                {
                    if (s[i] == '\\')
                    {
                        i += 2;
                        continue;
                    }

                    if (s[i] == '[')
                    {
                        inClass = true;
                    }
                    else if (s[i] == ']')
                    {
                        inClass = false;
                    }
                    else if (s[i] == '/' && !inClass)
                    {
                        i++;
                        break;
                    }

                    i++;
                }

                while (i < s.Length && char.IsAsciiLetter(s[i]))
                {
                    i++;
                }

                tokens.Add(new Token(Kind.Template, "", line));
                continue;
            }

            if (char.IsLetter(c) || c is '_' or '$' || c > 0x7F)
            {
                var start = i;
                while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] is '_' or '$' || (s[i] > 0x7F && !char.IsWhiteSpace(s[i]))))
                {
                    i++;
                }

                tokens.Add(new Token(Kind.Ident, s[start..i], line));
                continue;
            }

            if (char.IsAsciiDigit(c))
            {
                while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] is '.' or '_'))
                {
                    i++;
                }

                tokens.Add(new Token(Kind.Template, "", line));
                continue;
            }

            if (c == '.' && i + 2 < s.Length && s[i + 1] == '.' && s[i + 2] == '.')
            {
                tokens.Add(new Token(Kind.Punct, "...", line));
                i += 3;
                continue;
            }

            if (c == '?' && i + 1 < s.Length && s[i + 1] == '.' && !(i + 2 < s.Length && char.IsAsciiDigit(s[i + 2])))
            {
                tokens.Add(new Token(Kind.Punct, "?.", line));
                i += 2;
                continue;
            }

            if (c == '{')
            {
                depth++;
            }
            else if (c == '}')
            {
                depth--;
            }

            tokens.Add(new Token(Kind.Punct, c.ToString(), line));
            i++;
        }

        return tokens;
    }
}
