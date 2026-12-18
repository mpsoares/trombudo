using System.Globalization;
using System.Text;
using System.Text.Json;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>Tree, flat-path and JSON renderers for <see cref="WhyReport"/> (shared by <c>tromba why</c> and the TUI).</summary>
public static class WhyRenderer
{
    private const string Reset = "\u001b[0m";

    private static string S(string? s) => TerminalText.Sanitize(s);

    private static string C(string text, string code, bool color) => color ? $"\u001b[{code}m{text}{Reset}" : text;

    public static string Render(WhyReport report, string format, bool color, string targetPath) => format switch
    {
        "json" => RenderJson(report, targetPath),
        "paths" => RenderText(report, tree: false, color),
        _ => RenderText(report, tree: true, color),
    };

    public static string RenderText(WhyReport report, bool tree, bool color)
    {
        var sb = new StringBuilder();
        if (!report.Found)
        {
            sb.Append(CultureInfo.InvariantCulture, $"No matching package found for \"{S(report.Query.Raw)}\".\n");
            return sb.ToString();
        }

        for (var pi = 0; pi < report.Packages.Count; pi++)
        {
            if (pi > 0)
            {
                sb.Append('\n');
            }

            var pkg = report.Packages[pi];
            var title = $"{S(pkg.Name)}@{S(pkg.ResolvedVersion)}";
            var pathWord = pkg.TotalPaths == 1 ? "path" : "paths";
            var projWord = pkg.ProjectCount == 1 ? "project" : "projects";
            var truncNote = pkg.AnyTruncated ? "+" : "";
            sb.Append(C(title, "1", color))
                .Append(CultureInfo.InvariantCulture, $"  ({S(pkg.Ecosystem)})  ·  {pkg.ProjectCount} {projWord}, {pkg.TotalPaths}{truncNote} {pathWord}\n");

            if (pkg.DirectIntroducers.Count > 0)
            {
                sb.Append(C("  Direct introducers: ", "2", color))
                    .Append(string.Join(", ", pkg.DirectIntroducers.Select(S)))
                    .Append('\n');
            }

            foreach (var ctx in pkg.Contexts)
            {
                sb.Append('\n');
                foreach (var line in RenderContextLines(ctx, tree, color, indent: "  "))
                {
                    sb.Append(line).Append('\n');
                }
            }
        }

        return sb.ToString();
    }

    public static List<string> RenderContextLines(WhyContextResult ctx, bool tree, bool color, string indent = "")
    {
        var lines = new List<string>();
        var badges = new List<string>();
        badges.Add(ctx.IsDirect ? "direct" : "transitive");
        if (ctx.IsDev == true) badges.Add("dev");
        if (ctx.IsOptional == true) badges.Add("optional");
        if (ctx.IsTestProject) badges.Add("test");
        if (ctx.LocalAlias is { Length: > 0 } alias) badges.Add($"alias:{alias}");

        var ctxSuffix = ctx.Context is "" or "." ? "" : $" ({S(ctx.Context)})";
        var header = $"{indent}{C(S(ctx.ProjectPath) + ctxSuffix, "1;36", color)}  {C($"[{string.Join(", ", badges)}]", "2", color)}";
        lines.Add(header);

        if (ctx.Introducers.Count > 0)
        {
            var introText = string.Join(", ", ctx.Introducers.Select(i =>
                i.IsDirectTarget ? $"{S(i.Label)} (direct)"
                : i.IsProjectReference ? $"{S(i.Label)} (project, {i.PathCount} {(i.PathCount == 1 ? "path" : "paths")})"
                : $"{S(i.Label)} ({i.PathCount} {(i.PathCount == 1 ? "path" : "paths")})"));
            lines.Add($"{indent}  {C("via:", "2", color)} {introText}");
        }

        if (ctx.Paths.Count == 0)
        {
            lines.Add($"{indent}  {C("(present in lockfile/inventory; no dependency path from root manifest)", "33", color)}");
            return lines;
        }

        if (tree && ctx.Tree is not null)
        {
            lines.AddRange(RenderTreeLines(ctx.Tree, color, indent + "  "));
        }
        else
        {
            for (var i = 0; i < ctx.Paths.Count; i++)
            {
                var p = ctx.Paths[i];
                var formatted = new StringBuilder();
                formatted.Append(CultureInfo.InvariantCulture, $"{indent}  {i + 1,2}. ");
                for (var j = 0; j < p.Count; j++)
                {
                    if (j > 0)
                    {
                        formatted.Append(C(" -> ", "2", color));
                    }

                    var seg = S(p[j]);
                    formatted.Append(j == p.Count - 1 ? C(seg, "1;33", color) : j == 0 ? C(seg, "36", color) : seg);
                }

                lines.Add(formatted.ToString());
            }
        }

        if (ctx.Truncated)
        {
            lines.Add($"{indent}  {C($"... truncated at {ctx.Paths.Count} paths (pass --max-paths to show more)", "33", color)}");
        }
        else if (ctx.DepthLimited)
        {
            lines.Add($"{indent}  {C("... deeper paths omitted (depth limit reached)", "33", color)}");
        }

        return lines;
    }

    public static List<string> RenderTreeLines(WhyTreeNode root, bool color, string indent = "")
    {
        var lines = new List<string> { indent + C(S(root.Label), "36", color) };
        Walk(root, indent, lines, color);
        return lines;
    }

    private static void Walk(WhyTreeNode parent, string prefix, List<string> lines, bool color)
    {
        for (var i = 0; i < parent.Children.Count; i++)
        {
            var child = parent.Children[i];
            var last = i == parent.Children.Count - 1;
            var branch = last ? "└─ " : "├─ ";
            var label = S(child.Label);
            if (child.IsTarget)
            {
                label = C(label, "1;33", color) + C("  ◀ target", "33", color);
            }
            else if (child.IsProject)
            {
                label = C(label, "36", color) + C(" (project)", "2", color);
            }

            lines.Add(prefix + C(branch, "2", color) + label);
            if (child.Children.Count > 0)
            {
                Walk(child, prefix + C(last ? "   " : "│  ", "2", color), lines, color);
            }
        }
    }

    public static string RenderJson(WhyReport report, string targetPath) => JsonOut.Write(w =>
    {
        w.WriteStartObject();
        w.WriteString("schema", "tromba-why/1");
        w.WriteString("toolVersion", ToolInfo.Version);
        w.WriteString("targetPath", targetPath);
        w.WriteStartObject("query");
        w.WriteString("raw", report.Query.Raw);
        if (report.Query.Ecosystem is not null) w.WriteString("ecosystem", report.Query.Ecosystem);
        w.WriteString("package", report.Query.PackagePattern);
        if (report.Query.Version is not null) w.WriteString("version", report.Query.Version);
        w.WriteEndObject();
        w.WriteBoolean("found", report.Found);
        w.WriteStartArray("packages");
        foreach (var pkg in report.Packages)
        {
            w.WriteStartObject();
            w.WriteString("ecosystem", pkg.Ecosystem);
            w.WriteString("name", pkg.Name);
            w.WriteString("resolvedVersion", pkg.ResolvedVersion);
            w.WriteNumber("projectCount", pkg.ProjectCount);
            w.WriteNumber("totalPaths", pkg.TotalPaths);
            w.WriteBoolean("truncated", pkg.AnyTruncated);
            w.Strings("directIntroducers", pkg.DirectIntroducers);
            w.WriteStartArray("contexts");
            foreach (var ctx in pkg.Contexts)
            {
                w.WriteStartObject();
                w.WriteString("projectPath", ctx.ProjectPath);
                w.WriteString("context", ctx.Context);
                w.WriteString("inventoryPath", ctx.InventoryPath);
                w.WriteString("relationship", ctx.IsDirect ? DependencyRelationships.Direct : DependencyRelationships.Transitive);
                if (ctx.IsDev is { } dev) w.WriteBoolean("isDev", dev);
                if (ctx.IsOptional is { } opt) w.WriteBoolean("isOptional", opt);
                if (ctx.IsTestProject) w.WriteBoolean("isTestProject", true);
                if (ctx.LocalAlias is not null) w.WriteString("localAlias", ctx.LocalAlias);
                w.WriteBoolean("truncated", ctx.Truncated);
                w.WriteBoolean("depthLimited", ctx.DepthLimited);
                w.WriteStartArray("introducers");
                foreach (var intro in ctx.Introducers)
                {
                    w.WriteStartObject();
                    w.WriteString("label", intro.Label);
                    w.WriteBoolean("isDirectTarget", intro.IsDirectTarget);
                    w.WriteBoolean("isProjectReference", intro.IsProjectReference);
                    w.WriteNumber("pathCount", intro.PathCount);
                    w.WriteEndObject();
                }

                w.WriteEndArray();
                w.WriteStartArray("paths");
                foreach (var path in ctx.Paths)
                {
                    w.WriteStartArray();
                    foreach (var seg in path) w.WriteStringValue(seg);
                    w.WriteEndArray();
                }

                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
    });
}
