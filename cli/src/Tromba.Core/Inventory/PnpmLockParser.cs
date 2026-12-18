using System.Globalization;
using System.Text;
using Tromba.Config;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Inventory;

/// <summary>
/// pnpm-lock.yaml parser for lockfileVersion 5.x, 6.x and 9.x. Importers (or the top-level dependency maps of a single-project
/// v5/v6 lockfile) give per-workspace direct dependencies; <c>packages</c> (v5/v6) or <c>snapshots</c> (v9) give the resolved
/// graph. Peer-dependency suffixes (<c>(react@18.2.0)</c>, v5 <c>_react@18.2.0</c>) are folded so each <c>name@version</c>
/// is one package. Workspace links are internal; git/tarball/directory packages become unresolved coverage items.
/// </summary>
public static class PnpmLockParser
{
    public static InventoryParseResult Parse(string lockPath, string projectDisplayPath, string inventoryDisplayPath)
    {
        var (content, hash) = FileUtil.ReadWithHash(lockPath);
        var text = Encoding.UTF8.GetString(content.Span);
        var res = new InventoryParseResult
        {
            InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = "pnpm-lock.yaml", Ecosystem = Ecosystems.Npm },
        };

        YamlMapping root;
        try
        {
            root = YamlParser.Parse(LastDocument(text)) as YamlMapping ?? throw new InvalidDataException($"malformed pnpm-lock.yaml ({inventoryDisplayPath}): root is not a mapping");
        }
        catch (YamlException ex)
        {
            throw new InvalidDataException($"malformed pnpm-lock.yaml ({inventoryDisplayPath}): {ex.Message}", ex);
        }

        var versionText = Str(root["lockfileVersion"]) ?? "";
        var dot = versionText.IndexOf('.', StringComparison.Ordinal);
        if (!int.TryParse(dot > 0 ? versionText[..dot] : versionText, NumberStyles.None, CultureInfo.InvariantCulture, out var major) || major < 5)
        {
            throw new UnsupportedLockfileException(
                $"unsupported pnpm lockfile version: lockfileVersion {(versionText.Length == 0 ? "missing" : versionText)} in {inventoryDisplayPath} (only versions 5.x, 6.x and 9.x are supported)");
        }

        var builder = new NpmGraphBuilder(projectDisplayPath, inventoryDisplayPath);
        var projectDir = Path.GetDirectoryName(Path.GetFullPath(lockPath))!;

        // Packages: key -> (name, version) and metadata; v9 graph edges live in snapshots.
        var meta = root["packages"] as YamlMapping;
        var graph = major >= 9 ? root["snapshots"] as YamlMapping : meta;
        var nonRegistry = new Dictionary<string, string>(StringComparer.Ordinal); // canonical key -> reason
        var integrityByKey = new Dictionary<string, List<ComponentHash>>(StringComparer.Ordinal);
        if (meta is not null)
        {
            foreach (var (k, v) in meta.Entries)
            {
                if (ParsePackageKey(k.Value ?? "", major) is not { } id)
                {
                    continue;
                }

                var resolution = (v as YamlMapping)?["resolution"] as YamlMapping;
                var type = Str(resolution?["type"]);
                var tarball = Str(resolution?["tarball"]);
                var integrity = Str(resolution?["integrity"]);
                var reason = type switch
                {
                    "git" => "ambiguous git dependency origin; skipped advisory query",
                    "directory" => "ambiguous file: dependency origin; skipped advisory query",
                    _ when tarball is not null && integrity is null && !LooksLikeVersion(id.Version) => "ambiguous direct HTTP(S) tarball dependency origin; skipped advisory query",
                    _ when !LooksLikeVersion(id.Version) => "non-registry pnpm package origin; skipped advisory query",
                    _ => null,
                };
                if (reason is not null)
                {
                    nonRegistry[id.Key] = reason;
                    builder.AddUnresolved(Str((v as YamlMapping)?["name"]) ?? id.Name, k.Value, reason);
                }
                else if (PackageHashes.FromSri(integrity) is { } parsedHashes)
                {
                    integrityByKey[id.Key] = PackageHashes.Merge(integrityByKey.GetValueOrDefault(id.Key), parsedHashes)!;
                }
            }
        }

        string? Ref(string depName, string? value)
        {
            if (value is null || value.StartsWith("link:", StringComparison.Ordinal))
            {
                return null;
            }

            if (value.StartsWith("file:", StringComparison.Ordinal))
            {
                builder.AddUnresolved(depName, value, "ambiguous file: dependency origin; skipped advisory query");
                return null;
            }

            (string Name, string Version, string Key)? id;
            var head = value.Split('(')[0];
            if (head.StartsWith('/') || (major >= 6 && head.IndexOf('@', 1) > 0))
            {
                id = ParsePackageKey(value, major);
            }
            else
            {
                var v = StripPeers(value, major);
                id = (depName, v, NpmGraphBuilder.KeyOf(depName, v));
            }

            if (id is not { } x || nonRegistry.ContainsKey(NpmGraphBuilder.KeyOf(x.Name, x.Version)))
            {
                return null;
            }

            if (!LooksLikeVersion(x.Version))
            {
                builder.AddUnresolved(depName, value, "non-registry pnpm package origin; skipped advisory query");
                return null;
            }

            return NpmGraphBuilder.KeyOf(x.Name, x.Version);
        }

        if (graph is not null)
        {
            foreach (var (k, v) in graph.Entries)
            {
                if (ParsePackageKey(k.Value ?? "", major) is not { } id || nonRegistry.ContainsKey(NpmGraphBuilder.KeyOf(id.Name, id.Version)))
                {
                    continue;
                }

                var p = builder.GetOrAdd(id.Name, id.Version);
                if (v is not YamlMapping m)
                {
                    continue;
                }

                foreach (var (section, set) in new[] { ("dependencies", p.Deps), ("optionalDependencies", p.OptionalDeps) })
                {
                    if (m[section] is YamlMapping deps)
                    {
                        foreach (var (dn, dv) in deps.Entries)
                        {
                            if (Ref(dn.Value ?? "", Str(dv)) is { } ck)
                            {
                                set.Add(ck);
                            }
                        }
                    }
                }
            }
        }

        // v9 packages without a snapshot entry still exist as resolved packages.
        if (meta is not null && major >= 9)
        {
            foreach (var (k, _) in meta.Entries)
            {
                if (ParsePackageKey(k.Value ?? "", major) is { } id && !nonRegistry.ContainsKey(NpmGraphBuilder.KeyOf(id.Name, id.Version)))
                {
                    builder.GetOrAdd(id.Name, id.Version);
                }
            }
        }

        // Importers (workspaces) or single-project top-level maps.
        var importers = new List<(string Ctx, YamlMapping Map)>();
        if (root["importers"] is YamlMapping imp)
        {
            foreach (var (k, v) in imp.Entries)
            {
                if (v is YamlMapping m)
                {
                    var ctx = FileUtil.ToSlash(k.Value ?? ".").TrimEnd('/');
                    importers.Add((ctx.Length == 0 ? "." : ctx, m));
                }
            }
        }
        else
        {
            importers.Add((".", root));
        }

        builder.AddContext(".");
        foreach (var (ctx, m) in importers.OrderBy(i => i.Ctx, StringComparer.Ordinal))
        {
            if (ctx != ".")
            {
                res.WorkspaceDirs.Add(Path.GetFullPath(Path.Combine(projectDir, ctx)));
            }

            var specifiers = m["specifiers"] as YamlMapping; // v5
            foreach (var (section, kind) in new[] { ("dependencies", NpmGraphBuilder.DepKind.Prod), ("optionalDependencies", NpmGraphBuilder.DepKind.Optional), ("devDependencies", NpmGraphBuilder.DepKind.Dev) })
            {
                if (m[section] is not YamlMapping deps)
                {
                    continue;
                }

                foreach (var (dn, dv) in deps.Entries)
                {
                    var name = dn.Value ?? "";
                    string? version;
                    string spec;
                    if (dv is YamlMapping dm)
                    {
                        version = Str(dm["version"]);
                        spec = Str(dm["specifier"]) ?? version ?? "";
                    }
                    else
                    {
                        version = Str(dv);
                        spec = Str(specifiers?[name]) ?? version ?? "";
                    }

                    if (version is null || version.StartsWith("link:", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var key = Ref(name, version);
                    if (key is not null)
                    {
                        builder.GetOrAdd(key[..key.LastIndexOf('@')], key[(key.LastIndexOf('@') + 1)..]);
                        builder.AddDirect(ctx, new NpmGraphBuilder.Direct(name, key, spec, kind));
                        var target = key[..key.LastIndexOf('@')];
                        if (!string.Equals(target, name, StringComparison.Ordinal))
                        {
                            AliasOf(builder, key, name);
                        }
                    }
                }
            }
        }

        foreach (var (key, hashes) in integrityByKey)
        {
            var at = key.LastIndexOf('@');
            if (at > 0 && builder.Contains(key))
            {
                var p = builder.GetOrAdd(key[..at], key[(at + 1)..]);
                p.Hashes = PackageHashes.Merge(p.Hashes, hashes);
            }
        }

        builder.Build(res, FileUtil.BaseName(projectDisplayPath), projectDir);
        return res;
    }

    private static void AliasOf(NpmGraphBuilder builder, string key, string alias)
    {
        var at = key.LastIndexOf('@');
        builder.GetOrAdd(key[..at], key[(at + 1)..]).Alias ??= alias;
    }

    /// <summary>pnpm 9+ may prepend an environment document; the dependency lockfile is the last YAML document.</summary>
    internal static string LastDocument(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var lastMarker = -1;
        var contentBefore = false;
        for (var i = 0; i < lines.Length; i++)
        {
            if (lines[i].TrimEnd() == "---")
            {
                if (contentBefore)
                {
                    lastMarker = i;
                }

                continue;
            }

            if (lines[i].Trim().Length > 0 && !lines[i].TrimStart().StartsWith('#'))
            {
                contentBefore = true;
            }
        }

        return lastMarker < 0 ? text : string.Join('\n', lines[(lastMarker + 1)..]);
    }

    /// <summary>
    /// "/name@1.2.3(peer@1)" (v6), "name@1.2.3(peer@1)" (v9), "/name/1.2.3_peer@1" (v5), "/@scope/name/1.2.3" (v5).
    /// Returns null for non-package keys.
    /// </summary>
    internal static (string Name, string Version, string Key)? ParsePackageKey(string key, int major)
    {
        var k = key.Trim();
        if (k.Length == 0)
        {
            return null;
        }

        var hadSlash = k.StartsWith('/');
        if (hadSlash)
        {
            k = k[1..];
        }

        var paren = k.IndexOf('(', StringComparison.Ordinal);
        if (paren > 0)
        {
            k = k[..paren];
        }

        string name, version;
        var at = k.IndexOf('@', k.StartsWith('@') ? 1 : 0);
        if (major < 6 && hadSlash && at < 0)
        {
            // v5: /name/version or /@scope/name/version
            var slash = k.LastIndexOf('/');
            if (slash <= 0)
            {
                return null;
            }

            name = k[..slash];
            version = StripPeers(k[(slash + 1)..], major);
        }
        else
        {
            if (at <= 0)
            {
                return null;
            }

            name = k[..at];
            version = StripPeers(k[(at + 1)..], major);
        }

        return name.Length == 0 || version.Length == 0 ? null : (name, version, NpmGraphBuilder.KeyOf(name, version));
    }

    private static string StripPeers(string v, int major)
    {
        var paren = v.IndexOf('(', StringComparison.Ordinal);
        if (paren > 0)
        {
            v = v[..paren];
        }

        if (major < 6)
        {
            var us = v.IndexOf('_', StringComparison.Ordinal);
            if (us > 0)
            {
                v = v[..us];
            }
        }

        return v.Trim();
    }

    private static bool LooksLikeVersion(string v) => v.Length > 0 && char.IsAsciiDigit(v[0]) && !v.Contains('/', StringComparison.Ordinal) && !v.Contains(':', StringComparison.Ordinal);

    private static string? Str(YamlNode? n) => n is YamlScalar s ? s.Value : null;
}
