using Tromba.Config;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Cli;

/// <summary><c>tromba init [target] [--output path] [--force]</c>: scaffold a validated, commented .tromba/config.yaml.</summary>
internal static class InitCommand
{
    public const string Help = """
        tromba init - scaffold a repository .tromba/config.yaml configuration file

        USAGE
          tromba init [target] [--output <path>] [--force]

        OPTIONS
          -o, --output <path>   Destination (default: <target>/.tromba/config.yaml)
          -f, --force           Overwrite an existing file

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, DateTimeOffset now)
    {
        string? target = null, output = null;
        var force = false;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "-o" or "--output":
                    var v = eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
                    if (string.IsNullOrWhiteSpace(v))
                    {
                        return await Fail(stderr, $"{name} requires a value").ConfigureAwait(false);
                    }

                    output = v.Trim();
                    break;
                case "-f" or "--force":
                    if (eq > 0)
                    {
                        return await Fail(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    }

                    force = true;
                    break;
                default:
                    if (a.StartsWith('-') && a != "-")
                    {
                        return await Fail(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} init'").ConfigureAwait(false);
                    }

                    if (target is not null)
                    {
                        return await Fail(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    }

                    target = a;
                    break;
            }
        }

        var root = Path.GetFullPath(target ?? ".");
        if (File.Exists(root))
        {
            root = Path.GetDirectoryName(root)!;
        }
        else if (!Directory.Exists(root))
        {
            return await Fail(stderr, $"target \"{target}\" is not accessible").ConfigureAwait(false);
        }

        var outPath = Path.GetFullPath(output ?? Path.Combine(root, RepoConfig.FileName));
        if (!force && File.Exists(outPath))
        {
            return await Fail(stderr, $"config file \"{outPath}\" already exists (pass --force to overwrite)").ConfigureAwait(false);
        }

        var eco = ConfigTemplate.DetectEcosystem(root);
        var text = ConfigTemplate.Render(eco, now);
        try
        {
            // Validate before touching the destination so a bad template can never replace a good file.
            RepoConfig.Parse(text).Validate();
            if (output is null)
            {
                var folder = Path.GetDirectoryName(outPath)!;
                RepoConfig.CheckFolder(folder);
                Directory.CreateDirectory(folder);
            }
            AtomicFile.WriteText(outPath, text);
        }
        catch (Exception ex) when (ex is ConfigException or YamlException or IOException or UnauthorizedAccessException)
        {
            return await Fail(stderr, $"write \"{outPath}\": {ex.Message}").ConfigureAwait(false);
        }

        await stdout.WriteLineAsync($"Created {outPath} (detected ecosystem: {eco})").ConfigureAwait(false);
        return ExitCodes.Ok;
    }

    private static async Task<int> Fail(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
