using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TrombaOperator;

/// <summary>One revision of a Helm release. Helm keeps it in a Secret, together with its chart and values.</summary>
/// <param name="ToolRun">The run of Helm by this tool that wrote it. Later revisions inherit it.</param>
public sealed record ReleaseRevision(string SecretName, int Revision, string Status, string? ToolRun, byte[] Data)
{
    public bool IsPending => Status.StartsWith("pending-", StringComparison.Ordinal);
}

public interface IHelm
{
    /// <summary>Installs or changes a release and, when asked to, waits until its pods are ready.</summary>
    /// <param name="chart">Folder or package of the chart.</param>
    /// <exception cref="HelmException">With the message of Helm.</exception>
    Task ApplyAsync(string companyNamespace, string release, string chart, JsonObject values, long operationId, bool wait, CancellationToken ct);
}

public sealed class HelmException(string message) : Exception(message);

public sealed class HelmCli : IHelm
{
    public const string RunLabel = "tromba-operation";
    private static int runs;

    public async Task ApplyAsync(string companyNamespace, string release, string chart, JsonObject values, long operationId, bool wait,
        CancellationToken ct)
    {
        var start = new ProcessStartInfo("helm") { RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true };
        string[] arguments = ["upgrade", "--install", release, chart, "--namespace", companyNamespace, "--reset-values", "--values", "-",
            "--labels", $"{RunLabel}={operationId}.{Interlocked.Increment(ref runs)}", "--timeout", "6m", .. wait ? ["--wait"] : Array.Empty<string>()];
        foreach (var argument in arguments) start.ArgumentList.Add(argument);

        using var process = Process.Start(start)!;
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(ct);
            var error = process.StandardError.ReadToEndAsync(ct);
            await process.StandardInput.WriteAsync(values.ToJsonString().AsMemory(), ct);
            process.StandardInput.Close();
            await process.WaitForExitAsync(ct);
            await output;
            if (process.ExitCode != 0) throw new HelmException((await error).Trim() is { Length: > 0 } message ? message : $"Helm ended with {process.ExitCode}.");
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }
    }
}

/// <summary>The chart and the values that a company was installed with, so that a change of its state keeps its version.</summary>
public sealed class StoredRelease
{
    private readonly JsonObject chart;
    public bool SupportsQuotaPolicy => chart["values"]?["quotaPolicy"]?.ToString() == "1";
    public bool SupportsPolicy => chart["values"]?["policySchema"]?.ToString() == "1";

    public JsonObject Values { get; }

    /// <summary>The value at this path, or null when the company was installed without it.</summary>
    public string? Value(string part, string name) => (Values[part] as JsonObject)?[name]?.ToString();

    public void Set(string part, string name, JsonNode value)
    {
        if (Values[part] is not JsonObject) Values[part] = new JsonObject();
        Values[part]![name] = value;
    }

    public StoredRelease(byte[] data)
    {
        // Helm encodes it once more than Kubernetes does.
        using var packed = new MemoryStream(Convert.FromBase64String(Encoding.ASCII.GetString(data)));
        using var json = new GZipStream(packed, CompressionMode.Decompress);
        var release = JsonNode.Parse(json)!.AsObject();
        chart = release["chart"]!.AsObject();
        Values = release["config"]?.DeepClone() as JsonObject ?? [];
    }

    public void WriteChart(string folder)
    {
        Write("Chart.yaml", Encoding.UTF8.GetBytes(chart["metadata"]!.ToJsonString()));
        Write("values.yaml", Encoding.UTF8.GetBytes(chart["values"]?.ToJsonString() ?? "{}"));
        if (chart["schema"]?.GetValue<string>() is { Length: > 0 } schema) Write("values.schema.json", Convert.FromBase64String(schema));
        foreach (var file in new[] { "templates", "files" }.SelectMany(kind => chart[kind] as JsonArray ?? []))
            Write(file!["name"]!.GetValue<string>(), Convert.FromBase64String(file["data"]!.GetValue<string>()));

        void Write(string name, byte[] content)
        {
            var root = Path.GetFullPath(folder) + Path.DirectorySeparatorChar;
            var path = Path.GetFullPath(Path.Combine(root, name));
            if (!path.StartsWith(root, StringComparison.Ordinal)) throw new JsonException($"The chart has a file outside its folder: {name}");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, content);
        }
    }
}
