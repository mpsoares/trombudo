namespace Tromba.Model;

/// <summary>Ecosystem identifiers as emitted in reports and OSV queries.</summary>
public static class Ecosystems
{
    public const string NuGet = "NuGet";
    public const string Npm = "npm";

    public static bool IsCaseInsensitive(string ecosystem) => string.Equals(ecosystem, NuGet, StringComparison.Ordinal);

    public static StringComparison NameComparison(string ecosystem) =>
        IsCaseInsensitive(ecosystem) ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
}

public static class AssessmentStatuses
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string Failed = "failed";
}

public static class PolicyStatuses
{
    public const string Pass = "pass";
    public const string Fail = "fail";
    public const string NotEvaluated = "not-evaluated";
}

public static class Severities
{
    public const string Critical = "critical";
    public const string High = "high";
    public const string Medium = "medium";
    public const string Low = "low";
    public const string Unknown = "unknown";

    public static readonly string[] All = [Critical, High, Medium, Low, Unknown];

    /// <summary>critical &gt; high &gt; medium &gt; low &gt; unknown.</summary>
    public static int Rank(string? severity) => severity switch
    {
        Critical => 5,
        High => 4,
        Medium => 3,
        Low => 2,
        _ => 1,
    };

    public static bool IsValid(string s) => Array.IndexOf(All, s) >= 0;
}

public static class DependencyRelationships
{
    public const string Direct = "direct";
    public const string Transitive = "transitive";
    public const string Unknown = "unknown";
}

public static class CoverageStatuses
{
    public const string Assessed = "assessed";
    public const string Unassessed = "unassessed";
    public const string Excluded = "excluded";
    public const string Unsupported = "unsupported";
    public const string Failed = "failed";
}

public static class ExitCodes
{
    public const int Ok = 0;
    public const int PolicyFailure = 1;
    public const int OperationalError = 2;

    /// <summary>Operational errors (partial/failed) always win over policy failure.</summary>
    public static int Compute(string assessmentStatus, string policyStatus)
    {
        if (!string.Equals(assessmentStatus, AssessmentStatuses.Complete, StringComparison.Ordinal))
        {
            return OperationalError;
        }

        return policyStatus switch
        {
            PolicyStatuses.Fail => PolicyFailure,
            PolicyStatuses.Pass => Ok,
            _ => OperationalError,
        };
    }
}

public static class ToolInfo
{
    public const string Name = "tromba";

    /// <summary>
    /// Semantic version of the tool: the assembly's informational version (MSBuild <c>Version</c>, set from the release tag)
    /// without the <c>+commit</c> build metadata, so reports stay byte-identical across rebuilds of the same version.
    /// </summary>
    public static readonly string Version = ReadVersion();

    private static string ReadVersion()
    {
        var v = typeof(ToolInfo).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(v))
        {
            return "0.0.0";
        }

        var plus = v.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? v[..plus] : v;
    }

    /// <summary>
    /// JSON report schema version. Tromba's report.v1 is field-compatible with Vigil's report schema 1.4.0
    /// so Vigil and Tromba reports can be used interchangeably as --baseline inputs.
    /// </summary>
    public const string SchemaVersion = "1.4.0";
}

/// <summary>Static reachability verdicts (opt-in <c>--reachability</c>).</summary>
public static class ReachabilityStatuses
{
    /// <summary>A published vulnerable symbol is statically reached from first-party code.</summary>
    public const string Reachable = "reachable";
    /// <summary>Package code is statically reached, but no vulnerable-symbol data exists (or it cannot be evaluated) for this advisory.</summary>
    public const string PackageReachable = "package-reachable";
    /// <summary>No static path from first-party code to the package (or to any published vulnerable symbol).</summary>
    public const string Unreachable = "unreachable";
    /// <summary>Analysis was not possible (no build output, no sources, build-time-only package, ...).</summary>
    public const string Unknown = "unknown";

    public static readonly string[] All = [Reachable, PackageReachable, Unknown, Unreachable];

    /// <summary>Rollup / sort rank: reachable &gt; package-reachable &gt; unknown &gt; unreachable.</summary>
    public static int Rank(string? status) => status switch
    {
        Reachable => 4,
        PackageReachable => 3,
        Unknown => 2,
        Unreachable => 1,
        _ => 0,
    };
}

public static class ReachabilityLevels
{
    public const string Symbol = "symbol";
    public const string Package = "package";
}
