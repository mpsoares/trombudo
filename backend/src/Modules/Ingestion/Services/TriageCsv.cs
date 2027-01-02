using TrombaPortal.Infrastructure;
using System.Globalization;
using System.Text;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>The CSV download of the triage inbox. People build on these columns, so add new ones at the end.</summary>
internal static class TriageCsv
{
    public const string Header =
        "ProjectSlug,ProjectName,Tier,Group,OwnerTeam,ExternalId,Type,Severity,Status,IsKev,Reachability,Scope,Excluded," +
        "Unconfirmed,EpssScore,Ecosystem,Package,Version,FixedVersion,OverdueSLA,AgeDays,WorkItemId,FirstSeenAt,WorkItemProvider,WorkItemUrl\r\n";

    public static void AppendRow(StringBuilder csv, GlobalFindingListItem f) => csv
        .AppendJoin(',', new[]
        {
            f.ProjectSlug, f.ProjectName, f.ProjectCriticalityTier.ToString(), f.ProjectGroupName, f.ProjectOwnerTeam,
            f.ExternalId, f.Type.ToString(), f.Severity.ToString(), f.Status.ToString(), Bool(f.IsKev),
            f.Reachability?.Status.ToString() ?? "NotAnalysed", f.Scope.ToString(), Bool(f.IsExcluded), Bool(f.IsUnconfirmed),
            f.EpssScore?.ToString(CultureInfo.InvariantCulture), f.Ecosystem, f.PackageName, f.PackageVersion, f.FixedVersion,
            Bool(f.IsOverdueSla), f.AgeDays.ToString(CultureInfo.InvariantCulture), f.WorkItemId, f.FirstSeenAt.ToString("O"),
            f.WorkItemProvider, f.WorkItemUrl
        }.Select(CsvText.Cell))
        .Append("\r\n");

    private static string Bool(bool value) => value ? "true" : "false";
}
