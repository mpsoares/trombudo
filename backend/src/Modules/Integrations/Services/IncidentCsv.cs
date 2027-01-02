using System.Text;
using TrombaPortal.Infrastructure;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>The impact as one row per finding, and one for a package that no scan reported a finding for. Without a match, one row has the warnings.</summary>
internal static class IncidentCsv
{
    public static string Write(IncidentPreview preview)
    {
        var csv = new StringBuilder("Query,Project,Origin,Vendor,Vendor contact,Vendor product version,Tier,Owner team,Ecosystem,Package,Version,Dependency,")
            .AppendLine("Advisory,Finding status,Reachability,VEX status,VEX justification,Ticket,Warnings");
        if (preview.Projects.Length == 0 && preview.Warnings.Length > 0)
            Row([preview.Query, .. new string?[17], string.Join(" ", preview.Warnings)]);
        foreach (var project in preview.Projects)
        foreach (var package in project.Packages)
        foreach (var finding in package.Findings.Cast<IncidentFinding?>().DefaultIfEmpty())
        {
            Row([
                preview.Query, project.ProjectSlug, project.Origin.ToString(), project.VendorName, project.VendorContactEmail, project.VendorProductVersion,
                project.Tier.ToString(), project.OwnerTeam, package.Ecosystem, package.Name, package.Version, package.IsTransitive ? "Transitive" : "Direct",
                finding?.ExternalId, finding is null ? "Inventory match" : finding.Status.ToString(), finding?.Reachability?.ToString(), finding?.VexStatus,
                finding?.VexJustification, finding?.WorkItemId ?? project.IncidentTicket, string.Join(" ", preview.Warnings)
            ]);
        }

        return csv.ToString();

        void Row(string?[] cells) => csv.AppendLine(string.Join(',', cells.Select(CsvText.Cell)));
    }
}
