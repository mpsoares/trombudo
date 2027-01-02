using System.Linq.Expressions;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>The <c>maxScore</c> and <c>sort</c> parameters of the package lists. The lowest score comes first, and packages without one last.</summary>
internal static class PackageScoreQuery
{
    public static Dictionary<string, string[]>? Validate(int? maxScore, string? sort, bool enabled)
    {
        var errors = new Dictionary<string, string[]>();
        if (maxScore is < 0 or > 100) errors["maxScore"] = ["maxScore must be between 0 and 100."];
        if (sort is not null && Key(sort) is null) errors["sort"] = ["sort must be score, security, activity, popularity or quality."];
        if (!enabled && (maxScore is not null || sort is not null)) errors[sort is null ? "maxScore" : "sort"] = ["Package scoring is disabled."];
        return errors.Count == 0 ? null : errors;
    }

    /// <summary>Null for no or an unknown name. PostgreSQL puts null scores last.</summary>
    public static Expression<Func<Package, short?>>? Key(string? sort) => sort?.ToLowerInvariant() switch
    {
        "score" => p => p.Score!.OverallScore,
        "security" => p => p.Score!.SecurityScore,
        "activity" => p => p.Score!.ActivityScore,
        "popularity" => p => p.Score!.PopularityScore,
        "quality" => p => p.Score!.QualityScore,
        _ => null
    };

    /// <summary>The same key, for something that has a package.</summary>
    public static Expression<Func<T, short?>> Through<T>(Expression<Func<T, Package>> package, Expression<Func<Package, short?>> key) =>
        Expression.Lambda<Func<T, short?>>(new Replace(key.Parameters[0], package.Body).Visit(key.Body)!, package.Parameters);

    public static PackageScoreInfo? ToInfo(PackageScore? row) => row is null ? null : new(
        row.Status, row.OverallScore, row.SecurityScore, row.ActivityScore, row.PopularityScore, row.QualityScore, row.ScorecardScore, row.MonthlyDownloads,
        row.StarsCount, row.ForksCount, row.LatestPublishedAt, row.SourceRepoUrl, JsonSerializer.Deserialize<string[]>(row.SourcesJson) ?? [],
        PackageScoreRules.ReadFactors(row.FactorsJson), row.CheckedAt);

    private sealed class Replace(Expression from, Expression to) : ExpressionVisitor
    {
        public override Expression? Visit(Expression? node) => node == from ? to : base.Visit(node);
    }
}
