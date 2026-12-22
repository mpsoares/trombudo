using Tromba.Config;
using Tromba.Portal;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed class PortalContextTests
{
    [Theory]
    [InlineData("--portal-project", "chosen")]
    [InlineData("TROMBA_PORTAL_PROJECT", "chosen")]
    [InlineData("GITHUB_REPOSITORY", "team-chosen")]
    [InlineData("CI_PROJECT_PATH", "team-chosen")]
    [InlineData("BUILD_REPOSITORY_NAME", "chosen")]
    [InlineData("CI_PROJECT_NAME", "chosen")]
    [InlineData("directory name", "web")]
    [InlineData("default", "default-project")]
    public void Resolve_ReportsWinningSlugSource(string source, string slug)
    {
        var tempOutsideGit = source == "directory name"
            ? Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"tromba-dir-{Guid.NewGuid():N}", "web")).FullName
            : null;
        var target = source == "default"
            ? Path.GetPathRoot(TestSupport.Mixed)!
            : tempOutsideGit ?? Path.Combine(TestSupport.Mixed, "web");
        try
        {
            var opts = new ScanOptions
            {
                PortalUrl = "https://portal.test",
                ApiKey = "test-key",
                PortalProject = source == "--portal-project" ? "Chosen" : null,
            };
            string? Env(string key)
            {
                if (source == key) return key is "GITHUB_REPOSITORY" or "CI_PROJECT_PATH" ? "Team/Chosen" : "Chosen";
                if (key == "GITHUB_REPOSITORY" && source is "--portal-project" or "TROMBA_PORTAL_PROJECT") return "Other/Repo";
                if (key == "BUILD_REPOSITORY_NAME" && source is "GITHUB_REPOSITORY" or "CI_PROJECT_PATH") return "Display name";
                return null;
            }

            var context = PortalContext.Resolve(opts, target, null, Env, []);
            Assert.NotNull(context);
            Assert.Equal(source, context.ProjectSlugSource);
            Assert.Equal(slug, context.ProjectSlug);
            Assert.False(context.CreateProject);
            if (source is "GITHUB_REPOSITORY" or "CI_PROJECT_PATH") Assert.Equal("Display name", context.ProjectName);
        }
        finally
        {
            if (tempOutsideGit is not null)
            {
                var parent = Path.GetDirectoryName(tempOutsideGit);
                if (parent is not null && Directory.Exists(parent)) Directory.Delete(parent, true);
            }
        }
    }

    [Theory]
    [InlineData("1", true)]
    [InlineData("YES", true)]
    [InlineData(" on ", true)]
    [InlineData("false", false)]
    [InlineData("0", false)]
    public void Resolve_CreationUsesStandardTruthyValues(string value, bool expected)
    {
        var opts = new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key" };
        var context = PortalContext.Resolve(opts, TestSupport.Mixed, null,
            key => key == "TROMBA_PORTAL_CREATE_PROJECT" ? value : null, []);
        Assert.NotNull(context);
        Assert.Equal(expected, context.CreateProject);
    }

    [Fact]
    public void Resolve_CreationWithoutPortalIsIgnored()
    {
        var opts = new ScanOptions { PortalCreateProject = true };
        var warnings = new List<string>();
        Assert.Null(PortalContext.Resolve(opts, TestSupport.Mixed, null, _ => null, warnings));
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData("portal_create_project: true")]
    [InlineData("portal:\n  create_project: true")]
    public void RepositoryConfig_CannotOptIntoProjectCreation(string yaml)
    {
        Assert.Throws<ConfigException>(() => RepoConfig.Parse(yaml));
    }
}
