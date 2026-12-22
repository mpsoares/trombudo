namespace Tromba.Engine;

/// <summary>Cross-platform path/filename heuristics for test projects (directories like tests/, names like *.Tests).</summary>
public static class TestProjectDetector
{
    private static readonly HashSet<string> TestDirNames = new(StringComparer.Ordinal)
    {
        "test", "tests", "__tests__", "spec", "specs", "e2e", "testing", "unittests", "unittest", "integrationtests", "integrationtest",
        "functionaltests", "acceptancetests", "e2etests", "endtoendtests", "testcontext", "testhelpers", "testutils",
    };

    private static readonly string[] DirPrefixes = ["test.", "tests."];

    private static readonly string[] DirSuffixes =
    [
        ".test", ".tests", "_test", "_tests", "-test", "-tests", ".e2e", "_e2e", "-e2e", ".unittest", ".unittests", ".integrationtest", ".integrationtests",
        ".functionaltests", ".acceptancetests", ".e2etests", ".testing", "unittests", "integrationtests", "functionaltests", "acceptancetests", "e2etests",
    ];

    private static readonly string[] FileSuffixes = [".test", ".tests", "_test", "_tests", "-test", "-tests", ".e2e", "_e2e", "-e2e", "tests", "test", ".testing"];

    private static readonly string[] Infixes = ["testclient", "testservice", "testdbcontext", "testhelpers", "testutils"];

    public static bool IsTestPath(string projectPath)
    {
        var segs = projectPath.Replace('\\', '/').ToLowerInvariant().Split('/');
        for (var i = 0; i < segs.Length; i++)
        {
            var seg = segs[i];
            if (seg.Length == 0)
            {
                continue;
            }

            if (i < segs.Length - 1)
            {
                if (TestDirNames.Contains(seg)
                    || DirPrefixes.Any(p => seg.StartsWith(p, StringComparison.Ordinal))
                    || DirSuffixes.Any(s => seg.EndsWith(s, StringComparison.Ordinal))
                    || Infixes.Any(x => seg.Contains(x, StringComparison.Ordinal)))
                {
                    return true;
                }
            }
            else
            {
                var dot = seg.LastIndexOf('.');
                var baseName = dot > 0 ? seg[..dot] : seg;
                if (DirPrefixes.Any(p => baseName.StartsWith(p, StringComparison.Ordinal))
                    || FileSuffixes.Any(s => baseName.EndsWith(s, StringComparison.Ordinal))
                    || Infixes.Any(x => baseName.Contains(x, StringComparison.Ordinal)))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
