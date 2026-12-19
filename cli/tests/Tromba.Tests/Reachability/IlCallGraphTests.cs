using Tromba.Reachability;

namespace Tromba.Tests.Reachability;

public sealed class IlCallGraphTests
{
    private static IlReachabilityResult Run(string app) =>
        IlCallGraph.Analyze([IlFixtures.PathOf(app)], [IlFixtures.PathOf("FixtureLib"), IlFixtures.PathOf("FixtureDeep"), IlFixtures.PathOf("FixtureUnused")], TestContext.Current.CancellationToken);

    private static bool Reached(IlReachabilityResult r, string asm, string member) =>
        r.ReachedMembers.TryGetValue(asm, out var set) && set.Contains(member);

    [Fact]
    public void Direct_call_marks_library_used_but_not_unrelated_methods()
    {
        var r = Run("AppSafe");
        Assert.Contains("fixturelib", r.UsedAssemblies);
        Assert.True(Reached(r, "fixturelib", "Lib.Safe.Run"));
        Assert.False(Reached(r, "fixturelib", "Lib.Vuln.Parse"));
        Assert.DoesNotContain("fixturedeep", r.UsedAssemblies);
        Assert.DoesNotContain("fixtureunused", r.UsedAssemblies);
        Assert.Equal(["AppSafe"], r.RootAssemblies);
    }

    [Fact]
    public void Calls_are_followed_through_library_into_transitive_assembly_with_chain()
    {
        var r = Run("AppVuln");
        Assert.True(Reached(r, "fixturelib", "Lib.Vuln.Parse"));
        Assert.True(Reached(r, "fixturedeep", "Deep.Sink.Run"));
        Assert.Equal("Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse", r.Chain("fixturelib", "Lib.Vuln.Parse"));
        Assert.Equal("Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse → Deep.Sink.Run", r.Chain("fixturedeep", "Deep.Sink.Run"));
    }

    [Fact]
    public void Interface_dispatch_reaches_only_instantiated_implementations()
    {
        var b = Run("AppStepB");
        Assert.True(Reached(b, "fixturelib", "Lib.B.Do"));
        Assert.False(Reached(b, "fixturelib", "Lib.A.Do"));
        Assert.False(Reached(b, "fixturelib", "Lib.Vuln.Parse"));

        var a = Run("AppStepA");
        Assert.True(Reached(a, "fixturelib", "Lib.A.Do"));
        Assert.True(Reached(a, "fixturelib", "Lib.Vuln.Parse"));
        Assert.False(Reached(a, "fixturelib", "Lib.B.Do"));
    }

    [Fact]
    public void Compiler_generated_state_machine_is_followed_through_its_field()
    {
        var r = Run("AppAsync");
        Assert.True(Reached(r, "fixturelib", "Lib.Safe.<RunAsync>d__1.MoveNext"));
        Assert.True(Reached(r, "fixturelib", "Lib.Vuln.Other"));
    }

    [Fact]
    public void Root_without_references_uses_nothing_and_missing_files_are_ignored()
    {
        var r = IlCallGraph.Analyze([IlFixtures.PathOf("AppNone")], [IlFixtures.PathOf("FixtureLib"), Path.Combine(IlFixtures.Dir, "does-not-exist.dll")], TestContext.Current.CancellationToken);
        Assert.DoesNotContain("fixturelib", r.UsedAssemblies);
        Assert.Equal(["AppNone", "FixtureLib"], r.LoadedAssemblies);
    }

    [Fact]
    public void Non_assembly_files_are_skipped()
    {
        var junk = Path.Combine(TestSupport.NewTempDir(), "junk.dll");
        File.WriteAllText(junk, "not a PE file");
        var r = IlCallGraph.Analyze([junk], [], TestContext.Current.CancellationToken);
        Assert.Empty(r.RootAssemblies);
    }
}
