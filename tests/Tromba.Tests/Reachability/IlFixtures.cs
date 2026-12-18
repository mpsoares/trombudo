using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.Loader;

namespace Tromba.Tests.Reachability;

/// <summary>
/// Builds small real assemblies with PersistedAssemblyBuilder (no compiler, no network) so the IL walker is tested
/// against genuine metadata:
///   FixtureDeep:   Deep.Sink.Run()
///   FixtureLib:    Lib.Vuln.Parse() → Deep.Sink.Run();  Lib.Vuln.Other() → System.Formats.Nrbf.NrbfDecoder.Decode() (a name from
///                  the built-in symbol map);  Lib.Safe.Run();  Lib.Safe.RunVuln() → Vuln.Parse();
///                  Lib.Safe.RunAsync() touches a field of compiler-generated Lib.Safe/&lt;RunAsync&gt;d__1 whose MoveNext → Vuln.Other();
///                  interface Lib.IStep.Do(); Lib.A : IStep (Do → Vuln.Parse); Lib.B : IStep (Do → nothing)
///   FixtureUnused: Unused.Thing.Go()
///   AppSafe / AppVuln / AppStepA / AppStepB / AppAsync / AppNone: Program.Main exercising the above.
/// </summary>
internal static class IlFixtures
{
    private static readonly Lazy<string> Built = new(Build, LazyThreadSafetyMode.ExecutionAndPublication);
    private static AssemblyLoadContext? _alc;

    public static string Dir => Built.Value;

    public static string PathOf(string assembly) => Path.Combine(Dir, assembly + ".dll");

    private const TypeAttributes StaticClass = TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.Class;

    private static string Build()
    {
        var dir = TestSupport.NewTempDir();
        _alc = new AssemblyLoadContext("tromba-il-fixtures", isCollectible: true);

        var deepPath = Save(dir, "FixtureDeep", mb =>
        {
            var t = mb.DefineType("Deep.Sink", StaticClass);
            Static(t, "Run", _ => { });
            t.CreateType();
        });
        var deep = _alc.LoadFromAssemblyPath(deepPath);
        var sinkRun = deep.GetType("Deep.Sink")!.GetMethod("Run")!;

        Save(dir, "FixtureUnused", mb =>
        {
            var t = mb.DefineType("Unused.Thing", StaticClass);
            Static(t, "Go", _ => { });
            t.CreateType();
        });

        var libPath = Save(dir, "FixtureLib", mb =>
        {
            var nrbf = mb.DefineType("System.Formats.Nrbf.NrbfDecoder", StaticClass);
            var decode = Static(nrbf, "Decode", _ => { });
            nrbf.CreateType();

            var vuln = mb.DefineType("Lib.Vuln", StaticClass);
            var parse = Static(vuln, "Parse", il => il.Emit(OpCodes.Call, sinkRun));
            var other = Static(vuln, "Other", il => il.Emit(OpCodes.Call, decode));
            vuln.CreateType();

            var safe = mb.DefineType("Lib.Safe", StaticClass);
            Static(safe, "Run", _ => { });
            Static(safe, "RunVuln", il => il.Emit(OpCodes.Call, parse));
            var sm = safe.DefineNestedType("<RunAsync>d__1", TypeAttributes.NestedPrivate | TypeAttributes.Sealed | TypeAttributes.Class);
            var state = sm.DefineField("<>1__state", typeof(int), FieldAttributes.Public | FieldAttributes.Static);
            var moveNext = sm.DefineMethod("MoveNext", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
            var mil = moveNext.GetILGenerator();
            mil.Emit(OpCodes.Call, other);
            mil.Emit(OpCodes.Ret);
            Static(safe, "RunAsync", il =>
            {
                il.Emit(OpCodes.Ldc_I4_0);
                il.Emit(OpCodes.Stsfld, state);
            });
            safe.CreateType();
            sm.CreateType();

            var istep = mb.DefineType("Lib.IStep", TypeAttributes.Public | TypeAttributes.Interface | TypeAttributes.Abstract);
            var ido = istep.DefineMethod("Do", MethodAttributes.Public | MethodAttributes.Abstract | MethodAttributes.Virtual | MethodAttributes.NewSlot | MethodAttributes.HideBySig, typeof(void), Type.EmptyTypes);
            istep.CreateType();
            Step(mb, "Lib.A", istep, ido, il => il.Emit(OpCodes.Call, parse));
            Step(mb, "Lib.B", istep, ido, _ => { });
        });
        var lib = _alc.LoadFromAssemblyPath(libPath);
        MethodInfo M(string type, string name) => lib.GetType(type)!.GetMethod(name)!;
        ConstructorInfo Ctor(string type) => lib.GetType(type)!.GetConstructor(Type.EmptyTypes)!;

        App(dir, "AppSafe", il => il.Emit(OpCodes.Call, M("Lib.Safe", "Run")));
        App(dir, "AppVuln", il => il.Emit(OpCodes.Call, M("Lib.Safe", "RunVuln")));
        App(dir, "AppAsync", il => il.Emit(OpCodes.Call, M("Lib.Safe", "RunAsync")));
        App(dir, "AppNone", _ => { });
        foreach (var (name, cls) in new[] { ("AppStepA", "Lib.A"), ("AppStepB", "Lib.B") })
        {
            App(dir, name, il =>
            {
                il.Emit(OpCodes.Newobj, Ctor(cls));
                il.Emit(OpCodes.Callvirt, M("Lib.IStep", "Do"));
            });
        }

        return dir;
    }

    private static void Step(ModuleBuilder mb, string name, TypeBuilder istep, MethodBuilder ido, Action<ILGenerator> body)
    {
        var t = mb.DefineType(name, TypeAttributes.Public | TypeAttributes.Class, typeof(object), [istep]);
        t.DefineDefaultConstructor(MethodAttributes.Public);
        var m = t.DefineMethod("Do", MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.Final | MethodAttributes.NewSlot | MethodAttributes.HideBySig, typeof(void), Type.EmptyTypes);
        var il = m.GetILGenerator();
        body(il);
        il.Emit(OpCodes.Ret);
        t.DefineMethodOverride(m, ido);
        t.CreateType();
    }

    private static MethodBuilder Static(TypeBuilder t, string name, Action<ILGenerator> body)
    {
        var m = t.DefineMethod(name, MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        var il = m.GetILGenerator();
        body(il);
        il.Emit(OpCodes.Ret);
        return m;
    }

    private static void App(string dir, string name, Action<ILGenerator> body) => Save(dir, name, mb =>
    {
        var t = mb.DefineType("Program", StaticClass);
        Static(t, "Main", body);
        t.CreateType();
    });

    private static string Save(string dir, string name, Action<ModuleBuilder> define)
    {
        var ab = new PersistedAssemblyBuilder(new AssemblyName(name), typeof(object).Assembly);
        define(ab.DefineDynamicModule(name));
        var path = Path.Combine(dir, name + ".dll");
        ab.Save(path);
        return path;
    }
}
