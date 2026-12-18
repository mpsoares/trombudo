using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace Tromba.Reachability;

/// <summary>Outcome of a whole-program IL reference walk for one built project.</summary>
public sealed class IlReachabilityResult
{
    private readonly Dictionary<string, string?> _pred;

    internal IlReachabilityResult(HashSet<string> used, Dictionary<string, HashSet<string>> reached, Dictionary<string, string?> pred, Dictionary<string, string> firstEntry, List<string> roots, List<string> loaded)
    {
        UsedAssemblies = used;
        ReachedMembers = reached;
        _pred = pred;
        FirstEntry = firstEntry;
        RootAssemblies = roots;
        LoadedAssemblies = loaded;
    }

    /// <summary>Lower-cased simple names of assemblies referenced from reached code (or root metadata).</summary>
    public IReadOnlySet<string> UsedAssemblies { get; }

    /// <summary>Lower-cased assembly name → canonical member keys ("Ns.Type.Member") reached in it.</summary>
    public IReadOnlyDictionary<string, HashSet<string>> ReachedMembers { get; }

    /// <summary>Lower-cased assembly name → first reached node key in it (for evidence).</summary>
    public IReadOnlyDictionary<string, string> FirstEntry { get; }

    public IReadOnlyList<string> RootAssemblies { get; }

    public IReadOnlyList<string> LoadedAssemblies { get; }

    /// <summary>Evidence call chain ending at a reached node of <paramref name="assemblyLower"/> ("A.B.M → C.D.N → ...").</summary>
    public string? Chain(string assemblyLower, string memberKey) => ChainFor(assemblyLower + "!" + memberKey);

    public string? EntryChain(string assemblyLower) => FirstEntry.TryGetValue(assemblyLower, out var k) ? ChainFor(k) : null;

    private string? ChainFor(string nodeKey)
    {
        if (!_pred.ContainsKey(nodeKey))
        {
            return null;
        }

        var chain = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? cur = nodeKey;
        while (cur is not null && seen.Add(cur) && chain.Count < 64)
        {
            chain.Add(Display(cur));
            cur = _pred.GetValueOrDefault(cur);
        }

        chain.Reverse();
        if (chain.Count > 6)
        {
            chain = [.. chain.Take(2), "…", .. chain.TakeLast(3)];
        }

        return string.Join(" → ", chain);
    }

    private static string Display(string nodeKey)
    {
        var bang = nodeKey.IndexOf('!', StringComparison.Ordinal);
        return bang >= 0 ? nodeKey[(bang + 1)..] : nodeKey;
    }
}

/// <summary>
/// Conservative, dependency-free (System.Reflection.Metadata) IL reachability: every method of the first-party
/// (root) assemblies is a root; call/callvirt/newobj/ldftn/ldvirtftn/jmp edges, field and type tokens and custom
/// attribute constructors are followed into loaded library assemblies. Virtual and interface calls are resolved by
/// rapid type analysis (overrides in subtypes whose constructor is reached; value types once boxed/initialized; every
/// first-party type counts as instantiated because all first-party methods are roots), static constructors run when a type is
/// touched, compiler-generated state machines and closures are followed through their field/type tokens, and types
/// passed as generic arguments or via ldtoken have their constructors reached (DI/reflection activation).
/// Not modelled: reflection by string, dynamic assembly loading, native/interop calls, and IL in assemblies that were
/// not found on disk (their references still mark the assembly as used).
/// </summary>
public static class IlCallGraph
{
    public static IlReachabilityResult Analyze(IReadOnlyList<string> rootPaths, IReadOnlyList<string> libraryPaths, CancellationToken ct = default)
    {
        var assemblies = new List<IlAssembly>();
        var byName = new Dictionary<string, IlAssembly>(StringComparer.Ordinal);
        try
        {
            foreach (var (path, isRoot) in rootPaths.Select(p => (p, true)).Concat(libraryPaths.Select(p => (p, false))))
            {
                if (IlAssembly.TryOpen(path, isRoot, assemblies.Count) is not { } a)
                {
                    continue;
                }

                if (!byName.TryAdd(a.NameLower, a))
                {
                    a.Dispose();
                    continue;
                }

                assemblies.Add(a);
            }

            var walker = new Walker(assemblies, byName, ct);
            walker.Run();
            return walker.Result();
        }
        finally
        {
            foreach (var a in assemblies)
            {
                a.Dispose();
            }
        }
    }

    /// <summary>"Ns.Outer/Inner`1" → "Ns.Outer.Inner".</summary>
    internal static string Canonical(string fullName)
    {
        var sb = new System.Text.StringBuilder(fullName.Length);
        for (var i = 0; i < fullName.Length; i++)
        {
            var c = fullName[i];
            if (c == '`')
            {
                while (i + 1 < fullName.Length && char.IsAsciiDigit(fullName[i + 1]))
                {
                    i++;
                }

                continue;
            }

            sb.Append(c == '/' ? '.' : c);
        }

        return sb.ToString();
    }

    private sealed class Walker(List<IlAssembly> assemblies, Dictionary<string, IlAssembly> byName, CancellationToken ct)
    {
        private readonly HashSet<string> _used = new(StringComparer.Ordinal);
        private readonly Dictionary<string, HashSet<string>> _reached = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string?> _pred = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _firstEntry = new(StringComparer.Ordinal);
        private readonly HashSet<(int, int)> _visited = [];
        private readonly Queue<(IlAssembly Asm, MethodDefinitionHandle Method, string Key)> _queue = new();
        private readonly Dictionary<(int, int), HashSet<string>> _supertypes = [];
        private readonly HashSet<(int, int)> _instantiated = [];
        private readonly Dictionary<string, List<(IlAssembly, TypeDefinitionHandle)>> _instantiatedBySuper = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<(string Name, string Pred)>> _pendingVirtual = new(StringComparer.Ordinal);
        private readonly HashSet<(string, string)> _virtualSeen = [];
        private readonly HashSet<(int, int)> _cctorSeen = [];

        public void Run()
        {
            foreach (var root in assemblies.Where(a => a.IsRoot))
            {
                var md = root.Md;
                foreach (var th in md.TypeDefinitions)
                {
                    foreach (var mh in md.GetTypeDefinition(th).GetMethods())
                    {
                        Enqueue(root, mh, null);
                    }
                }

                var attrPred = "[" + root.Name + " attributes]";
                foreach (var ch in md.CustomAttributes)
                {
                    var ctor = md.GetCustomAttribute(ch).Constructor;
                    if (ResolveMethod(root, ctor) is { } m)
                    {
                        Call(m, attrPred, virtualCall: false);
                    }
                }

                // Type references anywhere in root metadata (signatures, base types, generic arguments) mark use.
                foreach (var tr in md.TypeReferences)
                {
                    var (asm, full) = TypeRefName(root, tr);
                    if (asm.Length > 0 && asm != root.NameLower)
                    {
                        Touch(asm, Canonical(full), root.Name);
                    }
                }
            }

            while (_queue.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var (asm, mh, key) = _queue.Dequeue();
                Scan(asm, mh, key);
            }
        }

        public IlReachabilityResult Result() => new(
            _used, _reached, _pred, _firstEntry,
            assemblies.Where(a => a.IsRoot).Select(a => a.Name).ToList(),
            assemblies.Select(a => a.Name).ToList());

        private void Touch(string asmLower, string memberKey, string? predKey)
        {
            _used.Add(asmLower);
            if (!_reached.TryGetValue(asmLower, out var set))
            {
                _reached[asmLower] = set = new HashSet<string>(StringComparer.Ordinal);
            }

            set.Add(memberKey);
            var node = asmLower + "!" + memberKey;
            if (_pred.TryAdd(node, predKey))
            {
                _firstEntry.TryAdd(asmLower, node);
            }
        }

        private void Enqueue(IlAssembly asm, MethodDefinitionHandle mh, string? predKey)
        {
            // Already visited: its member key was touched and its first predecessor recorded on the first visit.
            if (_visited.Contains((asm.Index, MetadataTokens.GetToken(mh))))
            {
                return;
            }

            var md = asm.Md;
            var def = md.GetMethodDefinition(mh);
            var name = md.GetString(def.Name);
            var key = Canonical(asm.TypeFullName(def.GetDeclaringType())) + "." + name;
            Touch(asm.NameLower, key, predKey);
            if (_visited.Add((asm.Index, MetadataTokens.GetToken(mh))))
            {
                _queue.Enqueue((asm, mh, asm.NameLower + "!" + key));
                if (name == ".ctor")
                {
                    Instantiated(asm, def.GetDeclaringType());
                }
            }
        }

        private void EnqueueType(IlAssembly asm, TypeDefinitionHandle th, string? predKey, Func<MethodDefinition, string, bool> filter)
        {
            var md = asm.Md;
            foreach (var mh in md.GetTypeDefinition(th).GetMethods())
            {
                var def = md.GetMethodDefinition(mh);
                if (filter(def, md.GetString(def.Name)))
                {
                    Enqueue(asm, mh, predKey);
                }
            }
        }

        private void Cctor(IlAssembly asm, TypeDefinitionHandle th, string predKey)
        {
            if (_cctorSeen.Add((asm.Index, MetadataTokens.GetToken(th))))
            {
                EnqueueType(asm, th, predKey, (_, n) => n == ".cctor");
            }
        }

        private void Ctors(TypeName t, string predKey)
        {
            if (t.Asm.Length > 0 && byName.TryGetValue(t.Asm, out var a) && a.FindType(t.Full) is { } th)
            {
                EnqueueType(a, th, predKey, (_, n) => n is ".ctor" or ".cctor");
            }

            foreach (var arg in t.Args)
            {
                Ctors(arg, predKey);
            }
        }

        private void Call(MethodRef m, string predKey, bool virtualCall)
        {
            if (m.Type.Asm.Length == 0)
            {
                return;
            }

            var typeKey = Canonical(m.Type.Full);
            Touch(m.Type.Asm, typeKey + "." + m.Name, predKey);
            var node = m.Type.Asm + "!" + typeKey + "." + m.Name;
            var isVirtual = virtualCall;
            if (byName.TryGetValue(m.Type.Asm, out var target) && target.FindType(m.Type.Full) is { } th)
            {
                foreach (var mh in target.Methods(th, m.Name))
                {
                    isVirtual |= (target.Md.GetMethodDefinition(mh).Attributes & MethodAttributes.Virtual) != 0;
                    Enqueue(target, mh, node);
                }

                Cctor(target, th, node);
            }

            if (isVirtual)
            {
                VirtualCall(m.Type.Full, m.Name, node);
            }

            foreach (var arg in m.MethodTypeArgs)
            {
                Ctors(arg, node);
            }

            foreach (var arg in m.Type.Args)
            {
                Ctors(arg, node);
            }
        }

        private void Field(IlAssembly from, EntityHandle token, string predKey)
        {
            TypeName type;
            string name;
            var md = from.Md;
            if (token.Kind == HandleKind.FieldDefinition)
            {
                var fd = md.GetFieldDefinition((FieldDefinitionHandle)token);
                type = new TypeName(from.NameLower, from.TypeFullName(fd.GetDeclaringType()), []);
                name = md.GetString(fd.Name);
            }
            else if (token.Kind == HandleKind.MemberReference)
            {
                var mr = md.GetMemberReference((MemberReferenceHandle)token);
                if (ParentType(from, mr.Parent) is not { } t)
                {
                    return;
                }

                type = t;
                name = md.GetString(mr.Name);
            }
            else
            {
                return;
            }

            if (type.Asm.Length == 0)
            {
                return;
            }

            var typeKey = Canonical(type.Full);
            Touch(type.Asm, typeKey + "." + name, predKey);
            if (byName.TryGetValue(type.Asm, out var target) && target.FindType(type.Full) is { } th)
            {
                var node = type.Asm + "!" + typeKey + "." + name;
                Cctor(target, th, node);
                if (IsCompilerGenerated(type.Full))
                {
                    EnqueueType(target, th, node, (_, _) => true); // async/iterator state machine, closure
                }
            }
        }

        private void Type(IlAssembly from, EntityHandle token, string predKey, bool activate)
        {
            if (TypeOf(from, token) is not { } t || t.Asm.Length == 0)
            {
                return;
            }

            Touch(t.Asm, Canonical(t.Full), predKey);
            var node = t.Asm + "!" + Canonical(t.Full);
            if (byName.TryGetValue(t.Asm, out var target) && target.FindType(t.Full) is { } th)
            {
                Cctor(target, th, node);
                if (Supertypes(target, th).Contains("System.ValueType"))
                {
                    Instantiated(target, th); // structs are created without a constructor call
                }

                if (IsCompilerGenerated(t.Full))
                {
                    EnqueueType(target, th, node, (_, _) => true);
                }
            }

            if (activate)
            {
                Ctors(t, node);
            }
        }

        private static bool IsCompilerGenerated(string full)
        {
            var slash = full.LastIndexOf('/');
            var simple = slash >= 0 ? full[(slash + 1)..] : full;
            return simple.StartsWith('<');
        }

        /// <summary>Full names of every base class and implemented interface (transitively, across loaded assemblies).</summary>
        private HashSet<string> Supertypes(IlAssembly asm, TypeDefinitionHandle th)
        {
            var key = (asm.Index, MetadataTokens.GetToken(th));
            if (_supertypes.TryGetValue(key, out var cached))
            {
                return cached;
            }

            var result = new HashSet<string>(StringComparer.Ordinal);
            _supertypes[key] = result; // cycle guard
            var td = asm.Md.GetTypeDefinition(th);
            var direct = new List<EntityHandle>();
            if (!td.BaseType.IsNil)
            {
                direct.Add(td.BaseType);
            }

            direct.AddRange(td.GetInterfaceImplementations().Select(ih => asm.Md.GetInterfaceImplementation(ih).Interface));
            foreach (var h in direct)
            {
                if (TypeOf(asm, h) is not { } t || t.Full.Length == 0)
                {
                    continue;
                }

                result.Add(t.Full);
                if (byName.TryGetValue(t.Asm, out var ba) && ba.FindType(t.Full) is { } bth)
                {
                    result.UnionWith(Supertypes(ba, bth));
                }
            }

            return result;
        }

        /// <summary>Rapid type analysis: a type counts as instantiated once any of its constructors is reached.</summary>
        private void Instantiated(IlAssembly asm, TypeDefinitionHandle th)
        {
            if (!_instantiated.Add((asm.Index, MetadataTokens.GetToken(th))))
            {
                return;
            }

            foreach (var super in Supertypes(asm, th).Append(asm.TypeFullName(th)))
            {
                if (!_instantiatedBySuper.TryGetValue(super, out var list))
                {
                    _instantiatedBySuper[super] = list = [];
                }

                list.Add((asm, th));
                if (_pendingVirtual.TryGetValue(super, out var pending))
                {
                    foreach (var (name, pred) in pending.ToList())
                    {
                        Dispatch(asm, th, name, pred);
                    }
                }
            }
        }

        private void Dispatch(IlAssembly asm, TypeDefinitionHandle th, string name, string pred)
        {
            var dotted = "." + name;
            EnqueueType(asm, th, pred, (d, n) => (d.Attributes & MethodAttributes.Static) == 0 && (n == name || n.EndsWith(dotted, StringComparison.Ordinal)));
        }

        /// <summary>Virtual/interface call: reaches overrides in instantiated subtypes, now and as more types get instantiated.</summary>
        private void VirtualCall(string baseFull, string name, string pred)
        {
            if (!_virtualSeen.Add((baseFull, name)))
            {
                return;
            }

            if (!_pendingVirtual.TryGetValue(baseFull, out var pending))
            {
                _pendingVirtual[baseFull] = pending = [];
            }

            pending.Add((name, pred));
            if (_instantiatedBySuper.TryGetValue(baseFull, out var types))
            {
                foreach (var (a, th) in types.ToList())
                {
                    Dispatch(a, th, name, pred);
                }
            }
        }

        private void Scan(IlAssembly asm, MethodDefinitionHandle mh, string selfKey)
        {
            var def = asm.Md.GetMethodDefinition(mh);
            if (def.RelativeVirtualAddress == 0)
            {
                return;
            }

            MethodBodyBlock body;
            try
            {
                body = asm.Pe.GetMethodBody(def.RelativeVirtualAddress);
            }
            catch (BadImageFormatException)
            {
                return;
            }

            var il = body.GetILReader();
            while (il.RemainingBytes > 0)
            {
                int op = il.ReadByte();
                if (op == 0xFE)
                {
                    if (il.RemainingBytes == 0)
                    {
                        return;
                    }

                    op = 0xFE00 | il.ReadByte();
                }

                switch (OperandOf(op))
                {
                    case Operand.None:
                        break;
                    case Operand.Skip1:
                        Skip(ref il, 1);
                        break;
                    case Operand.Skip2:
                        Skip(ref il, 2);
                        break;
                    case Operand.Skip4:
                        Skip(ref il, 4);
                        break;
                    case Operand.Skip8:
                        Skip(ref il, 8);
                        break;
                    case Operand.Switch:
                        if (il.RemainingBytes < 4)
                        {
                            return;
                        }

                        var n = il.ReadUInt32();
                        if (n > (uint)il.RemainingBytes / 4)
                        {
                            return;
                        }

                        Skip(ref il, (int)n * 4);
                        break;
                    case Operand.Token:
                        if (il.RemainingBytes < 4)
                        {
                            return;
                        }

                        var token = il.ReadInt32();
                        HandleToken(asm, op, token, selfKey);
                        break;
                }
            }
        }

        private static void Skip(ref BlobReader r, int n)
        {
            if (r.RemainingBytes < n)
            {
                r.Offset = r.Length;
                return;
            }

            r.Offset += n;
        }

        private void HandleToken(IlAssembly asm, int op, int token, string selfKey)
        {
            // calli (stand-alone sig) and ldstr (user-string token, not an entity handle): skipping them up front avoids an
            // exception per string literal.
            if (op is 0x29 or 0x72)
            {
                return;
            }

            EntityHandle h;
            try
            {
                h = MetadataTokens.EntityHandle(token);
            }
            catch (ArgumentException)
            {
                return;
            }

            switch (op)
            {
                case 0x27 or 0x28 or 0x6F or 0x73 or 0xFE06 or 0xFE07: // jmp call callvirt newobj ldftn ldvirtftn
                    if (ResolveMethod(asm, h) is { } m)
                    {
                        Call(m, selfKey, virtualCall: op is 0x6F or 0xFE07);
                    }

                    break;
                case 0x7B or 0x7C or 0x7D or 0x7E or 0x7F or 0x80: // ldfld ldflda stfld ldsfld ldsflda stsfld
                    Field(asm, h, selfKey);
                    break;
                case 0xD0: // ldtoken: typeof(T) / RuntimeMethodHandle / RuntimeFieldHandle
                    if (h.Kind is HandleKind.MethodDefinition or HandleKind.MemberReference or HandleKind.MethodSpecification
                        && ResolveMethod(asm, h) is { } lm)
                    {
                        Call(lm, selfKey, virtualCall: false);
                    }
                    else if (h.Kind is HandleKind.FieldDefinition)
                    {
                        Field(asm, h, selfKey);
                    }
                    else
                    {
                        Type(asm, h, selfKey, activate: true);
                    }

                    break;
                default:
                    Type(asm, h, selfKey, activate: false);
                    break;
            }
        }

        private MethodRef? ResolveMethod(IlAssembly from, EntityHandle h)
        {
            var md = from.Md;
            switch (h.Kind)
            {
                case HandleKind.MethodDefinition:
                {
                    var d = md.GetMethodDefinition((MethodDefinitionHandle)h);
                    return new MethodRef(new TypeName(from.NameLower, from.TypeFullName(d.GetDeclaringType()), []), md.GetString(d.Name), []);
                }

                case HandleKind.MemberReference:
                {
                    var mr = md.GetMemberReference((MemberReferenceHandle)h);
                    if (mr.GetKind() != MemberReferenceKind.Method)
                    {
                        return null;
                    }

                    if (mr.Parent.Kind == HandleKind.MethodDefinition)
                    {
                        return ResolveMethod(from, mr.Parent);
                    }

                    return ParentType(from, mr.Parent) is { } t ? new MethodRef(t, md.GetString(mr.Name), []) : null;
                }

                case HandleKind.MethodSpecification:
                {
                    var ms = md.GetMethodSpecification((MethodSpecificationHandle)h);
                    if (ResolveMethod(from, ms.Method) is not { } inner)
                    {
                        return null;
                    }

                    ImmutableArray<TypeName> args;
                    try
                    {
                        args = ms.DecodeSignature(from.Provider, null);
                    }
                    catch (BadImageFormatException)
                    {
                        args = [];
                    }

                    return inner with { MethodTypeArgs = [.. args.Where(a => a.Asm.Length > 0)] };
                }

                default:
                    return null;
            }
        }

        private static TypeName? ParentType(IlAssembly from, EntityHandle parent) =>
            parent.Kind is HandleKind.TypeReference or HandleKind.TypeDefinition or HandleKind.TypeSpecification ? TypeOf(from, parent) : null;

        private static TypeName? TypeOf(IlAssembly from, EntityHandle h)
        {
            try
            {
                return h.Kind switch
                {
                    HandleKind.TypeDefinition => new TypeName(from.NameLower, from.TypeFullName((TypeDefinitionHandle)h), []),
                    HandleKind.TypeReference => TypeRefName(from, (TypeReferenceHandle)h) is var (a, f) ? new TypeName(a, f, []) : null,
                    HandleKind.TypeSpecification => from.Md.GetTypeSpecification((TypeSpecificationHandle)h).DecodeSignature(from.Provider, null),
                    _ => null,
                };
            }
            catch (BadImageFormatException)
            {
                return null;
            }
        }

        internal static (string Asm, string Full) TypeRefName(IlAssembly from, TypeReferenceHandle h)
        {
            var md = from.Md;
            var tr = md.GetTypeReference(h);
            var name = md.GetString(tr.Name);
            var ns = md.GetString(tr.Namespace);
            var scope = tr.ResolutionScope;
            if (scope.Kind == HandleKind.TypeReference)
            {
                var (asm, outer) = TypeRefName(from, (TypeReferenceHandle)scope);
                return (asm, outer + "/" + name);
            }

            var full = ns.Length == 0 ? name : ns + "." + name;
            return scope.Kind switch
            {
                HandleKind.AssemblyReference => (md.GetString(md.GetAssemblyReference((AssemblyReferenceHandle)scope).Name).ToLowerInvariant(), full),
                HandleKind.ModuleDefinition or HandleKind.ModuleReference => (from.NameLower, full),
                _ => ("", full),
            };
        }

        private enum Operand
        {
            None,
            Skip1,
            Skip2,
            Skip4,
            Skip8,
            Switch,
            Token,
        }

        private static Operand OperandOf(int op) => op switch
        {
            >= 0x0E and <= 0x13 => Operand.Skip1, // ldarg.s .. stloc.s
            0x1F => Operand.Skip1, // ldc.i4.s
            >= 0x2B and <= 0x37 => Operand.Skip1, // short branches
            0xDE => Operand.Skip1, // leave.s
            0x20 or 0x22 => Operand.Skip4, // ldc.i4, ldc.r4
            0x21 or 0x23 => Operand.Skip8, // ldc.i8, ldc.r8
            >= 0x38 and <= 0x44 => Operand.Skip4, // long branches
            0xDD => Operand.Skip4, // leave
            0x45 => Operand.Switch,
            0x27 or 0x28 or 0x29 or 0x6F or 0x70 or 0x71 or 0x72 or 0x73 or 0x74 or 0x75 or 0x79 or 0x7B or 0x7C or 0x7D or 0x7E or 0x7F
                or 0x80 or 0x81 or 0x8C or 0x8D or 0x8F or 0xA3 or 0xA4 or 0xA5 or 0xC2 or 0xC6 or 0xD0 => Operand.Token,
            0xFE06 or 0xFE07 or 0xFE15 or 0xFE16 or 0xFE1C => Operand.Token, // ldftn ldvirtftn initobj constrained sizeof
            >= 0xFE09 and <= 0xFE0E => Operand.Skip2, // ldarg ldarga starg ldloc ldloca stloc
            0xFE12 or 0xFE19 => Operand.Skip1, // unaligned. no.
            _ => Operand.None,
        };
    }

    internal sealed record TypeName(string Asm, string Full, ImmutableArray<TypeName> Args)
    {
        public static readonly TypeName None = new("", "", []);
    }

    internal sealed record MethodRef(TypeName Type, string Name, ImmutableArray<TypeName> MethodTypeArgs);

    internal sealed class IlAssembly : IDisposable
    {
        private readonly Dictionary<TypeDefinitionHandle, string> _typeNames = [];
        private Dictionary<string, TypeDefinitionHandle>? _types;
        private readonly Dictionary<(TypeDefinitionHandle, string), List<MethodDefinitionHandle>> _methods = [];

        private IlAssembly(PEReader pe, MetadataReader md, string name, bool isRoot, int index)
        {
            Pe = pe;
            Md = md;
            Name = name;
            NameLower = name.ToLowerInvariant();
            IsRoot = isRoot;
            Index = index;
            Provider = new NameProvider(this);
        }

        public PEReader Pe { get; }

        public MetadataReader Md { get; }

        public string Name { get; }

        public string NameLower { get; }

        public bool IsRoot { get; }

        public int Index { get; }

        public NameProvider Provider { get; }

        public static IlAssembly? TryOpen(string path, bool isRoot, int index)
        {
            PEReader? pe = null;
            try
            {
                pe = new PEReader(File.OpenRead(path), PEStreamOptions.PrefetchEntireImage);
                if (!pe.HasMetadata)
                {
                    pe.Dispose();
                    return null;
                }

                var md = pe.GetMetadataReader();
                if (!md.IsAssembly)
                {
                    pe.Dispose();
                    return null;
                }

                return new IlAssembly(pe, md, md.GetString(md.GetAssemblyDefinition().Name), isRoot, index);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException or InvalidOperationException or ArgumentException or NotSupportedException)
            {
                pe?.Dispose();
                return null;
            }
        }

        public string TypeFullName(TypeDefinitionHandle th)
        {
            if (_typeNames.TryGetValue(th, out var cached))
            {
                return cached;
            }

            var td = Md.GetTypeDefinition(th);
            var name = Md.GetString(td.Name);
            var declaring = td.GetDeclaringType();
            string full;
            if (!declaring.IsNil)
            {
                full = TypeFullName(declaring) + "/" + name;
            }
            else
            {
                var ns = Md.GetString(td.Namespace);
                full = ns.Length == 0 ? name : ns + "." + name;
            }

            _typeNames[th] = full;
            return full;
        }

        public TypeDefinitionHandle? FindType(string full)
        {
            if (_types is null)
            {
                _types = new Dictionary<string, TypeDefinitionHandle>(StringComparer.Ordinal);
                foreach (var th in Md.TypeDefinitions)
                {
                    _types.TryAdd(TypeFullName(th), th);
                }
            }

            return _types.TryGetValue(full, out var h) ? h : null;
        }

        public List<MethodDefinitionHandle> Methods(TypeDefinitionHandle th, string name)
        {
            if (_methods.TryGetValue((th, name), out var l))
            {
                return l;
            }

            l = Md.GetTypeDefinition(th).GetMethods().Where(m => Md.StringComparer.Equals(Md.GetMethodDefinition(m).Name, name)).ToList();
            _methods[(th, name)] = l;
            return l;
        }

        public void Dispose() => Pe.Dispose();
    }

    /// <summary>Signature decoder that yields (assembly, full name, generic arguments) for type specs and method instantiations.</summary>
    internal sealed class NameProvider(IlAssembly owner) : ISignatureTypeProvider<TypeName, object?>
    {
        public TypeName GetPrimitiveType(PrimitiveTypeCode typeCode) => TypeName.None;

        public TypeName GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) => new(owner.NameLower, owner.TypeFullName(handle), []);

        public TypeName GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
        {
            var (a, f) = Walker.TypeRefName(owner, handle);
            return new TypeName(a, f, []);
        }

        public TypeName GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) =>
            reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);

        public TypeName GetSZArrayType(TypeName elementType) => elementType;

        public TypeName GetArrayType(TypeName elementType, ArrayShape shape) => elementType;

        public TypeName GetByReferenceType(TypeName elementType) => elementType;

        public TypeName GetPointerType(TypeName elementType) => elementType;

        public TypeName GetPinnedType(TypeName elementType) => elementType;

        public TypeName GetModifiedType(TypeName modifier, TypeName unmodifiedType, bool isRequired) => unmodifiedType;

        public TypeName GetGenericInstantiation(TypeName genericType, ImmutableArray<TypeName> typeArguments) =>
            genericType with { Args = [.. typeArguments.Where(t => t.Asm.Length > 0)] };

        public TypeName GetGenericMethodParameter(object? genericContext, int index) => TypeName.None;

        public TypeName GetGenericTypeParameter(object? genericContext, int index) => TypeName.None;

        public TypeName GetFunctionPointerType(MethodSignature<TypeName> signature) => TypeName.None;
    }
}
