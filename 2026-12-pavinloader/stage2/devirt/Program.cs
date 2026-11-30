using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

if (args.Length != 2)
{
    Console.Error.WriteLine("Usage: Extract <managed x64 sample> <new model.json>");
    return 2;
}

using var stream = File.OpenRead(args[0]);
var sha256 = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
stream.Position = 0;
using var pe = new PEReader(stream);
if (pe.PEHeaders.CoffHeader.Machine != Machine.Amd64 || !pe.HasMetadata)
{
    Console.Error.WriteLine("Expected a managed x64 PE for the PavinLoader inline VM profile.");
    return 1;
}
var model = new Model(pe);
var result = model.Extract(sha256);
using var output = new FileStream(args[1], FileMode.CreateNew, FileAccess.Write);
JsonSerializer.Serialize(output, result);
return 0;

sealed record Ins(int Offset, string Op, object? Arg);
sealed record Signature(string Return, string[] Args, bool Instance);
sealed record Symbol(string Name, Signature? Sig = null, string? Type = null, int? Rva = null, string? Hex = null);
sealed record Method(int Token, int Rva, string[] Locals, bool Init, Ins[] Il, Region[] Regions, int[] Fields);
sealed record Region(string Kind, int Try, int TryEnd, int Handler, int HandlerEnd, int Filter, int Type);
sealed record Slot(int Initializer, int Field, int Index, int Target);
sealed record TableAllocation(int Initializer, int Field, int Length);

sealed class Model(PEReader pe)
{
    readonly MetadataReader md = pe.GetMetadataReader();
    readonly Names types = new();
    readonly SortedDictionary<int, Symbol> symbols = new();
    static readonly Dictionary<ushort, OpCode> opcodes = typeof(OpCodes).GetFields()
        .Where(field => field.FieldType == typeof(OpCode))
        .Select(field => (OpCode)field.GetValue(null)!)
        .ToDictionary(op => unchecked((ushort)op.Value));
    static readonly HashSet<string> tokenOps = opcodes.Values.Where(op => IsToken(op.OperandType))
        .Select(op => op.Name!).ToHashSet();

    public object Extract(string sha256)
    {
        var methods = new List<Method>();
        var tables = new List<Slot>();
        var allocations = new List<TableAllocation>();
        var wrappers = new Dictionary<int, Ins[]>();
        int bodies = 0;
        int opcodeFetches = 0;
        var unmatchedFetches = new List<int>();
        foreach (var handle in md.MethodDefinitions)
        {
            var def = md.GetMethodDefinition(handle);
            if (def.RelativeVirtualAddress == 0) continue;
            int token = MetadataTokens.GetToken(handle);
            var body = pe.GetMethodBody(def.RelativeVirtualAddress);
            var il = Decode(body.GetILReader()).ToArray();
            bodies++;
            bool fetch = HasOpcodeFetch(il);
            if (fetch) opcodeFetches++;
            for (int i = 0; i + 3 < il.Length; i++)
            {
                if (il[i] is { Op: "ldsfld", Arg: int field }
                    && il[i + 1] is { Op: "ldc.i4", Arg: int slot }
                    && il[i + 2] is { Op: "ldftn", Arg: int target }
                    && il[i + 3].Op == "stelem.i")
                {
                    tables.Add(new Slot(token, field, slot, target));
                    Add(token);
                    Add(field);
                    Add(target);
                }
            }
            for (int i = 0; i + 2 < il.Length; i++)
                if (il[i] is { Op: "ldc.i4", Arg: int length }
                    && il[i + 1] is { Op: "newarr", Arg: int element }
                    && il[i + 2] is { Op: "stsfld", Arg: int field }
                    && Names.Type(md, MetadataTokens.EntityHandle(element)) == "System.IntPtr")
                    allocations.Add(new TableAllocation(token, field, length));
            var fields = il.Where(ins => ins.Op == "ldsflda" && ins.Arg is int field && IsRvaField(field))
                .Select(ins => (int)ins.Arg!).Distinct().ToArray();
            if (fields.Length == 0 || !fetch)
            {
                if (fetch) unmatchedFetches.Add(token);
                // Leaf wrappers contain real IL operations such as a call, field load or literal.
                // Keep module bodies and short bodies for initializer and thunk analysis.
                if (il.Length <= 32 || MetadataTokens.GetRowNumber(def.GetDeclaringType()) == 1)
                    wrappers.Add(token, il);
                continue;
            }
            Add(token);
            AddOperands(il);
            foreach (int field in fields) Add(field);
            var locals = body.LocalSignature.IsNil ? [] : md.GetStandaloneSignature(body.LocalSignature)
                .DecodeLocalSignature(types, null).ToArray();
            var regions = body.ExceptionRegions.Select(region => new Region(region.Kind.ToString(),
                region.TryOffset, region.TryOffset + region.TryLength, region.HandlerOffset,
                region.HandlerOffset + region.HandlerLength, region.FilterOffset,
                region.CatchType.IsNil ? 0 : MetadataTokens.GetToken(region.CatchType))).ToArray();
            foreach (var region in regions.Where(region => region.Type != 0)) Add(region.Type);
            methods.Add(new Method(token, def.RelativeVirtualAddress, locals, body.LocalVariablesInitialized, il, regions, fields));
        }
        var kept = new Dictionary<int, Ins[]>();
        var pending = new Queue<int>(tables.Select(slot => slot.Target).Distinct());
        foreach (var token in wrappers.Keys)
        {
            if (symbols.ContainsKey(token) || MetadataTokens.GetRowNumber(md.GetMethodDefinition(
                MetadataTokens.MethodDefinitionHandle(token & 0xffffff)).GetDeclaringType()) == 1)
                pending.Enqueue(token);
        }
        while (pending.TryDequeue(out int token))
        {
            if (!wrappers.TryGetValue(token, out var il) || !kept.TryAdd(token, il)) continue;
            Add(token);
            AddOperands(il);
            foreach (var ins in il)
                if (ins.Arg is int called && ins.Op is "call" or "newobj" && wrappers.ContainsKey(called))
                    pending.Enqueue(called);
        }
        return new { sha256, machine = pe.PEHeaders.CoffHeader.Machine.ToString(), bodies, opcodeFetches,
            unmatchedFetches, methods, tables, allocations, wrappers = kept, symbols };
    }

    static bool HasOpcodeFetch(Ins[] il)
    {
        for (int i = 0; i + 6 < il.Length; i++)
            if (il[i] is { Op: "ldloc", Arg: int pc }
                && il[i + 1].Op == "ldind.i1"
                && il[i + 2].Op == "stloc"
                && il[i + 3] is { Op: "ldloc", Arg: int load } && load == pc
                && il[i + 4] is { Op: "ldc.i4", Arg: 1 }
                && il[i + 5].Op == "add"
                && il[i + 6] is { Op: "stloc", Arg: int store } && store == pc)
                return true;
        return false;
    }

    bool IsRvaField(int token) => (token >> 24) == 4
        && md.GetFieldDefinition(MetadataTokens.FieldDefinitionHandle(token & 0xffffff)).GetRelativeVirtualAddress() != 0;

    void AddOperands(IEnumerable<Ins> il)
    {
        foreach (var ins in il)
            if (ins.Arg is int token && tokenOps.Contains(ins.Op))
                Add(token);
    }

    static bool IsToken(OperandType type) => type is OperandType.InlineField or OperandType.InlineMethod
        or OperandType.InlineSig or OperandType.InlineString or OperandType.InlineTok or OperandType.InlineType;

    void Add(int token)
    {
        if (symbols.ContainsKey(token)) return;
        var handle = MetadataTokens.Handle(token);
        Symbol symbol;
        switch (handle.Kind)
        {
            case HandleKind.TypeDefinition:
            case HandleKind.TypeReference:
            case HandleKind.TypeSpecification:
                symbol = new Symbol(Names.Type(md, (EntityHandle)handle));
                break;
            case HandleKind.MethodDefinition:
                var method = md.GetMethodDefinition((MethodDefinitionHandle)handle);
                symbol = new Symbol(Names.Type(md, method.GetDeclaringType()) + "::" + md.GetString(method.Name),
                    Sig(method.DecodeSignature(types, null)));
                break;
            case HandleKind.MemberReference:
                var member = md.GetMemberReference((MemberReferenceHandle)handle);
                string name = Names.Type(md, member.Parent) + "::" + md.GetString(member.Name);
                symbol = member.GetKind() == MemberReferenceKind.Method
                    ? new Symbol(name, Sig(member.DecodeMethodSignature(types, null)))
                    : new Symbol(name, Type: member.DecodeFieldSignature(types, null));
                break;
            case HandleKind.MethodSpecification:
                var spec = md.GetMethodSpecification((MethodSpecificationHandle)handle);
                int baseToken = MetadataTokens.GetToken(spec.Method);
                Add(baseToken);
                var generic = symbols[baseToken];
                symbol = generic with { Name = generic.Name + "<" + string.Join(", ", spec.DecodeSignature(types, null)) + ">" };
                break;
            case HandleKind.FieldDefinition:
                var field = md.GetFieldDefinition((FieldDefinitionHandle)handle);
                int rva = field.GetRelativeVirtualAddress();
                string? hex = null;
                if (rva != 0)
                {
                    var signature = md.GetBlobReader(field.Signature);
                    signature.ReadSignatureHeader();
                    if (signature.ReadSignatureTypeCode() == SignatureTypeCode.TypeHandle)
                    {
                        var dataType = signature.ReadTypeHandle();
                        if (dataType.Kind == HandleKind.TypeDefinition)
                        {
                            int size = md.GetTypeDefinition((TypeDefinitionHandle)dataType).GetLayout().Size;
                            if (size > 0) hex = Convert.ToHexString(pe.GetSectionData(rva).GetContent(0, size).AsSpan());
                        }
                    }
                }
                symbol = new Symbol(Names.Type(md, field.GetDeclaringType()) + "::" + md.GetString(field.Name),
                    Type: field.DecodeSignature(types, null), Rva: rva == 0 ? null : rva, Hex: hex);
                break;
            case HandleKind.StandaloneSignature:
                symbol = new Symbol("calli", Sig(md.GetStandaloneSignature((StandaloneSignatureHandle)handle)
                    .DecodeMethodSignature(types, null)));
                break;
            case HandleKind.UserString:
                symbol = new Symbol(md.GetUserString((UserStringHandle)handle));
                break;
            default:
                symbol = new Symbol($"0x{token:x8}");
                break;
        }
        symbols.Add(token, symbol);
    }

    static Signature Sig(MethodSignature<string> signature) =>
        new(signature.ReturnType, signature.ParameterTypes.ToArray(), signature.Header.IsInstance);

    static List<Ins> Decode(BlobReader reader)
    {
        var il = new List<Ins>();
        while (reader.RemainingBytes > 0)
        {
            int offset = reader.Offset;
            ushort code = reader.ReadByte();
            if (code == 0xfe) code = (ushort)(0xfe00 | reader.ReadByte());
            var opcode = opcodes[code];
            string op = opcode.Name!;
            object? arg = opcode.OperandType switch
            {
                OperandType.InlineNone => null,
                OperandType.ShortInlineI => (int)reader.ReadSByte(),
                OperandType.InlineI => reader.ReadInt32(),
                OperandType.InlineI8 => reader.ReadInt64().ToString(),
                OperandType.ShortInlineR => reader.ReadSingle().ToString("R", System.Globalization.CultureInfo.InvariantCulture),
                OperandType.InlineR => reader.ReadDouble().ToString("R", System.Globalization.CultureInfo.InvariantCulture),
                OperandType.ShortInlineVar => (int)reader.ReadByte(),
                OperandType.InlineVar => (int)reader.ReadUInt16(),
                OperandType.ShortInlineBrTarget => reader.ReadSByte() + reader.Offset,
                OperandType.InlineBrTarget => reader.ReadInt32() + reader.Offset,
                OperandType.InlineSwitch => ReadSwitch(ref reader),
                _ when IsToken(opcode.OperandType) => reader.ReadInt32(),
                _ => throw new InvalidDataException($"Unknown operand type: {opcode.OperandType}"),
            };
            if (op.StartsWith("ldc.i4.", StringComparison.Ordinal) && op != "ldc.i4.s")
            {
                arg = op == "ldc.i4.m1" ? -1 : int.Parse(op.AsSpan(7));
                op = "ldc.i4";
            }
            else if (op.StartsWith("ldloc.", StringComparison.Ordinal) || op.StartsWith("stloc.", StringComparison.Ordinal)
                || op.StartsWith("ldarg.", StringComparison.Ordinal))
            {
                if (char.IsAsciiDigit(op[^1])) arg = op[^1] - '0';
                op = op[..^2];
            }
            else if (op.EndsWith(".s", StringComparison.Ordinal)) op = op[..^2];
            il.Add(new Ins(offset, op, arg));
        }
        return il;
    }

    static int[] ReadSwitch(ref BlobReader reader)
    {
        var targets = new int[reader.ReadInt32()];
        int end = reader.Offset + sizeof(int) * targets.Length;
        for (int i = 0; i < targets.Length; i++) targets[i] = end + reader.ReadInt32();
        return targets;
    }
}

sealed class Names : ISignatureTypeProvider<string, object?>
{
    public static string Type(MetadataReader md, EntityHandle handle)
    {
        var provider = new Names();
        return handle.Kind switch
        {
            HandleKind.TypeDefinition => provider.GetTypeFromDefinition(md, (TypeDefinitionHandle)handle, 0),
            HandleKind.TypeReference => provider.GetTypeFromReference(md, (TypeReferenceHandle)handle, 0),
            HandleKind.TypeSpecification => provider.GetTypeFromSpecification(md, null, (TypeSpecificationHandle)handle, 0),
            _ => $"0x{MetadataTokens.GetToken(handle):x8}",
        };
    }

    static string Qualified(string ns, string name) => ns.Length == 0 ? name : ns + "." + name;

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var def = reader.GetTypeDefinition(handle);
        var parent = def.GetDeclaringType();
        return parent.IsNil ? Qualified(reader.GetString(def.Namespace), reader.GetString(def.Name))
            : GetTypeFromDefinition(reader, parent, 0) + "+" + reader.GetString(def.Name);
    }

    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var reference = reader.GetTypeReference(handle);
        return reference.ResolutionScope.Kind == HandleKind.TypeReference
            ? GetTypeFromReference(reader, (TypeReferenceHandle)reference.ResolutionScope, 0) + "+" + reader.GetString(reference.Name)
            : Qualified(reader.GetString(reference.Namespace), reader.GetString(reference.Name));
    }

    public string GetTypeFromSpecification(MetadataReader reader, object? context, TypeSpecificationHandle handle, byte rawTypeKind)
        => reader.GetTypeSpecification(handle).DecodeSignature(this, context);
    public string GetArrayType(string elementType, ArrayShape shape) => elementType + "[" + new string(',', shape.Rank - 1) + "]";
    public string GetByReferenceType(string elementType) => elementType + "&";
    public string GetFunctionPointerType(MethodSignature<string> signature) => "fn(" + string.Join(", ", signature.ParameterTypes) + "):" + signature.ReturnType;
    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) => genericType + "<" + string.Join(", ", typeArguments) + ">";
    public string GetGenericMethodParameter(object? context, int index) => "!!" + index;
    public string GetGenericTypeParameter(object? context, int index) => "!" + index;
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType + (isRequired ? " modreq(" : " modopt(") + modifier + ")";
    public string GetPinnedType(string elementType) => elementType + " pinned";
    public string GetPointerType(string elementType) => elementType + "*";
    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode.ToString();
    public string GetSZArrayType(string elementType) => elementType + "[]";
}
