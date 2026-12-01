using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace REA.Independent.Windows;

public sealed record DexFieldInfo(string DeclaringType, string Type, string Name);
public sealed record DexMethodInfo(string DeclaringType, string Name, string ReturnType, IReadOnlyList<string> Parameters);
public sealed record DexClassInfo(string Type, string? SuperType, uint AccessFlags, string? SourceFile);
public sealed record DexDefinedMethodInfo(string DeclaringType, string Name, string ReturnType, IReadOnlyList<string> Parameters, uint AccessFlags, uint CodeOffset, bool IsDirect, DexCodeItemInfo? CodeItem, DexDebugInfoReport? DebugInfo);
public sealed record DexIdentifierReport(IReadOnlyList<string> Strings, IReadOnlyList<string> Types,
    IReadOnlyList<DexFieldInfo> Fields, IReadOnlyList<DexMethodInfo> Methods,
    IReadOnlyList<DexClassInfo> Classes, IReadOnlyList<DexDefinedMethodInfo> DefinedMethods, string? Warning);

/// <summary>Resolves DEX identifier tables into human-readable descriptors and member signatures.</summary>
public static class DexIdentifierInspector
{
    private const int HeaderLength = 0x70;
    private const uint MaximumItems = 1_000_000;

    public static DexIdentifierReport Inspect(ReadOnlyMemory<byte> image)
    {
        var header = DexHeaderInspector.Inspect(image);
        if (header.Warning is not null) return Invalid(header.Warning);
        var data = image.Span[..checked((int)header.FileSize)];
        try
        {
            var strings = ReadStrings(data);
            var types = ReadTypes(data, strings);
            var protos = ReadProtos(data, strings, types);
            var fields = ReadFields(data, strings, types);
            var methods = ReadMethods(data, strings, types, protos);
            var classDataOffsets = ReadClassDataOffsets(data);
            var classes = ReadClasses(data, strings, types, classDataOffsets);
            var definedMethods = ReadDefinedMethods(data, methods, classes, classDataOffsets, strings, types, image.ToArray());
            return new(strings, types, fields, methods, classes, definedMethods, null);
        }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException or ArgumentOutOfRangeException)
        {
            return Invalid("Invalid DEX identifiers: " + ex.Message);
        }
    }

    private static IReadOnlyList<string> ReadStrings(ReadOnlySpan<byte> data)
    {
        uint count = U32(data, 0x38), offset = U32(data, 0x3c);
        CheckTable(data, count, offset, 4, "string_ids");
        var result = new string[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
        {
            uint stringOffset = U32(data, checked((int)offset + i * 4));
            if (stringOffset < HeaderLength || stringOffset >= data.Length)
                throw new InvalidDataException("string_data offset is outside the file");
            result[i] = ReadMutf8(data, checked((int)stringOffset));
        }
        return result;
    }

    private static IReadOnlyList<string> ReadTypes(ReadOnlySpan<byte> data, IReadOnlyList<string> strings)
    {
        uint count = U32(data, 0x40), offset = U32(data, 0x44);
        CheckTable(data, count, offset, 4, "type_ids");
        var result = new string[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
            result[i] = At(strings, U32(data, checked((int)offset + i * 4)), "type descriptor");
        return result;
    }

    private static IReadOnlyList<Proto> ReadProtos(ReadOnlySpan<byte> data, IReadOnlyList<string> strings,
        IReadOnlyList<string> types)
    {
        uint count = U32(data, 0x48), offset = U32(data, 0x4c);
        CheckTable(data, count, offset, 12, "proto_ids");
        var result = new Proto[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
        {
            int item = checked((int)offset + i * 12);
            _ = At(strings, U32(data, item), "prototype shorty");
            string returnType = At(types, U32(data, item + 4), "prototype return type");
            uint parametersOffset = U32(data, item + 8);
            var parameters = parametersOffset == 0 ? Array.Empty<string>() : ReadTypeList(data, parametersOffset, types);
            result[i] = new(returnType, parameters);
        }
        return result;
    }

    private static IReadOnlyList<DexFieldInfo> ReadFields(ReadOnlySpan<byte> data,
        IReadOnlyList<string> strings, IReadOnlyList<string> types)
    {
        uint count = U32(data, 0x50), offset = U32(data, 0x54);
        CheckTable(data, count, offset, 8, "field_ids");
        var result = new DexFieldInfo[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
        {
            int item = checked((int)offset + i * 8);
            ushort classIndex = U16(data, item), typeIndex = U16(data, item + 2);
            result[i] = new(At(types, classIndex, "field class"), At(types, typeIndex, "field type"),
                At(strings, U32(data, item + 4), "field name"));
        }
        return result;
    }

    private static IReadOnlyList<DexMethodInfo> ReadMethods(ReadOnlySpan<byte> data,
        IReadOnlyList<string> strings, IReadOnlyList<string> types, IReadOnlyList<Proto> protos)
    {
        uint count = U32(data, 0x58), offset = U32(data, 0x5c);
        CheckTable(data, count, offset, 8, "method_ids");
        var result = new DexMethodInfo[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
        {
            int item = checked((int)offset + i * 8);
            string declaringType = At(types, U16(data, item), "method class");
            Proto proto = At(protos, U16(data, item + 2), "method prototype");
            string name = At(strings, U32(data, item + 4), "method name");
            result[i] = new(declaringType, name, proto.ReturnType, proto.Parameters);
        }
        return result;
    }

    private static uint[] ReadClassDataOffsets(ReadOnlySpan<byte> data)
    {
        uint count = U32(data, 0x60), offset = U32(data, 0x64);
        CheckTable(data, count, offset, 32, "class_defs");
        var result = new uint[checked((int)count)];
        for (int i = 0; i < result.Length; i++) result[i] = U32(data, checked((int)offset + i * 32 + 24));
        return result;
    }

    private static IReadOnlyList<DexClassInfo> ReadClasses(ReadOnlySpan<byte> data,
        IReadOnlyList<string> strings, IReadOnlyList<string> types, uint[] classDataOffsets)
    {
        uint count = U32(data, 0x60), offset = U32(data, 0x64);
        CheckTable(data, count, offset, 32, "class_defs");
        var result = new DexClassInfo[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
        {
            int item = checked((int)offset + i * 32);
            string type = At(types, U32(data, item), "class type");
            uint access = U32(data, item + 4), superIndex = U32(data, item + 8);
            uint sourceIndex = U32(data, item + 16);
            string? superType = superIndex == uint.MaxValue ? null : At(types, superIndex, "superclass");
            string? source = sourceIndex == uint.MaxValue ? null : At(strings, sourceIndex, "source file");
            result[i] = new(type, superType, access, source);
        }
        return result;
    }

    private static IReadOnlyList<DexDefinedMethodInfo> ReadDefinedMethods(ReadOnlySpan<byte> data,
        IReadOnlyList<DexMethodInfo> methodIds, IReadOnlyList<DexClassInfo> classes, uint[] classDataOffsets,
        IReadOnlyList<string> strings, IReadOnlyList<string> types, byte[] imageBytes)
    {
        var result = new List<DexDefinedMethodInfo>();
        for (int classIndex = 0; classIndex < classDataOffsets.Length; classIndex++)
        {
            uint offset = classDataOffsets[classIndex];
            if (offset == 0) continue;
            if (offset < HeaderLength || offset >= data.Length)
                throw new InvalidDataException("class_data_off is outside the file");
            int cursor = checked((int)offset);
            uint staticFields = ReadUleb128(data, ref cursor);
            uint instanceFields = ReadUleb128(data, ref cursor);
            uint directMethods = ReadUleb128(data, ref cursor);
            uint virtualMethods = ReadUleb128(data, ref cursor);
            if ((ulong)staticFields + instanceFields > MaximumItems ||
                (ulong)directMethods + virtualMethods > MaximumItems)
                throw new InvalidDataException("class_data member count exceeds the safety limit");
            SkipEncodedFields(data, ref cursor, staticFields);
            SkipEncodedFields(data, ref cursor, instanceFields);
            ReadEncodedMethods(data, ref cursor, directMethods, true, classes[classIndex].Type, methodIds, strings, types, imageBytes, result);
            ReadEncodedMethods(data, ref cursor, virtualMethods, false, classes[classIndex].Type, methodIds, strings, types, imageBytes, result);
        }
        return result;
    }

    private static void SkipEncodedFields(ReadOnlySpan<byte> data, ref int cursor, uint count)
    {
        uint index = 0;
        for (uint i = 0; i < count; i++)
        {
            uint delta = ReadUleb128(data, ref cursor);
            _ = ReadUleb128(data, ref cursor);
            if (i > 0 && delta == 0) throw new InvalidDataException("encoded field index delta is not increasing");
            index = checked(index + delta);
            if (index > MaximumItems) throw new InvalidDataException("encoded field index overflow");
        }
    }

    private static void ReadEncodedMethods(ReadOnlySpan<byte> data, ref int cursor, uint count, bool direct,
        string declaringType, IReadOnlyList<DexMethodInfo> methodIds, IReadOnlyList<string> strings, IReadOnlyList<string> types, byte[] imageBytes, List<DexDefinedMethodInfo> output)
    {
        uint methodIndex = 0;
        for (uint i = 0; i < count; i++)
        {
            uint delta = ReadUleb128(data, ref cursor);
            uint access = ReadUleb128(data, ref cursor);
            uint codeOffset = ReadUleb128(data, ref cursor);
            if (i > 0 && delta == 0) throw new InvalidDataException("encoded method index delta is not increasing");
            methodIndex = checked(methodIndex + delta);
            if (methodIndex >= (uint)methodIds.Count) throw new InvalidDataException("encoded method index is outside method_ids");
            if (codeOffset != 0 && (codeOffset < HeaderLength || codeOffset > (uint)(data.Length - 16) || (codeOffset & 3) != 0))
                throw new InvalidDataException("code_off does not point to a valid code_item header");
            var method = methodIds[checked((int)methodIndex)];
            if (!string.Equals(method.DeclaringType, declaringType, StringComparison.Ordinal))
                throw new InvalidDataException("encoded method declaring class does not match class_data");
            DexCodeItemInfo? codeItem = codeOffset == 0 ? null : DexCodeItemInspector.InspectBuffer(data, codeOffset);
            if (codeItem?.Warning is not null)
                throw new InvalidDataException($"Invalid code_item for {declaringType}->{method.Name}: {codeItem.Warning}");
            var debugInfo = codeItem is { DebugInfoOffset: > 0 }
                ? DexDebugInfoInspector.Inspect(imageBytes, codeItem.DebugInfoOffset, strings, types, codeItem.InstructionCount, codeItem.RegistersSize)
                : null;
            output.Add(new(declaringType, method.Name, method.ReturnType, method.Parameters, access, codeOffset, direct, codeItem, debugInfo));
        }
    }

    private static string[] ReadTypeList(ReadOnlySpan<byte> data, uint offset, IReadOnlyList<string> types)
    {
        if (offset < HeaderLength || offset > data.Length - 4)
            throw new InvalidDataException("type_list offset is outside the file");
        uint count = U32(data, checked((int)offset));
        if (count > 65535 || (ulong)offset + 4UL + (ulong)count * 2UL > (ulong)data.Length)
            throw new InvalidDataException("type_list bounds are invalid");
        var result = new string[checked((int)count)];
        for (int i = 0; i < result.Length; i++)
            result[i] = At(types, U16(data, checked((int)offset + 4 + i * 2)), "parameter type");
        return result;
    }

    private static string ReadMutf8(ReadOnlySpan<byte> data, int offset)
    {
        int cursor = offset;
        uint expectedLength = ReadUleb128(data, ref cursor);
        if (expectedLength > 1_000_000) throw new InvalidDataException("string is too long");
        var chars = new StringBuilder(checked((int)expectedLength));
        while (cursor < data.Length)
        {
            byte first = data[cursor++];
            if (first == 0)
            {
                if (chars.Length != expectedLength)
                    throw new InvalidDataException("modified UTF-8 length does not match its UTF-16 size");
                return chars.ToString();
            }
            if ((first & 0x80) == 0) { chars.Append((char)first); continue; }
            if ((first & 0xe0) == 0xc0)
            {
                if (cursor >= data.Length) break;
                byte second = data[cursor++];
                if ((second & 0xc0) != 0x80) throw new InvalidDataException("invalid modified UTF-8 continuation");
                chars.Append((char)(((first & 0x1f) << 6) | (second & 0x3f)));
                continue;
            }
            if ((first & 0xf0) == 0xe0)
            {
                if (cursor > data.Length - 2) break;
                byte second = data[cursor++], third = data[cursor++];
                if ((second & 0xc0) != 0x80 || (third & 0xc0) != 0x80)
                    throw new InvalidDataException("invalid modified UTF-8 continuation");
                chars.Append((char)(((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f)));
                continue;
            }
            throw new InvalidDataException("invalid modified UTF-8 leading byte");
        }
        throw new InvalidDataException("unterminated modified UTF-8 string");
    }

    private static uint ReadUleb128(ReadOnlySpan<byte> data, ref int offset)
    {
        uint result = 0;
        for (int i = 0; i < 5; i++)
        {
            if (offset >= data.Length) throw new InvalidDataException("truncated ULEB128");
            byte value = data[offset++];
            if (i == 4 && (value & 0xf0) != 0) throw new InvalidDataException("ULEB128 overflow");
            result |= (uint)(value & 0x7f) << (i * 7);
            if ((value & 0x80) == 0) return result;
        }
        throw new InvalidDataException("invalid ULEB128");
    }

    private static void CheckTable(ReadOnlySpan<byte> data, uint count, uint offset, uint itemSize, string name)
    {
        if (count > MaximumItems || (count == 0 && offset != 0 && offset > data.Length) ||
            (count > 0 && (offset < HeaderLength || offset > data.Length ||
             (ulong)count * itemSize > (ulong)data.Length - offset)))
            throw new InvalidDataException(name + " bounds are invalid");
    }

    private static T At<T>(IReadOnlyList<T> values, uint index, string label)
    {
        if (index >= (uint)values.Count) throw new InvalidDataException(label + " index is out of range");
        return values[checked((int)index)];
    }

    private static ushort U16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));

    private static DexIdentifierReport Invalid(string warning) => new([], [], [], [], [], [], warning);
    private sealed record Proto(string ReturnType, IReadOnlyList<string> Parameters);
}
