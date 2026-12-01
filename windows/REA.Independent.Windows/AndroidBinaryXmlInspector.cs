using System.Buffers.Binary;
using System.Text;
using System.IO;

namespace REA.Independent.Windows;

public sealed record ManifestAttribute(string Name, string Value);
public sealed record ManifestElement(string Name, IReadOnlyList<ManifestAttribute> Attributes, int Depth);
public sealed record AndroidManifestReport(IReadOnlyList<ManifestElement> Elements, string? PackageName, string? VersionName, string? VersionCode, string? Warning);

/// <summary>Small, bounds-checked reader for Android's compiled binary XML (AXML) format.</summary>
public static class AndroidBinaryXmlInspector
{
    private const ushort StringPoolChunk = 0x0001;
    private const ushort StartElementChunk = 0x0102;
    private const ushort EndElementChunk = 0x0103;

    public static AndroidManifestReport Inspect(ReadOnlyMemory<byte> image)
    {
        var data = image.Span;
        if (data.Length < 8 || U16(data, 0) != 0x0003)
            return Invalid("Not a compiled Android binary XML document");
        uint declaredSize = U32(data, 4);
        if (declaredSize < 8 || declaredSize > data.Length)
            return Invalid("Invalid binary XML document size");

        string[] strings = [];
        var elements = new List<ManifestElement>();
        var stack = new Stack<string>();
        int offset = 8;
        while (offset < declaredSize)
        {
            if (declaredSize - offset < 8) return Invalid("Truncated XML chunk header");
            ushort type = U16(data, offset);
            uint headerSize = U16(data, offset + 2);
            uint chunkSize = U32(data, offset + 4);
            if (headerSize < 8 || chunkSize < headerSize || chunkSize > declaredSize - offset)
                return Invalid("Invalid XML chunk bounds");

            if (type == StringPoolChunk)
            {
                try { strings = ReadStringPool(data.Slice(offset, (int)chunkSize), headerSize); }
                catch (InvalidDataException) { return Invalid("Malformed XML string pool lengths"); }
                if (strings.Length == 0) return Invalid("Malformed or empty XML string pool");
            }
            else if (type == StartElementChunk)
            {
                if (strings.Length == 0 || chunkSize < 36) return Invalid("Start-element chunk has no string pool or is truncated");
                int ext = offset + (int)headerSize;
                if (ext + 20 > offset + chunkSize) return Invalid("Truncated start-element extension");
                uint nameIndex = U32(data, ext + 4);
                string name = GetString(strings, nameIndex);
                ushort attributeStart = U16(data, ext + 8);
                ushort attributeSize = U16(data, ext + 10);
                ushort attributeCount = U16(data, ext + 12);
                if (attributeSize < 20) return Invalid("Invalid binary XML attribute size");
                ulong attributesOffset = (ulong)ext + attributeStart;
                ulong attributesLength = (ulong)attributeSize * attributeCount;
                if (attributesOffset > (ulong)(offset + chunkSize) ||
                    attributesLength > (ulong)(offset + chunkSize) - attributesOffset)
                    return Invalid("Attribute list exceeds its XML chunk");

                var attributes = new List<ManifestAttribute>(attributeCount);
                for (int i = 0; i < attributeCount; i++)
                {
                    int p = checked((int)(attributesOffset + (ulong)i * attributeSize));
                    uint attrName = U32(data, p + 4);
                    uint rawValue = U32(data, p + 8);
                    byte valueType = data[p + 15];
                    uint valueData = U32(data, p + 16);
                    string value = rawValue != uint.MaxValue
                        ? GetString(strings, rawValue)
                        : FormatTypedValue(strings, valueType, valueData);
                    attributes.Add(new(GetString(strings, attrName), value));
                }
                elements.Add(new(name, attributes, stack.Count));
                stack.Push(name);
            }
            else if (type == EndElementChunk)
            {
                if (chunkSize < headerSize + 8 || strings.Length == 0)
                    return Invalid("Truncated end-element chunk");
                int ext = offset + (int)headerSize;
                string endName = GetString(strings, U32(data, ext + 4));
                if (stack.Count == 0 || stack.Pop() != endName)
                    return Invalid("Unbalanced binary XML element nesting");
            }

            offset += (int)chunkSize;
        }

        if (offset != declaredSize || stack.Count != 0)
            return Invalid("Incomplete binary XML document");
        var manifest = elements.FirstOrDefault(e => e.Name == "manifest" && e.Depth == 0);
        string? Attr(string name) => manifest?.Attributes.FirstOrDefault(a => a.Name == name)?.Value;
        return new(elements, Attr("package"), Attr("versionName"), Attr("versionCode"), null);
    }

    private static string[] ReadStringPool(ReadOnlySpan<byte> chunk, uint headerSize)
    {
        if (chunk.Length < 28 || headerSize < 28) return [];
        uint count = U32(chunk, 8);
        uint flags = U32(chunk, 16);
        uint stringsStart = U32(chunk, 20);
        if (count > 100_000 || stringsStart > (uint)chunk.Length || 28UL + count * 4UL > (ulong)chunk.Length) return [];
        bool utf8 = (flags & 0x100) != 0;
        var result = new string[count];
        for (int i = 0; i < result.Length; i++)
        {
            uint relative = U32(chunk, 28 + i * 4);
            ulong pos = (ulong)stringsStart + relative;
            if (pos >= (ulong)chunk.Length) return [];
            int p = (int)pos;
            if (utf8)
            {
                _ = ReadLength8(chunk, ref p);
                int byteLength = ReadLength8(chunk, ref p);
                if (byteLength < 0 || p > chunk.Length - byteLength) return [];
                result[i] = Encoding.UTF8.GetString(chunk.Slice(p, byteLength));
            }
            else
            {
                int charLength = ReadLength16(chunk, ref p);
                if (charLength < 0 || (long)p + charLength * 2L > chunk.Length) return [];
                result[i] = Encoding.Unicode.GetString(chunk.Slice(p, charLength * 2));
            }
        }
        return result;
    }

    private static int ReadLength8(ReadOnlySpan<byte> data, ref int p)
    {
        if (p >= data.Length) throw new InvalidDataException();
        int first = data[p++];
        if ((first & 0x80) == 0) return first;
        if (p >= data.Length) throw new InvalidDataException();
        return ((first & 0x7f) << 8) | data[p++];
    }

    private static int ReadLength16(ReadOnlySpan<byte> data, ref int p)
    {
        if (p + 2 > data.Length) throw new InvalidDataException();
        int first = U16(data, p); p += 2;
        if ((first & 0x8000) == 0) return first;
        if (p + 2 > data.Length) throw new InvalidDataException();
        int second = U16(data, p); p += 2;
        return ((first & 0x7fff) << 16) | second;
    }

    private static string FormatTypedValue(string[] strings, byte type, uint value) => type switch
    {
        0x03 => GetString(strings, value),
        0x12 => value == 0 ? "false" : "true",
        0x01 => $"@0x{value:x8}",
        0x02 => $"?0x{value:x8}",
        0x10 => unchecked((int)value).ToString(System.Globalization.CultureInfo.InvariantCulture),
        0x11 => $"0x{value:x8}",
        _ => $"(type 0x{type:x2}) 0x{value:x8}"
    };

    private static string GetString(string[] strings, uint index) =>
        index < strings.Length ? strings[index] : $"<string:{index}>";

    private static ushort U16(ReadOnlySpan<byte> d, int p) => BinaryPrimitives.ReadUInt16LittleEndian(d.Slice(p, 2));
    private static uint U32(ReadOnlySpan<byte> d, int p) => BinaryPrimitives.ReadUInt32LittleEndian(d.Slice(p, 4));
    private static AndroidManifestReport Invalid(string warning) => new([], null, null, null, warning);
}
