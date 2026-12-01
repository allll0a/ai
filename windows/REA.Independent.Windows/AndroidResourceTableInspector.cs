using System.IO;
using System.Buffers.Binary;
using System.Text;

namespace REA.Independent.Windows;

public sealed record ResourcePackageInfo(uint Id, string Name, IReadOnlyList<string> TypeNames,
    IReadOnlyList<string> KeyNames);
public sealed record AndroidResourceTableReport(IReadOnlyList<string> GlobalStrings,
    IReadOnlyList<ResourcePackageInfo> Packages, int ChunkCount, string? Warning);

/// <summary>
/// Bounds-checked first-pass reader for Android resources.arsc. It reads table/global string pools
/// and package metadata/string pools; resource value/configuration decoding is intentionally separate.
/// </summary>
public static class AndroidResourceTableInspector
{
    private const ushort TableChunk = 0x0002;
    private const ushort StringPoolChunk = 0x0001;
    private const ushort PackageChunk = 0x0200;

    public static AndroidResourceTableReport Inspect(ReadOnlyMemory<byte> image)
    {
        var data = image.Span;
        if (data.Length < 12 || U16(data, 0) != TableChunk)
            return Invalid("Not an Android resource table");
        uint declaredSize = U32(data, 4);
        if (declaredSize < 12 || declaredSize > data.Length)
            return Invalid("Invalid resource table size");

        var globals = new List<string>();
        var packages = new List<ResourcePackageInfo>();
        int chunks = 0;
        int offset = (int)U16(data, 2);
        if (offset < 12 || offset > declaredSize) return Invalid("Invalid resource table header size");

        while (offset < declaredSize)
        {
            if (declaredSize - offset < 8) return Invalid("Truncated resource chunk header");
            ushort type = U16(data, offset);
            uint headerSize = U16(data, offset + 2);
            uint chunkSize = U32(data, offset + 4);
            if (headerSize < 8 || chunkSize < headerSize || chunkSize > declaredSize - offset)
                return Invalid("Invalid resource chunk bounds");
            var chunk = data.Slice(offset, (int)chunkSize);
            chunks++;

            try
            {
                if (type == StringPoolChunk)
                {
                    if (globals.Count != 0) return Invalid("Multiple top-level resource string pools are unsupported");
                    globals.AddRange(ReadStringPool(chunk, headerSize));
                }
                else if (type == PackageChunk)
                {
                    if (headerSize < 284 || chunkSize < headerSize)
                        return Invalid("Resource package header is truncated");
                    uint packageId = U32(chunk, 8);
                    string packageName = ReadUtf16Fixed(chunk.Slice(12, 256));
                    uint typeStringsOffset = U32(chunk, 268);
                    uint keyStringsOffset = U32(chunk, 276);
                    var typeNames = ReadPackagePool(chunk, typeStringsOffset);
                    var keyNames = ReadPackagePool(chunk, keyStringsOffset);
                    packages.Add(new(packageId, packageName, typeNames, keyNames));
                }
            }
            catch (InvalidDataException ex) { return Invalid("Malformed resource table: " + ex.Message); }
            offset += (int)chunkSize;
        }

        if (offset != declaredSize) return Invalid("Resource chunks do not fill declared table size");
        return new(globals, packages, chunks, null);
    }

    private static IReadOnlyList<string> ReadPackagePool(ReadOnlySpan<byte> package, uint relative)
    {
        if (relative == 0) return [];
        if (relative > (uint)(package.Length - 8)) throw new InvalidDataException("String pool offset outside package");
        int start = (int)relative;
        if (U16(package, start) != StringPoolChunk) throw new InvalidDataException("Expected package string pool");
        uint header = U16(package, start + 2);
        uint size = U32(package, start + 4);
        if (size < header || size > (uint)(package.Length - start)) throw new InvalidDataException("Invalid package string pool");
        return ReadStringPool(package.Slice(start, (int)size), header);
    }

    private static string[] ReadStringPool(ReadOnlySpan<byte> chunk, uint headerSize)
    {
        if (headerSize < 28 || chunk.Length < 28) throw new InvalidDataException("Truncated string pool header");
        uint count = U32(chunk, 8);
        uint flags = U32(chunk, 16);
        uint stringsStart = U32(chunk, 20);
        if (count > 200_000 || stringsStart > chunk.Length ||
            28UL + count * 4UL > (ulong)chunk.Length || stringsStart < headerSize + count * 4UL)
            throw new InvalidDataException("Invalid string pool offsets");
        bool utf8 = (flags & 0x100) != 0;
        var result = new string[(int)count];
        for (int i = 0; i < result.Length; i++)
        {
            uint relative = U32(chunk, 28 + i * 4);
            ulong pos = (ulong)stringsStart + relative;
            if (pos >= (ulong)chunk.Length) throw new InvalidDataException("String offset outside pool");
            int p = (int)pos;
            if (utf8)
            {
                _ = ReadLength8(chunk, ref p);
                int bytes = ReadLength8(chunk, ref p);
                if (bytes < 0 || p > chunk.Length - bytes) throw new InvalidDataException("Invalid UTF-8 string length");
                result[i] = Encoding.UTF8.GetString(chunk.Slice(p, bytes));
            }
            else
            {
                int chars = ReadLength16(chunk, ref p);
                if (chars < 0 || (long)p + chars * 2L > chunk.Length) throw new InvalidDataException("Invalid UTF-16 string length");
                result[i] = Encoding.Unicode.GetString(chunk.Slice(p, chars * 2));
            }
        }
        return result;
    }

    private static int ReadLength8(ReadOnlySpan<byte> d, ref int p)
    {
        if (p >= d.Length) throw new InvalidDataException();
        int a = d[p++];
        if ((a & 0x80) == 0) return a;
        if (p >= d.Length) throw new InvalidDataException();
        return ((a & 0x7f) << 8) | d[p++];
    }

    private static int ReadLength16(ReadOnlySpan<byte> d, ref int p)
    {
        if (p + 2 > d.Length) throw new InvalidDataException();
        int a = U16(d, p); p += 2;
        if ((a & 0x8000) == 0) return a;
        if (p + 2 > d.Length) throw new InvalidDataException();
        int b = U16(d, p); p += 2;
        return ((a & 0x7fff) << 16) | b;
    }

    private static string ReadUtf16Fixed(ReadOnlySpan<byte> bytes)
    {
        int length = 0;
        while (length + 1 < bytes.Length && (bytes[length] != 0 || bytes[length + 1] != 0)) length += 2;
        return Encoding.Unicode.GetString(bytes[..length]);
    }

    private static ushort U16(ReadOnlySpan<byte> d, int p) => BinaryPrimitives.ReadUInt16LittleEndian(d.Slice(p, 2));
    private static uint U32(ReadOnlySpan<byte> d, int p) => BinaryPrimitives.ReadUInt32LittleEndian(d.Slice(p, 4));
    private static AndroidResourceTableReport Invalid(string message) => new([], [], 0, message);
}