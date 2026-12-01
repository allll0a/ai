using System.IO;
using System.Buffers.Binary;
using System.Text;

namespace REA.Independent.Windows;

public sealed record ResourceMapItemInfo(uint NameResourceId, byte DataType, string Value);
public sealed record ResourceValueInfo(uint ResourceId, string TypeName, string Name, byte DataType, string Value,
    bool IsComplex = false, uint? ParentResourceId = null, IReadOnlyList<ResourceMapItemInfo>? MapItems = null,
    string Configuration = "default");
public sealed record ResourcePackageInfo(uint Id, string Name, IReadOnlyList<string> TypeNames,
    IReadOnlyList<string> KeyNames, IReadOnlyList<ResourceValueInfo> Values);
public sealed record AndroidResourceTableReport(IReadOnlyList<string> GlobalStrings,
    IReadOnlyList<ResourcePackageInfo> Packages, int ChunkCount, string? Warning);

/// <summary>Bounds-checked reader for Android resources.arsc metadata and simple scalar values.</summary>
public static class AndroidResourceTableInspector
{
    private const ushort TableChunk = 0x0002, StringPoolChunk = 0x0001, PackageChunk = 0x0200;
    private const ushort TypeChunk = 0x0201;
    private const byte SparseFlag = 0x01, Offset16Flag = 0x02;

    public static AndroidResourceTableReport Inspect(ReadOnlyMemory<byte> image)
    {
        var data = image.Span;
        if (data.Length < 12 || U16(data, 0) != TableChunk) return Invalid("Not an Android resource table");
        uint declaredSize = U32(data, 4);
        if (declaredSize < 12 || declaredSize > data.Length) return Invalid("Invalid resource table size");
        var globals = new List<string>();
        var packages = new List<ResourcePackageInfo>();
        int chunks = 0, offset = U16(data, 2);
        if (offset < 12 || offset > declaredSize) return Invalid("Invalid resource table header size");
        while (offset < declaredSize)
        {
            if (declaredSize - offset < 8) return Invalid("Truncated resource chunk header");
            ushort type = U16(data, offset);
            uint headerSize = U16(data, offset + 2), chunkSize = U32(data, offset + 4);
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
                    if (headerSize < 284) return Invalid("Resource package header is truncated");
                    uint packageId = U32(chunk, 8);
                    string packageName = ReadUtf16Fixed(chunk.Slice(12, 256));
                    uint typeStringsOffset = U32(chunk, 268), keyStringsOffset = U32(chunk, 276);
                    uint typeIdOffset = headerSize >= 288 ? U32(chunk, 284) : 0;
                    var typeNames = ReadPackagePool(chunk, typeStringsOffset);
                    var keyNames = ReadPackagePool(chunk, keyStringsOffset);
                    var values = ReadPackageValues(chunk, headerSize, packageId, typeIdOffset, typeNames, keyNames, globals);
                    packages.Add(new(packageId, packageName, typeNames, keyNames, values));
                }
            }
            catch (InvalidDataException ex) { return Invalid("Malformed resource table: " + ex.Message); }
            offset += (int)chunkSize;
        }
        if (offset != declaredSize) return Invalid("Resource chunks do not fill declared table size");
        return new(globals, packages, chunks, null);
    }

    private static IReadOnlyList<ResourceValueInfo> ReadPackageValues(ReadOnlySpan<byte> package, uint packageHeader,
        uint packageId, uint typeIdOffset, IReadOnlyList<string> typeNames, IReadOnlyList<string> keyNames,
        IReadOnlyList<string> globals)
    {
        var values = new List<ResourceValueInfo>();
        int pos = checked((int)packageHeader);
        while (pos < package.Length)
        {
            if (package.Length - pos < 8) throw new InvalidDataException("Truncated package child chunk");
            ushort kind = U16(package, pos);
            uint header = U16(package, pos + 2), size = U32(package, pos + 4);
            if (header < 8 || size < header || size > package.Length - pos)
                throw new InvalidDataException("Invalid package child chunk bounds");
            if (kind == TypeChunk)
                ReadTypeValues(package.Slice(pos, (int)size), header, packageId, typeIdOffset,
                    typeNames, keyNames, globals, values);
            pos += (int)size;
        }
        return values;
    }

    private static void ReadTypeValues(ReadOnlySpan<byte> chunk, uint headerSize, uint packageId, uint typeIdOffset,
        IReadOnlyList<string> typeNames, IReadOnlyList<string> keyNames, IReadOnlyList<string> globals,
        List<ResourceValueInfo> output)
    {
        if (headerSize < 24) throw new InvalidDataException("Truncated resource type header");
        byte typeId = chunk[8], flags = chunk[9];
        string configuration = ReadConfiguration(chunk, headerSize);
        uint entryCount = U32(chunk, 12), entriesStart = U32(chunk, 16);
        if (entryCount > 200_000 || entriesStart > (ulong)chunk.Length || headerSize > (ulong)chunk.Length)
            throw new InvalidDataException("Invalid resource type offsets");
        if (typeId == 0 || typeId + typeIdOffset > 255) throw new InvalidDataException("Invalid resource type id");
        string typeName = typeId - 1 < typeNames.Count ? typeNames[typeId - 1] : $"type_{typeId}";
        var entries = new List<(uint Index, uint Offset)>();
        if ((flags & SparseFlag) != 0)
        {
            if (headerSize + entryCount * 4UL > (ulong)chunk.Length) throw new InvalidDataException("Sparse entry index array is truncated");
            for (uint i = 0; i < entryCount; i++)
            {
                int p = checked((int)headerSize + (int)i * 4);
                entries.Add((U16(chunk, p), (uint)U16(chunk, p + 2) * 4));
            }
        }
        else if ((flags & Offset16Flag) != 0)
        {
            if (headerSize + entryCount * 2UL > (ulong)chunk.Length) throw new InvalidDataException("16-bit entry offsets are truncated");
            for (uint i = 0; i < entryCount; i++)
            {
                ushort off = U16(chunk, checked((int)headerSize + (int)i * 2));
                if (off != 0xffff) entries.Add((i, (uint)off * 4));
            }
        }
        else
        {
            if (headerSize + entryCount * 4UL > (ulong)chunk.Length) throw new InvalidDataException("Entry offsets are truncated");
            for (uint i = 0; i < entryCount; i++)
            {
                uint off = U32(chunk, checked((int)headerSize + (int)i * 4));
                if (off != 0xffffffff) entries.Add((i, off));
            }
        }
        foreach (var (index, relative) in entries)
        {
            ulong absolute = (ulong)entriesStart + relative;
            if (absolute + 8 > (ulong)chunk.Length) throw new InvalidDataException("Resource entry outside type chunk");
            int ep = (int)absolute;
            ushort entrySize = U16(chunk, ep), entryFlags = U16(chunk, ep + 2);
            uint keyIndex = U32(chunk, ep + 4);
            if (entrySize < 8 || absolute + entrySize > (ulong)chunk.Length)
                throw new InvalidDataException("Invalid resource entry header");
            if ((entryFlags & 1) != 0)
            {
                if (entrySize < 16 || absolute + entrySize > (ulong)chunk.Length)
                    throw new InvalidDataException("Invalid complex resource entry header");
                uint parentId = U32(chunk, ep + 8);
                uint mapCount = U32(chunk, ep + 12);
                ulong mapsStart = absolute + entrySize;
                if (mapCount > 200_000 || mapsStart + (ulong)mapCount * 12UL > (ulong)chunk.Length)
                    throw new InvalidDataException("Complex resource map array exceeds type chunk bounds");
                var mapItems = new List<ResourceMapItemInfo>(checked((int)mapCount));
                for (uint mapIndex = 0; mapIndex < mapCount; mapIndex++)
                {
                    int mp = checked((int)(mapsStart + (ulong)mapIndex * 12UL));
                    uint nameResourceId = U32(chunk, mp);
                    ushort mapValueSize = U16(chunk, mp + 4);
                    if (mapValueSize < 8 || mapValueSize > 8)
                        throw new InvalidDataException("Invalid complex resource map value size");
                    byte mapDataType = chunk[mp + 7];
                    uint mapData = U32(chunk, mp + 8);
                    mapItems.Add(new(nameResourceId, mapDataType, FormatValue(mapDataType, mapData, globals)));
                }
                string complexName = keyIndex < keyNames.Count ? keyNames[(int)keyIndex] : $"key_{keyIndex}";
                uint complexId = (packageId << 24) | ((typeId + typeIdOffset) << 16) | index;
                output.Add(new(complexId, typeName, complexName, 0, $"{mapCount} map item(s)",
                    true, parentId, mapItems, configuration));
                if (output.Count > 200_000) throw new InvalidDataException("Resource value limit exceeded");
                continue;
            }
            if (absolute + entrySize + 8UL > (ulong)chunk.Length) throw new InvalidDataException("Missing resource value");
            int vp = checked(ep + entrySize);
            ushort valueSize = U16(chunk, vp);
            if (valueSize < 8 || (ulong)vp + valueSize > (ulong)chunk.Length)
                throw new InvalidDataException("Invalid resource value");
            byte dataType = chunk[vp + 3];
            uint raw = U32(chunk, vp + 4);
            string name = keyIndex < keyNames.Count ? keyNames[(int)keyIndex] : $"key_{keyIndex}";
            string value = FormatValue(dataType, raw, globals);
            uint resourceId = (packageId << 24) | ((typeId + typeIdOffset) << 16) | index;
            output.Add(new(resourceId, typeName, name, dataType, value, Configuration: configuration));
            if (output.Count > 200_000) throw new InvalidDataException("Resource value limit exceeded");
        }
    }

    private static string ReadConfiguration(ReadOnlySpan<byte> chunk, uint headerSize)
    {
        if (headerSize < 24) return "default";
        uint configSize = U32(chunk, 20);
        if (configSize == 0) return "default";
        if (configSize < 4 || configSize > headerSize - 20)
            throw new InvalidDataException("Invalid resource configuration size");
        int size = checked((int)configSize);
        var parts = new List<string>();
        ushort mcc = size >= 6 ? U16(chunk, 24) : (ushort)0;
        ushort mnc = size >= 8 ? U16(chunk, 26) : (ushort)0;
        if (mcc != 0) parts.Add($"mcc={mcc}");
        if (mnc != 0) parts.Add($"mnc={mnc}");
        if (size >= 12)
        {
            string language = ReadLocalePart(chunk[28], chunk[29]);
            string region = ReadLocalePart(chunk[30], chunk[31]);
            if (language.Length > 0 || region.Length > 0)
                parts.Add(language + (region.Length > 0 ? "-r" + region : ""));
        }
        if (size >= 13)
        {
            string orientation = chunk[32] switch { 1 => "port", 2 => "land", 3 => "square", _ => "" };
            if (orientation.Length > 0) parts.Add(orientation);
        }
        if (size >= 16)
        {
            ushort density = U16(chunk, 34);
            if (density == 0xffff) parts.Add("nodpi");
            else if (density == 0xfffe) parts.Add("anydpi");
            else if (density != 0) parts.Add($"density={density}dpi");
        }
        if (size >= 24)
        {
            ushort width = U16(chunk, 40), height = U16(chunk, 42);
            if (width != 0 || height != 0) parts.Add($"screen={width}x{height}");
        }
        if (size >= 28)
        {
            ushort sdk = U16(chunk, 44);
            ushort minor = U16(chunk, 46);
            if (sdk != 0) parts.Add($"sdk={sdk}" + (minor != 0 ? $".{minor}" : ""));
        }
        if (size >= 29)
        {
            byte layout = chunk[48];
            string screenSize = (layout & 0x0f) switch { 1 => "small", 2 => "normal", 3 => "large", 4 => "xlarge", _ => "" };
            if (screenSize.Length > 0) parts.Add(screenSize);
            string direction = (layout & 0xc0) switch { 0x40 => "ldltr", 0x80 => "ldrtl", _ => "" };
            if (direction.Length > 0) parts.Add(direction);
            string screenLong = (layout & 0x30) switch { 0x10 => "notlong", 0x20 => "long", _ => "" };
            if (screenLong.Length > 0) parts.Add(screenLong);
        }
        if (size >= 30)
        {
            byte uiMode = chunk[49];
            string mode = (uiMode & 0x0f) switch { 1 => "desk", 2 => "car", 3 => "television", 4 => "appliance", 5 => "watch", 6 => "vrheadset", _ => "" };
            if (mode.Length > 0) parts.Add(mode);
            string night = (uiMode & 0x30) switch { 0x10 => "notnight", 0x20 => "night", _ => "" };
            if (night.Length > 0) parts.Add(night);
        }
        if (size >= 32)
        {
            ushort smallestWidth = U16(chunk, 50);
            if (smallestWidth != 0) parts.Add($"sw{smallestWidth}dp");
        }
        if (size >= 36)
        {
            ushort widthDp = U16(chunk, 52), heightDp = U16(chunk, 54);
            if (widthDp != 0) parts.Add($"w{widthDp}dp");
            if (heightDp != 0) parts.Add($"h{heightDp}dp");
        }
        if (size >= 40)
        {
            string script = ReadAsciiField(chunk.Slice(56, 4));
            if (script.Length > 0) parts.Add($"script={script}");
        }
        if (size >= 48)
        {
            string variant = ReadAsciiField(chunk.Slice(60, 8));
            if (variant.Length > 0) parts.Add($"variant={variant}");
        }
        if (size >= 49)
        {
            string round = (chunk[68] & 0x03) switch { 1 => "notround", 2 => "round", _ => "" };
            if (round.Length > 0) parts.Add(round);
        }
        if (size >= 50)
        {
            byte colorMode = chunk[69];
            string gamut = (colorMode & 0x03) switch { 1 => "nowidecg", 2 => "widecg", _ => "" };
            string hdr = (colorMode & 0x0c) switch { 0x04 => "lowdr", 0x08 => "highdr", _ => "" };
            if (gamut.Length > 0) parts.Add(gamut);
            if (hdr.Length > 0) parts.Add(hdr);
        }
        return parts.Count == 0 ? "qualified" : string.Join(", ", parts);
    }

    private static string ReadAsciiField(ReadOnlySpan<byte> bytes)
    {
        int length = bytes.IndexOf((byte)0);
        if (length < 0) length = bytes.Length;
        for (int i = 0; i < length; i++)
            if (bytes[i] < 0x21 || bytes[i] > 0x7e) return "";
        return Encoding.ASCII.GetString(bytes[..length]);
    }

    private static string ReadLocalePart(byte first, byte second)
    {
        if (first == 0 && second == 0) return "";
        bool firstIsLetter = first is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';
        bool secondIsLetter = second is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';
        if (firstIsLetter && secondIsLetter)
            return Encoding.ASCII.GetString([first, second]);
        return $"x{first:x2}{second:x2}";
    }
    private static string FormatValue(byte type, uint data, IReadOnlyList<string> globals) => type switch
    {
        0x00 => data == 0 ? "(null)" : $"(null:{data})",
        0x01 => $"@0x{data:x8}",
        0x02 => $"?0x{data:x8}",
        0x03 => data < globals.Count ? globals[(int)data] : $"(string index {data} out of range)",
        0x04 => BitConverter.Int32BitsToSingle(unchecked((int)data)).ToString("R", System.Globalization.CultureInfo.InvariantCulture),
        0x10 => unchecked((int)data).ToString(System.Globalization.CultureInfo.InvariantCulture),
        0x11 => $"0x{data:x8}",
        0x12 => data != 0 ? "true" : "false",
        >= 0x1c and <= 0x1f => $"#{data:x8}",
        _ => $"type=0x{type:x2}, data=0x{data:x8}"
    };

    private static IReadOnlyList<string> ReadPackagePool(ReadOnlySpan<byte> package, uint relative)
    {
        if (relative == 0) return [];
        if (relative > (uint)(package.Length - 8)) throw new InvalidDataException("String pool offset outside package");
        int start = (int)relative;
        if (U16(package, start) != StringPoolChunk) throw new InvalidDataException("Expected package string pool");
        uint header = U16(package, start + 2), size = U32(package, start + 4);
        if (size < header || size > (uint)(package.Length - start)) throw new InvalidDataException("Invalid package string pool");
        return ReadStringPool(package.Slice(start, (int)size), header);
    }

    private static string[] ReadStringPool(ReadOnlySpan<byte> chunk, uint headerSize)
    {
        if (headerSize < 28 || chunk.Length < 28) throw new InvalidDataException("Truncated string pool header");
        uint count = U32(chunk, 8), flags = U32(chunk, 16), stringsStart = U32(chunk, 20);
        if (count > 200_000 || stringsStart > (ulong)chunk.Length || 28UL + count * 4UL > (ulong)chunk.Length ||
            stringsStart < headerSize + count * 4UL) throw new InvalidDataException("Invalid string pool offsets");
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
                if (bytes < 0 || bytes > chunk.Length - p) throw new InvalidDataException("Invalid UTF-8 string length");
                result[i] = Encoding.UTF8.GetString(chunk.Slice(p, bytes));
            }
            else
            {
                int chars = ReadLength16(chunk, ref p);
                if (chars < 0 || chars > (chunk.Length - p) / 2) throw new InvalidDataException("Invalid UTF-16 string length");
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
