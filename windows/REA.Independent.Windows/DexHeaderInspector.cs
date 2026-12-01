using System.Buffers.Binary;
using System.Security.Cryptography;

namespace REA.Independent.Windows;

public sealed record DexSectionInfo(string Name, uint Count, uint Offset, uint ItemSize);
public sealed record DexHeaderReport(string Version, uint FileSize, uint HeaderSize, uint Checksum,
    string SignatureSha1, uint EndianTag, uint MapOffset, IReadOnlyList<DexSectionInfo> Sections,
    uint DataSize, uint DataOffset, string? Warning);

/// <summary>Validates and reports the fixed header and indexed sections of a standard DEX file.</summary>
public static class DexHeaderInspector
{
    private const int HeaderLength = 0x70;
    private const uint EndianConstant = 0x12345678;
    private static readonly (string Name, int CountOffset, int OffsetOffset, uint ItemSize)[] Tables =
    [
        ("string_ids", 0x38, 0x3c, 4),
        ("type_ids", 0x40, 0x44, 4),
        ("proto_ids", 0x48, 0x4c, 12),
        ("field_ids", 0x50, 0x54, 8),
        ("method_ids", 0x58, 0x5c, 8),
        ("class_defs", 0x60, 0x64, 32)
    ];

    public static DexHeaderReport Inspect(ReadOnlyMemory<byte> image)
    {
        var data = image.Span;
        if (data.Length < HeaderLength) return Invalid("DEX header is truncated");
        if (data[0] != (byte)'d' || data[1] != (byte)'e' || data[2] != (byte)'x' ||
            data[3] != (byte)'\n' || data[7] != 0 || data[4] < '0' || data[4] > '9' ||
            data[5] < '0' || data[5] > '9' || data[6] < '0' || data[6] > '9')
            return Invalid("Invalid DEX magic");
        string version = System.Text.Encoding.ASCII.GetString(data.Slice(4, 3));
        if (version is not ("035" or "037" or "038" or "039" or "040" or "041"))
            return Invalid("Unsupported DEX version " + version);

        uint fileSize = U32(data, 0x20), headerSize = U32(data, 0x24), endian = U32(data, 0x28);
        if (headerSize != HeaderLength || fileSize < HeaderLength || fileSize > data.Length)
            return Invalid("Invalid DEX file/header size");
        if (endian != EndianConstant)
            return Invalid(endian == 0x78563412 ? "Reverse-endian DEX is unsupported" : "Invalid DEX endian tag");

        uint mapOffset = U32(data, 0x34);
        if (mapOffset != 0 && (mapOffset < HeaderLength || mapOffset > fileSize - 4))
            return Invalid("DEX map offset is outside the file");

        var sections = new List<DexSectionInfo>();
        foreach (var table in Tables)
        {
            uint count = U32(data, table.CountOffset), offset = U32(data, table.OffsetOffset);
            if (count > 0 && (offset < HeaderLength || offset > fileSize ||
                (ulong)count * table.ItemSize > fileSize - offset))
                return Invalid($"Invalid {table.Name} bounds");
            if (count == 0 && offset != 0 && offset > fileSize)
                return Invalid($"Invalid empty {table.Name} offset");
            sections.Add(new(table.Name, count, offset, table.ItemSize));
        }

        uint dataSize = U32(data, 0x68), dataOffset = U32(data, 0x6c);
        if (dataSize == 0 ? dataOffset != 0 : dataOffset < HeaderLength ||
            dataOffset > fileSize || dataSize > fileSize - dataOffset)
            return Invalid("Invalid DEX data section bounds");

        return new(version, fileSize, headerSize, U32(data, 8),
            Convert.ToHexString(data.Slice(12, 20)), endian, mapOffset, sections,
            dataSize, dataOffset, fileSize == data.Length ? null : "Container has trailing bytes beyond the declared DEX file size");
    }

    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));

    private static DexHeaderReport Invalid(string warning) =>
        new("", 0, 0, 0, "", 0, 0, [], 0, 0, warning);
}
