using System.Buffers.Binary;
namespace REA.Independent.Windows;

public sealed record DexSectionInfo(string Name, uint Count, uint Offset, uint ItemSize);
public sealed record DexMapItemInfo(ushort Type, string Name, uint Count, uint Offset);
public sealed record DexHeaderReport(string Version, uint FileSize, uint HeaderSize, uint Checksum,
    string SignatureSha1, uint EndianTag, uint MapOffset, IReadOnlyList<DexSectionInfo> Sections, IReadOnlyList<DexMapItemInfo> MapItems,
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
        if (version is not ("035" or "037" or "038" or "039" or "040"))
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

        var mapItems = new List<DexMapItemInfo>();
        if (mapOffset != 0)
        {
            uint mapCount = U32(data, checked((int)mapOffset));
            if (mapCount > 4096 || (ulong)mapOffset + 4UL + (ulong)mapCount * 12UL > fileSize)
                return Invalid("Invalid DEX map list bounds");
            var seenTypes = new HashSet<ushort>();
            uint previousOffset = 0;
            for (uint i = 0; i < mapCount; i++)
            {
                int itemOffset = checked((int)(mapOffset + 4 + i * 12));
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(itemOffset, 2));
                ushort unused = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(itemOffset + 2, 2));
                uint count = U32(data, itemOffset + 4);
                uint offset = U32(data, itemOffset + 8);
                if (unused != 0 || count == 0 || offset < HeaderLength || offset >= fileSize ||
                    !seenTypes.Add(type) || (i > 0 && offset < previousOffset) ||
                    (type == 0x1000 && (count != 1 || offset != mapOffset)))
                    return Invalid("Invalid DEX map item");
                previousOffset = offset;
                mapItems.Add(new(type, MapTypeName(type), count, offset));
            }
            if (!seenTypes.Contains(0x1000))
                return Invalid("DEX map list does not describe itself");
        }

        uint dataSize = U32(data, 0x68), dataOffset = U32(data, 0x6c);
        if (dataSize == 0 ? dataOffset != 0 : dataOffset < HeaderLength ||
            dataOffset > fileSize || dataSize > fileSize - dataOffset)
            return Invalid("Invalid DEX data section bounds");

        return new(version, fileSize, headerSize, U32(data, 8),
            Convert.ToHexString(data.Slice(12, 20)), endian, mapOffset, sections, mapItems,
            dataSize, dataOffset, fileSize == data.Length ? null : "Container has trailing bytes beyond the declared DEX file size");
    }

    private static string MapTypeName(ushort type) => type switch
    {
        0x0000 => "header_item", 0x0001 => "string_id_item", 0x0002 => "type_id_item",
        0x0003 => "proto_id_item", 0x0004 => "field_id_item", 0x0005 => "method_id_item",
        0x0006 => "class_def_item", 0x1000 => "map_list", 0x1001 => "type_list",
        0x1002 => "annotation_set_ref_list", 0x1003 => "annotation_set_item",
        0x2000 => "class_data_item", 0x2001 => "code_item", 0x2002 => "string_data_item",
        0x2003 => "debug_info_item", 0x2004 => "annotation_item", 0x2005 => "encoded_array_item",
        0x2006 => "annotations_directory_item", _ => $"unknown_0x{type:x4}"
    };

    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));

    private static DexHeaderReport Invalid(string warning) =>
        new("", 0, 0, 0, "", 0, 0, [], [], 0, 0, warning);
}
