using Xunit;
using System.Buffers.Binary;
using REA.Independent.Windows;

namespace REA.Independent.Windows.Tests;

public sealed class DexHeaderInspectorTests
{
    [Fact]
    public void ReadsValidDex035HeaderAndEmptyTables()
    {
        var bytes = CreateDex();
        var report = DexHeaderInspector.Inspect(bytes);

        Assert.Null(report.Warning);
        Assert.Equal("035", report.Version);
        Assert.Equal(112u, report.FileSize);
        Assert.Equal(6, report.Sections.Count);
        Assert.All(report.Sections, section => Assert.Equal(0u, section.Count));
    }

    [Fact]
    public void RejectsTruncatedHeader()
    {
        var report = DexHeaderInspector.Inspect(new byte[64]);
        Assert.Equal("DEX header is truncated", report.Warning);
    }

    [Fact]
    public void RejectsOutOfBoundsStringIds()
    {
        var bytes = CreateDex();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x38), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x3c), 108);
        var report = DexHeaderInspector.Inspect(bytes);
        Assert.Equal("Invalid string_ids bounds", report.Warning);
    }

    [Fact]
    public void RejectsReverseEndianFiles()
    {
        var bytes = CreateDex();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x78563412);
        var report = DexHeaderInspector.Inspect(bytes);
        Assert.Equal("Reverse-endian DEX is unsupported", report.Warning);
    }

    [Fact]
    public void ReadsDexMapListEntries()
    {
        var bytes = new byte[128];
        "dex\n035\0"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x20), 128);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x12345678);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x34), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x68), 16);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x6c), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(112), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(116), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(120), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), 112);

        var report = DexHeaderInspector.Inspect(bytes);

        Assert.Null(report.Warning);
        var item = Assert.Single(report.MapItems);
        Assert.Equal("map_list", item.Name);
        Assert.Equal(1u, item.Count);
        Assert.Equal(112u, item.Offset);
    }

    [Fact]
    public void RejectsDuplicateDexMapTypes()
    {
        var bytes = new byte[140];
        "dex\n035\0"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x20), 140);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x12345678);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x34), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x68), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x6c), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(112), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(116), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(120), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), 112);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(128), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(132), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(136), 124);

        var report = DexHeaderInspector.Inspect(bytes);

        Assert.Equal("Invalid DEX map item", report.Warning);
    }

    [Fact]
    public void RejectsMapListEntryThatPointsElsewhere()
    {
        var bytes = new byte[128];
        "dex\\n035\\0"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x20), 128);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x12345678);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x34), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x68), 16);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x6c), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(112), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(116), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(120), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), 116);

        var report = DexHeaderInspector.Inspect(bytes);

        Assert.Equal("Invalid DEX map item", report.Warning);
    }

    private static byte[] CreateDex()
    {
        var bytes = new byte[112];
        "dex\n035\0"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x20), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x12345678);
        return bytes;
    }
}
