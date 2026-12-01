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
