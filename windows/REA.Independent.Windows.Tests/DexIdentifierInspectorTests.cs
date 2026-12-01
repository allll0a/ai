using System.Buffers.Binary;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public sealed class DexIdentifierInspectorTests
{
    [Fact]
    public void ResolvesStringAndTypeDescriptors()
    {
        var bytes = CreateDex();
        var report = DexIdentifierInspector.Inspect(bytes);

        Assert.Null(report.Warning);
        Assert.Equal("Ldemo/A;", Assert.Single(report.Strings));
        Assert.Equal("Ldemo/A;", Assert.Single(report.Types));
    }

    [Fact]
    public void RejectsTypeDescriptorIndexOutsideStringTable()
    {
        var bytes = CreateDex();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(116), 1);

        var report = DexIdentifierInspector.Inspect(bytes);

        Assert.Contains("type descriptor index is out of range", report.Warning);
    }

    private static byte[] CreateDex()
    {
        var bytes = new byte[130];
        "dex\n035\0"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x20), 130);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x28), 0x12345678);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x38), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x3c), 112);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x40), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x44), 116);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x68), 10);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x6c), 120);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(112), 120);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(116), 0);
        bytes[120] = 8;
        "Ldemo/A;"u8.CopyTo(bytes.AsSpan(121));
        bytes[129] = 0;
        return bytes;
    }
}
