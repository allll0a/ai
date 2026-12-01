using System.Buffers.Binary;
using System.Text;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class AndroidResourceTableInspectorTests
{
    [Fact]
    public void ReadsAnEmptyButValidResourceTableHeader()
    {
        byte[] bytes = new byte[12];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 0);
        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        Assert.Empty(report.Packages);
        Assert.Empty(report.GlobalStrings);
    }

    [Fact]
    public void ReadsGlobalUtf8StringPool()
    {
        byte[] bytes = new byte[48];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), 48);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1);
        int p = 12;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(p, 2), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(p + 2, 2), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 4, 4), 36);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 8, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 16, 4), 0x100);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 20, 4), 32);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 28, 4), 0);
        bytes[p + 32] = 1; bytes[p + 33] = 1; bytes[p + 34] = (byte)'A'; bytes[p + 35] = 0;
        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        Assert.Equal(new[] { "A" }, report.GlobalStrings);
    }

    [Fact]
    public void RejectsNonResourceAndTruncatedTables()
    {
        Assert.NotNull(AndroidResourceTableInspector.Inspect(new byte[] { 1, 0, 8, 0, 8, 0, 0, 0 }).Warning);
        byte[] truncated = new byte[12];
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(truncated.AsSpan(4, 4), 64);
        Assert.NotNull(AndroidResourceTableInspector.Inspect(truncated).Warning);
    }
}