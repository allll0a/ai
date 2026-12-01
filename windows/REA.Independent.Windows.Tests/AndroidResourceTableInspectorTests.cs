using System.Buffers.Binary;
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