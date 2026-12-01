using System.Buffers.Binary;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class ElfFileInspectorTests
{
    [Fact]
    public void ReadsElf64SectionNamesAndSizes()
    {
        var bytes = CreateElf64WithSections();
        var report = ElfFileInspector.Inspect(bytes);

        Assert.Null(report.Warning);
        Assert.Equal("AArch64", report.Header.Architecture);
        Assert.Contains(report.Sections, s => s.Name == ".shstrtab");
        Assert.Contains(report.Sections, s => s.Name == ".text" && s.Size == 4);
    }

    [Fact]
    public void RejectsOutOfRangeSectionTableWithoutThrowing()
    {
        var bytes = CreateElf64WithSections();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(40, 8), ulong.MaxValue - 8);
        var report = ElfFileInspector.Inspect(bytes);

        Assert.NotNull(report.Warning);
        Assert.Empty(report.Sections);
    }

    private static byte[] CreateElf64WithSections()
    {
        var bytes = new byte[0x124];
        bytes[0] = 0x7f; bytes[1] = (byte)'E'; bytes[2] = (byte)'L'; bytes[3] = (byte)'F';
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(16, 2), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(18, 2), 183);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(20, 4), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(40, 8), 0x40);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(52, 2), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(58, 2), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(60, 2), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(62, 2), 1);

        const int sectionNamesOffset = 0x100;
        var names = System.Text.Encoding.ASCII.GetBytes("\0.shstrtab\0.text\0");
        names.CopyTo(bytes, sectionNamesOffset);

        int shstr = 0x40 + 64;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(shstr, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(shstr + 4, 4), 3);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(shstr + 24, 8), sectionNamesOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(shstr + 32, 8), (ulong)names.Length);

        int text = 0x40 + 128;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(text, 4), 11);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(text + 4, 4), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(text + 24, 8), 0x120);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(text + 32, 8), 4);
        bytes[0x120] = 0x13; bytes[0x121] = 0x00; bytes[0x122] = 0x00; bytes[0x123] = 0x00;
        return bytes;
    }
}
