using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class ElfHeaderInspectorTests
{
    [Theory]
    [InlineData(1, 1, 40, "32-bit", "ARM", "Little-endian")]
    [InlineData(2, 1, 183, "64-bit", "AArch64", "Little-endian")]
    [InlineData(2, 1, 62, "64-bit", "x86-64", "Little-endian")]
    [InlineData(1, 2, 3, "32-bit", "x86", "Big-endian")]
    [InlineData(2, 2, 243, "64-bit", "RISC-V", "Big-endian")]
    public void ParsesClassByteOrderAndMachine(
        byte elfClass, byte encoding, ushort machine,
        string expectedClass, string expectedArchitecture, string expectedByteOrder)
    {
        var header = ValidHeader(elfClass, encoding, machine);
        var result = ElfHeaderInspector.Inspect(header);
        Assert.Equal(expectedClass, result.FileType);
        Assert.Equal(expectedArchitecture, result.Architecture);
        Assert.Equal(expectedByteOrder, result.ByteOrder);
    }

    [Fact]
    public void RejectsNonElfAndTruncatedHeaders()
    {
        Assert.Equal("Not ELF / truncated", ElfHeaderInspector.Inspect(new byte[20]).Architecture);
        Assert.Equal("Not ELF / truncated", ElfHeaderInspector.Inspect(new byte[8]).Architecture);
    }

    [Fact]
    public void RejectsInvalidClassAndByteOrder()
    {
        var invalidClass = ValidHeader(0, 1, 40);
        Assert.Equal("Invalid ELF header", ElfHeaderInspector.Inspect(invalidClass).Architecture);
        var invalidEncoding = ValidHeader(1, 0, 40);
        Assert.Equal("Invalid ELF header", ElfHeaderInspector.Inspect(invalidEncoding).Architecture);
    }

    private static byte[] ValidHeader(byte elfClass, byte encoding, ushort machine)
    {
        var header = new byte[64];
        header[0] = 0x7f;
        header[1] = (byte)'E';
        header[2] = (byte)'L';
        header[3] = (byte)'F';
        header[4] = elfClass;
        header[5] = encoding;
        if (encoding == 1)
        {
            header[18] = (byte)(machine & 0xff);
            header[19] = (byte)(machine >> 8);
        }
        else
        {
            header[18] = (byte)(machine >> 8);
            header[19] = (byte)(machine & 0xff);
        }
        return header;
    }
}
