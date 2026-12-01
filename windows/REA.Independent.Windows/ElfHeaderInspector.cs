namespace REA.Independent.Windows;

public sealed record ElfHeaderInfo(string FileType, string Architecture, string ByteOrder);

public static class ElfHeaderInspector
{
    public static ElfHeaderInfo Inspect(ReadOnlySpan<byte> header)
    {
        if (header.Length < 20 || header[0] != 0x7f || header[1] != (byte)'E' ||
            header[2] != (byte)'L' || header[3] != (byte)'F')
            return new("Invalid", "Not ELF / truncated", "Unknown");

        var fileType = header[4] switch
        {
            1 => "32-bit",
            2 => "64-bit",
            _ => "Unknown class"
        };
        var byteOrder = header[5] switch
        {
            1 => "Little-endian",
            2 => "Big-endian",
            _ => "Invalid byte order"
        };
        if (header[4] is not (1 or 2) || header[5] is not (1 or 2))
            return new(fileType, "Invalid ELF header", byteOrder);

        var machine = header[5] == 1
            ? (ushort)(header[18] | (header[19] << 8))
            : (ushort)((header[18] << 8) | header[19]);
        var architecture = machine switch
        {
            3 => "x86",
            40 => "ARM",
            62 => "x86-64",
            183 => "AArch64",
            243 => "RISC-V",
            8 => "MIPS",
            20 => "PowerPC",
            21 => "PowerPC64",
            22 => "S390",
            0 => "No machine specified",
            _ => $"Unknown machine ({machine})"
        };
        return new(fileType, architecture, byteOrder);
    }
}
