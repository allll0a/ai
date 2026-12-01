using System.Buffers.Binary;
using System.Text;

namespace REA.Independent.Windows;

public sealed record ElfSectionInfo(string Name, uint Type, ulong Size);
public sealed record ElfSymbolInfo(string Name, string Table);
public sealed record ElfFileReport(ElfHeaderInfo Header, IReadOnlyList<ElfSectionInfo> Sections,
    IReadOnlyList<ElfSymbolInfo> Symbols, string? Warning);

public static class ElfFileInspector
{
    private sealed record Section(uint NameOffset, uint Type, ulong Offset, ulong Size, uint Link, ulong EntrySize);

    public static ElfFileReport Inspect(ReadOnlyMemory<byte> image)
    {
        var data = image.Span;
        var header = ElfHeaderInspector.Inspect(data);
        if (header.Architecture.StartsWith("Not ELF", StringComparison.Ordinal) ||
            header.Architecture == "Invalid ELF header")
            return new(header, [], [], "Invalid or truncated ELF identification");

        bool is64 = data[4] == 2;
        bool little = data[5] == 1;
        int expectedHeaderSize = is64 ? 64 : 52;
        if (data.Length < expectedHeaderSize)
            return new(header, [], [], "Truncated ELF file header");

        ulong sectionOffset = is64 ? U64(data, 40, little) : U32(data, 32, little);
        ushort sectionEntrySize = U16(data, is64 ? 58 : 46, little);
        ushort sectionCount = U16(data, is64 ? 60 : 48, little);
        ushort namesIndex = U16(data, is64 ? 62 : 50, little);
        int minimumSectionSize = is64 ? 64 : 40;
        if (sectionCount == 0 || sectionOffset == 0)
            return new(header, [], [], "ELF has no section-header table");
        if (sectionEntrySize < minimumSectionSize ||
            !Fits(sectionOffset, (ulong)sectionEntrySize * sectionCount, (ulong)data.Length) ||
            namesIndex >= sectionCount)
            return new(header, [], [], "Invalid section-header table bounds");

        var sections = new List<Section>(sectionCount);
        for (int i = 0; i < sectionCount; i++)
        {
            int p = checked((int)(sectionOffset + (ulong)i * sectionEntrySize));
            sections.Add(is64
                ? new(U32(data, p, little), U32(data, p + 4, little), U64(data, p + 24, little),
                    U64(data, p + 32, little), U32(data, p + 40, little), U64(data, p + 56, little))
                : new(U32(data, p, little), U32(data, p + 4, little), U32(data, p + 16, little),
                    U32(data, p + 20, little), U32(data, p + 24, little), U32(data, p + 36, little)));
        }

        var namesSection = sections[namesIndex];
        if (!Fits(namesSection.Offset, namesSection.Size, (ulong)data.Length))
            return new(header, [], [], "Invalid section-name string table bounds");
        var sectionNames = data.Slice((int)namesSection.Offset, (int)namesSection.Size);
        var sectionInfos = new List<ElfSectionInfo>();
        foreach (var section in sections)
        {
            if (!Fits(section.Offset, section.Size, (ulong)data.Length)) continue;
            sectionInfos.Add(new(ReadString(sectionNames, section.NameOffset), section.Type, section.Size));
        }

        var symbols = new List<ElfSymbolInfo>();
        foreach (var section in sections.Where(s => s.Type is 2 or 11))
        {
            if (section.EntrySize == 0 || section.Link >= sections.Count ||
                !Fits(section.Offset, section.Size, (ulong)data.Length)) continue;
            var stringSection = sections[(int)section.Link];
            if (!Fits(stringSection.Offset, stringSection.Size, (ulong)data.Length)) continue;
            var strings = data.Slice((int)stringSection.Offset, (int)stringSection.Size);
            ulong minEntry = is64 ? 24UL : 16UL;
            if (section.EntrySize < minEntry) continue;
            ulong count = section.Size / section.EntrySize;
            for (ulong n = 0; n < count && symbols.Count < 500; n++)
            {
                int p = checked((int)(section.Offset + n * section.EntrySize));
                uint nameOffset = U32(data, p, little);
                var name = ReadString(strings, nameOffset);
                if (!string.IsNullOrWhiteSpace(name))
                    symbols.Add(new(name, section.Type == 2 ? "SYMTAB" : "DYNSYM"));
            }
        }

        return new(header, sectionInfos, symbols, null);
    }

    private static bool Fits(ulong offset, ulong size, ulong total) =>
        offset <= total && size <= total - offset;

    private static ushort U16(ReadOnlySpan<byte> d, int p, bool little) =>
        little ? BinaryPrimitives.ReadUInt16LittleEndian(d.Slice(p, 2)) :
                 BinaryPrimitives.ReadUInt16BigEndian(d.Slice(p, 2));
    private static uint U32(ReadOnlySpan<byte> d, int p, bool little) =>
        little ? BinaryPrimitives.ReadUInt32LittleEndian(d.Slice(p, 4)) :
                 BinaryPrimitives.ReadUInt32BigEndian(d.Slice(p, 4));
    private static ulong U64(ReadOnlySpan<byte> d, int p, bool little) =>
        little ? BinaryPrimitives.ReadUInt64LittleEndian(d.Slice(p, 8)) :
                 BinaryPrimitives.ReadUInt64BigEndian(d.Slice(p, 8));

    private static string ReadString(ReadOnlySpan<byte> table, uint offset)
    {
        if (offset >= table.Length) return string.Empty;
        var tail = table[(int)offset..];
        int end = tail.IndexOf((byte)0);
        if (end < 0) end = tail.Length;
        return Encoding.UTF8.GetString(tail[..Math.Min(end, 4096)]);
    }
}
