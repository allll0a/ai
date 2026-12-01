using System.IO;

namespace REA.Independent.Windows;

public sealed record DexDebugEventInfo(byte Opcode, uint Address, int Line, string Description);
public sealed record DexDebugInfoReport(uint Offset, uint LineStart, IReadOnlyList<string?> ParameterNames,
    IReadOnlyList<DexDebugEventInfo> Events, bool Complete, string? Warning);

/// <summary>Parses DEX debug_info_item state-machine data with bounded reads and identifier validation.</summary>
public static class DexDebugInfoInspector
{
    private const int MaximumOperations = 1_000_000;

    public static DexDebugInfoReport Inspect(ReadOnlyMemory<byte> image, uint offset,
        IReadOnlyList<string> strings, IReadOnlyList<string> types, uint instructionCount, ushort registersSize)
    {
        var data = image.Span;
        try
        {
            if (offset < 0x70 || offset >= data.Length)
                throw new InvalidDataException("debug_info_item offset is outside the DEX file");
            int cursor = checked((int)offset);
            uint lineStart = ReadUleb(data, ref cursor);
            uint parameterCount = ReadUleb(data, ref cursor);
            if (parameterCount > 65535) throw new InvalidDataException("debug parameter count exceeds safety limit");
            var parameters = new string?[checked((int)parameterCount)];
            for (int i = 0; i < parameters.Length; i++)
                parameters[i] = ResolveP1(ReadUleb(data, ref cursor), strings, "parameter name");

            uint address = 0;
            long line = lineStart;
            var events = new List<DexDebugEventInfo>();
            for (int operation = 0; operation < MaximumOperations; operation++)
            {
                if (cursor >= data.Length) throw new InvalidDataException("debug_info_item has no END_SEQUENCE opcode");
                byte op = data[cursor++];
                string description;
                switch (op)
                {
                    case 0x00:
                        return new(offset, lineStart, parameters, events, true, null);
                    case 0x01:
                        address = checked(address + ReadUleb(data, ref cursor));
                        description = "advance-pc";
                        break;
                    case 0x02:
                        line = checked(line + ReadSleb(data, ref cursor));
                        description = "advance-line";
                        break;
                    case 0x03:
                    case 0x04:
                    {
                        uint register = ReadUleb(data, ref cursor);
                        if (register >= registersSize) throw new InvalidDataException("debug local register is outside registers_size");
                        string? name = ResolveP1(ReadUleb(data, ref cursor), strings, "local name");
                        string? type = ResolveP1(ReadUleb(data, ref cursor), types, "local type");
                        string? signature = op == 0x04
                            ? ResolveP1(ReadUleb(data, ref cursor), strings, "local signature") : null;
                        description = $"start-local v{register} name={name ?? "(null)"} type={type ?? "(null)"}" +
                            (op == 0x04 ? $" signature={signature ?? "(null)"}" : "");
                        break;
                    }
                    case 0x05:
                    case 0x06:
                    {
                        uint register = ReadUleb(data, ref cursor);
                        if (register >= registersSize) throw new InvalidDataException("debug local register is outside registers_size");
                        description = op == 0x05 ? $"end-local v{register}" : $"restart-local v{register}";
                        break;
                    }
                    case 0x07: description = "set-prologue-end"; break;
                    case 0x08: description = "set-epilogue-begin"; break;
                    case 0x09:
                        description = "set-file " + (ResolveP1(ReadUleb(data, ref cursor), strings, "source file") ?? "(null)");
                        break;
                    default:
                    {
                        int adjusted = op - 0x0a;
                        address = checked(address + (uint)(adjusted / 15));
                        line = checked(line + (-4 + adjusted % 15));
                        description = "special";
                        break;
                    }
                }
                if (address > instructionCount) throw new InvalidDataException("debug address exceeds method instruction count");
                if (line is < int.MinValue or > int.MaxValue) throw new InvalidDataException("debug line number overflow");
                events.Add(new(op, address, (int)line, description));
            }
            throw new InvalidDataException("debug_info_item exceeds operation safety limit");
        }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException or ArgumentOutOfRangeException)
        {
            return new(offset, 0, [], [], false, ex.Message);
        }
    }

    private static string? ResolveP1(uint encoded, IReadOnlyList<string> table, string label)
    {
        if (encoded == 0) return null;
        uint index = encoded - 1;
        if (index >= table.Count) throw new InvalidDataException($"debug {label} index is outside its identifier table");
        return table[checked((int)index)];
    }

    private static uint ReadUleb(ReadOnlySpan<byte> data, ref int cursor)
    {
        uint value = 0;
        for (int i = 0; i < 5; i++)
        {
            if (cursor >= data.Length) throw new InvalidDataException("truncated ULEB128 in debug_info_item");
            byte next = data[cursor++];
            if (i == 4 && (next & 0xf0) != 0) throw new InvalidDataException("ULEB128 overflow in debug_info_item");
            value |= (uint)(next & 0x7f) << (7 * i);
            if ((next & 0x80) == 0) return value;
        }
        throw new InvalidDataException("invalid ULEB128 in debug_info_item");
    }

    private static int ReadSleb(ReadOnlySpan<byte> data, ref int cursor)
    {
        int value = 0, shift = 0;
        byte next;
        do
        {
            if (cursor >= data.Length || shift >= 35) throw new InvalidDataException("invalid SLEB128 in debug_info_item");
            next = data[cursor++];
            value |= (next & 0x7f) << shift;
            shift += 7;
        } while ((next & 0x80) != 0);
        if (shift < 32 && (next & 0x40) != 0) value |= -1 << shift;
        return value;
    }
}
