using System.Buffers.Binary;
using System.IO;

namespace REA.Independent.Windows;

public sealed record DexInstructionInfo(uint Address, ushort Opcode, string Mnemonic, string Operands, int CodeUnits);
public sealed record DexCodeItemInfo(uint Offset, ushort RegistersSize, ushort InsSize, ushort OutsSize,
    ushort TriesSize, uint DebugInfoOffset, uint InstructionCount, IReadOnlyList<DexInstructionInfo> Instructions,
    bool DisassemblyComplete, string? Note, string? Warning);

/// <summary>Reads a DEX code_item and safely decodes a conservative subset of common instructions.</summary>
public static class DexCodeItemInspector
{
    private const uint MaximumInstructions = 2_000_000;

    public static DexCodeItemInfo Inspect(ReadOnlyMemory<byte> image, uint codeOffset) => InspectBuffer(image.Span, codeOffset);

    internal static DexCodeItemInfo InspectBuffer(ReadOnlySpan<byte> data, uint codeOffset)
    {
        try
        {
            if (codeOffset < 0x70 || (codeOffset & 3) != 0 || codeOffset > (uint)(data.Length - 16))
                throw new InvalidDataException("code_item header offset is invalid");
            int start = checked((int)codeOffset);
            ushort registers = U16(data, start), ins = U16(data, start + 2);
            ushort outs = U16(data, start + 4), tries = U16(data, start + 6);
            uint debugOffset = U32(data, start + 8), instructionCount = U32(data, start + 12);
            if (instructionCount > MaximumInstructions ||
                (ulong)codeOffset + 16UL + (ulong)instructionCount * 2UL > (ulong)data.Length)
                throw new InvalidDataException("instruction array exceeds DEX bounds or safety limit");
            if (debugOffset != 0 && (debugOffset < 0x70 || debugOffset >= data.Length))
                throw new InvalidDataException("debug_info_off is outside the DEX file");
            ulong cursor = (ulong)codeOffset + 16UL + (ulong)instructionCount * 2UL;
            if (tries > 0)
            {
                if ((instructionCount & 1) != 0) cursor += 2; // 4-byte alignment padding
                if (cursor + (ulong)tries * 8UL > (ulong)data.Length)
                    throw new InvalidDataException("try_item array exceeds DEX bounds");
                int tryStart = checked((int)cursor);
                var handlerOffsets = new ushort[tries];
                for (int i = 0; i < tries; i++)
                {
                    int item = tryStart + i * 8;
                    uint startAddress = U32(data, item);
                    ushort coveredUnits = U16(data, item + 4);
                    ushort handlerOffset = U16(data, item + 6);
                    if ((ulong)startAddress + coveredUnits > instructionCount)
                        throw new InvalidDataException("try_item instruction range exceeds code_item");
                    handlerOffsets[i] = handlerOffset;
                }
                cursor += (ulong)tries * 8UL;
                int handlerListStart = checked((int)cursor);
                int handlerCursor = handlerListStart;
                uint handlerCount = ReadUleb128(data, ref handlerCursor);
                if (handlerCount > 65535) throw new InvalidDataException("encoded catch handler count exceeds safety limit");
                var handlerStarts = new HashSet<ushort>();
                for (uint i = 0; i < handlerCount; i++)
                {
                    int relativeOffset = handlerCursor - handlerListStart;
                    if (relativeOffset > ushort.MaxValue) throw new InvalidDataException("catch handler offset exceeds try_item range");
                    handlerStarts.Add((ushort)relativeOffset);
                    int signedSize = ReadSleb128(data, ref handlerCursor);
                    long typedCount = Math.Abs((long)signedSize);
                    if (typedCount > 65535) throw new InvalidDataException("typed catch handler count exceeds safety limit");
                    for (long j = 0; j < typedCount; j++)
                    {
                        _ = ReadUleb128(data, ref handlerCursor); // type_idx; resolved by the identifier table layer
                        uint address = ReadUleb128(data, ref handlerCursor);
                        if (address >= instructionCount) throw new InvalidDataException("catch handler address is outside code_item");
                    }
                    if (signedSize <= 0)
                    {
                        uint catchAllAddress = ReadUleb128(data, ref handlerCursor);
                        if (catchAllAddress >= instructionCount) throw new InvalidDataException("catch-all address is outside code_item");
                    }
                }
                foreach (ushort handlerOffset in handlerOffsets)
                    if (!handlerStarts.Contains(handlerOffset))
                        throw new InvalidDataException("try_item handler_off does not reference an encoded catch handler");
                cursor = (ulong)handlerCursor;
            }

            var words = new ushort[checked((int)instructionCount)];
            int instructionStart = checked(start + 16);
            for (int i = 0; i < words.Length; i++) words[i] = U16(data, instructionStart + i * 2);
            var decoded = Decode(words, out bool complete, out string? note);
            return new(codeOffset, registers, ins, outs, tries, debugOffset, instructionCount, decoded, complete, note, null);
        }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException or ArgumentOutOfRangeException)
        {
            return new(codeOffset, 0, 0, 0, 0, 0, 0, [], false, null, ex.Message);
        }
    }

    private static IReadOnlyList<DexInstructionInfo> Decode(ushort[] words, out bool complete, out string? note)
    {
        var result = new List<DexInstructionInfo>();
        var branchTargets = new List<(uint Source, long Target, string Mnemonic)>();
        var pendingSwitches = new List<(int Source, int Payload, bool Packed)>();
        int pc = 0;
        complete = true;
        note = null;
        while (pc < words.Length)
        {
            ushort word = words[pc];
            byte op = (byte)word;
            int a = word >> 8;
            int b = (word >> 12) & 0xf;
            int c = (word >> 8) & 0xf;
            int width;
            string mnemonic, operands;
            if (TryDecodePayload(words, pc, out var payload, out string? payloadError))
            {
                if (payloadError is not null)
                {
                    complete = false;
                    note = payloadError;
                    return result;
                }
                result.Add(payload!);
                pc += payload!.CodeUnits;
                continue;
            }
            switch (op)
            {
                case 0x00: width = 1; mnemonic = "nop"; operands = ""; break;
                case 0x01: case 0x04: case 0x07:
                    width = 1; mnemonic = op == 1 ? "move" : op == 4 ? "move-wide" : "move-object";
                    operands = $"v{a & 0xf}, v{a >> 4}"; break;
                case 0x02: case 0x05: case 0x08:
                    width = 2; mnemonic = op == 2 ? "move/from16" : op == 5 ? "move-wide/from16" : "move-object/from16";
                    operands = $"v{a}, v{Need(words, pc, 1)}"; break;
                case 0x03: case 0x06: case 0x09:
                    width = 3; mnemonic = op == 3 ? "move/16" : op == 6 ? "move-wide/16" : "move-object/16";
                    operands = $"v{Need(words, pc, 1)}, v{Need(words, pc, 2)}"; break;
                case 0x0a: case 0x0b: case 0x0c:
                    width = 1; mnemonic = op == 0x0a ? "move-result" : op == 0x0b ? "move-result-wide" : "move-result-object";
                    operands = $"v{a}"; break;
                case 0x0d: width = 1; mnemonic = "move-exception"; operands = $"v{a}"; break;
                case 0x0e: width = 1; mnemonic = "return-void"; operands = ""; break;
                case 0x0f: case 0x10: case 0x11:
                    width = 1; mnemonic = op == 0x0f ? "return" : op == 0x10 ? "return-wide" : "return-object";
                    operands = $"v{a}"; break;
                case 0x12:
                    width = 1; mnemonic = "const/4";
                    int literal4 = (word >> 12) & 0xf;
                    if (literal4 >= 8) literal4 -= 16;
                    operands = $"v{c}, {literal4}"; break;
                case 0x13: case 0x16:
                    width = 2; mnemonic = op == 0x13 ? "const/16" : "const-wide/16";
                    operands = $"v{a}, {(short)Need(words, pc, 1)}"; break;
                case 0x14: case 0x17:
                    width = 3; mnemonic = op == 0x14 ? "const" : "const-wide/32";
                    operands = $"v{a}, {unchecked((int)((uint)Need(words, pc, 1) | ((uint)Need(words, pc, 2) << 16)))}"; break;
                case 0x15: case 0x19:
                    width = 2; mnemonic = op == 0x15 ? "const/high16" : "const-wide/high16";
                    operands = $"v{a}, 0x{Need(words, pc, 1):x4}0000"; break;
                case 0x1a: width = 2; mnemonic = "const-string"; operands = $"v{a}, string@{Need(words, pc, 1)}"; break;
                case 0x1b:
                    width = 3; mnemonic = "const-string/jumbo";
                    operands = $"v{a}, string@{(uint)Need(words, pc, 1) | ((uint)Need(words, pc, 2) << 16)}"; break;
                case 0x1f:
                    width = 2; mnemonic = "check-cast"; operands = $"v{a}, type@{Need(words, pc, 1)}"; break;
                case 0x20:
                    width = 2; mnemonic = "instance-of"; operands = $"v{c}, v{b}, type@{Need(words, pc, 1)}"; break;
                case 0x21:
                    width = 1; mnemonic = "array-length"; operands = $"v{c}, v{b}"; break;
                case 0x23:
                    width = 2; mnemonic = "new-array"; operands = $"v{b}, v{c}, type@{Need(words, pc, 1)}"; break;
                case 0x24:
                    width = 3; mnemonic = "filled-new-array";
                    operands = $"type@{Need(words, pc, 1)}, regs=0x{Need(words, pc, 2):x4}"; break;
                case 0x25:
                    width = 3; mnemonic = "filled-new-array/range";
                    operands = $"type@{Need(words, pc, 1)}, range=0x{Need(words, pc, 2):x4}"; break;
                case >= 0x44 and <= 0x51:
                {
                    width = 2;
                    string[] names = ["aget", "aget-wide", "aget-object", "aget-boolean", "aget-byte", "aget-char", "aget-short",
                        "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte", "aput-char", "aput-short"];
                    mnemonic = names[op - 0x44];
                    ushort regs = Need(words, pc, 1);
                    operands = $"v{a}, v{regs & 0xff}, v{regs >> 8}";
                    break;
                }
                case >= 0x52 and <= 0x5f:
                {
                    width = 2;
                    string[] names = ["iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short",
                        "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short"];
                    mnemonic = names[op - 0x52];
                    operands = $"v{c}, v{b}, field@{Need(words, pc, 1)}";
                    break;
                }
                case >= 0x60 and <= 0x6d:
                {
                    width = 2;
                    string[] names = ["sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short",
                        "sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short"];
                    mnemonic = names[op - 0x60];
                    operands = $"v{a}, field@{Need(words, pc, 1)}";
                    break;
                }
                case 0x1c: case 0x22:
                    width = 2; mnemonic = op == 0x1c ? "const-class" : "new-instance";
                    operands = $"v{a}, type@{Need(words, pc, 1)}"; break;
                case 0x1d: case 0x1e: case 0x27:
                    width = 1; mnemonic = op == 0x1d ? "monitor-enter" : op == 0x1e ? "monitor-exit" : "throw";
                    operands = $"v{a}"; break;
                case 0x28:
                    width = 1; mnemonic = "goto";
                    int gotoOffset = (sbyte)a;
                    long gotoTarget = (long)pc + gotoOffset;
                    branchTargets.Add(((uint)pc, gotoTarget, mnemonic));
                    operands = $"offset={gotoOffset}, target=0x{gotoTarget:x}"; break;
                case 0x29:
                    width = 2; mnemonic = "goto/16";
                    int goto16Offset = (short)Need(words, pc, 1);
                    long goto16Target = (long)pc + goto16Offset;
                    branchTargets.Add(((uint)pc, goto16Target, mnemonic));
                    operands = $"offset={goto16Offset}, target=0x{goto16Target:x}"; break;
                case 0x2a:
                    width = 3; mnemonic = "goto/32";
                    int goto32Offset = ReadInt32(words, pc + 1);
                    long goto32Target = (long)pc + goto32Offset;
                    branchTargets.Add(((uint)pc, goto32Target, mnemonic));
                    operands = $"offset={goto32Offset}, target=0x{goto32Target:x}"; break;
                case >= 0x2d and <= 0x31:
                {
                    width = 2;
                    string[] names = ["cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"];
                    mnemonic = names[op - 0x2d];
                    ushort regs = Need(words, pc, 1);
                    operands = $"v{a}, v{regs & 0xff}, v{regs >> 8}";
                    break;
                }
                case 0x26: case 0x2b: case 0x2c:
                {
                    width = 3;
                    mnemonic = op == 0x26 ? "fill-array-data" : op == 0x2b ? "packed-switch" : "sparse-switch";
                    int relativeOffset = ReadInt32(words, pc + 1);
                    long targetAddress = (long)pc + relativeOffset;
                    ushort expectedPayload = op == 0x26 ? (ushort)0x0300 : op == 0x2b ? (ushort)0x0100 : (ushort)0x0200;
                    if (targetAddress < 0 || targetAddress >= words.Length || (targetAddress & 1) != 0 ||
                        words[(int)targetAddress] != expectedPayload)
                    {
                        complete = false;
                        note = $"Invalid {mnemonic} payload target {targetAddress} from code-unit address 0x{pc:x}";
                        return result;
                    }
                    operands = $"v{a}, payload@0x{targetAddress:x} (offset={relativeOffset})";
                    if (op is 0x2b or 0x2c)
                        pendingSwitches.Add((pc, checked((int)targetAddress), op == 0x2b));
                    break;
                }
                case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37:
                    width = 2; mnemonic = new[] { "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le" }[op - 0x32];
                    int ifOffset = (short)Need(words, pc, 1);
                    long ifTarget = (long)pc + ifOffset;
                    branchTargets.Add(((uint)pc, ifTarget, mnemonic));
                    operands = $"v{c}, v{b}, offset={ifOffset}, target=0x{ifTarget:x}"; break;
                case 0x38: case 0x39: case 0x3a: case 0x3b: case 0x3c: case 0x3d:
                    width = 2; mnemonic = new[] { "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez" }[op - 0x38];
                    int ifZeroOffset = (short)Need(words, pc, 1);
                    long ifZeroTarget = (long)pc + ifZeroOffset;
                    branchTargets.Add(((uint)pc, ifZeroTarget, mnemonic));
                    operands = $"v{a}, offset={ifZeroOffset}, target=0x{ifZeroTarget:x}"; break;
                case >= 0x6e and <= 0x72:
                    width = 3; mnemonic = new[] { "invoke-virtual", "invoke-super", "invoke-direct", "invoke-static", "invoke-interface" }[op - 0x6e];
                    operands = $"method@{Need(words, pc, 1)}, regs=0x{Need(words, pc, 2):x4}"; break;
                case >= 0x74 and <= 0x78:
                    width = 3; mnemonic = new[] { "invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range", "invoke-interface/range" }[op - 0x74];
                    operands = $"method@{Need(words, pc, 1)}, range=0x{Need(words, pc, 2):x4}"; break;
                case >= 0x7b and <= 0x8f:
                {
                    width = 1;
                    string[] names =
                    [
                        "neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double",
                        "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float",
                        "long-to-double", "float-to-int", "float-to-long", "float-to-double",
                        "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short"
                    ];
                    mnemonic = names[op - 0x7b];
                    operands = $"v{c}, v{b}";
                    break;
                }
                case >= 0x90 and <= 0xaf:
                {
                    width = 2;
                    string[] names =
                    [
                        "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int",
                        "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
                        "add-float", "sub-float", "mul-float", "div-float", "rem-float",
                        "add-double", "sub-double", "mul-double", "div-double", "rem-double"
                    ];
                    mnemonic = names[op - 0x90];
                    ushort regs = Need(words, pc, 1);
                    operands = $"v{a}, v{regs & 0xff}, v{regs >> 8}";
                    break;
                }
                case >= 0xb0 and <= 0xcf:
                {
                    width = 1;
                    string[] names =
                    [
                        "add-int/2addr", "sub-int/2addr", "mul-int/2addr", "div-int/2addr", "rem-int/2addr", "and-int/2addr", "or-int/2addr", "xor-int/2addr", "shl-int/2addr", "shr-int/2addr", "ushr-int/2addr",
                        "add-long/2addr", "sub-long/2addr", "mul-long/2addr", "div-long/2addr", "rem-long/2addr", "and-long/2addr", "or-long/2addr", "xor-long/2addr", "shl-long/2addr", "shr-long/2addr", "ushr-long/2addr",
                        "add-float/2addr", "sub-float/2addr", "mul-float/2addr", "div-float/2addr", "rem-float/2addr",
                        "add-double/2addr", "sub-double/2addr", "mul-double/2addr", "div-double/2addr", "rem-double/2addr"
                    ];
                    mnemonic = names[op - 0xb0];
                    operands = $"v{c}, v{b}";
                    break;
                }
                case >= 0xd0 and <= 0xd7:
                {
                    width = 2;
                    string[] names = ["add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16",
                        "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16"];
                    mnemonic = names[op - 0xd0];
                    ushort literalWord = Need(words, pc, 1);
                    operands = $"v{c}, v{b}, {(short)literalWord}";
                    break;
                }
                case >= 0xd8 and <= 0xe2:
                {
                    width = 2;
                    string[] names = ["add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8",
                        "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8",
                        "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8"];
                    mnemonic = names[op - 0xd8];
                    ushort literalWord = Need(words, pc, 1);
                    operands = $"v{a}, v{literalWord & 0xff}, {(sbyte)(literalWord >> 8)}";
                    break;
                }
                default:
                    complete = false;
                    note = $"Stopped at unsupported opcode 0x{op:x2} at code-unit address 0x{pc:x}";
                    return result;
            }
            if (pc > words.Length - width)
            {
                complete = false;
                note = $"Truncated {mnemonic} instruction at code-unit address 0x{pc:x}";
                return result;
            }
            result.Add(new((uint)pc, op, mnemonic, operands, width));
            pc += width;
        }
        if (complete)
        {
            var instructionStarts = result
                .Where(item => item.Mnemonic is not ("packed-switch-payload" or "sparse-switch-payload" or "fill-array-data-payload"))
                .Select(item => (long)item.Address)
                .ToHashSet();
            foreach (var branch in branchTargets)
            {
                if (branch.Target < 0 || branch.Target >= words.Length || !instructionStarts.Contains(branch.Target))
                {
                    complete = false;
                    note = $"Invalid {branch.Mnemonic} target 0x{branch.Target:x} from code-unit address 0x{branch.Source:x}; target must be an instruction boundary";
                    return result;
                }
            }

            foreach (var pending in pendingSwitches)
            {
                int size = words[pending.Payload + 1];
                int keysStart = pending.Payload + 2;
                int targetsStart = pending.Packed ? pending.Payload + 4 : pending.Payload + 2 + size * 2;
                int firstKey = pending.Packed ? ReadInt32(words, pending.Payload + 2) : 0;
                var mappings = new List<string>(size);
                for (int i = 0; i < size; i++)
                {
                    int key = pending.Packed ? checked(firstKey + i) : ReadInt32(words, keysStart + i * 2);
                    if (!pending.Packed && i > 0)
                    {
                        int previousKey = ReadInt32(words, keysStart + (i - 1) * 2);
                        if (key <= previousKey)
                        {
                            complete = false;
                            note = $"Sparse-switch keys must be strictly increasing; found {previousKey} followed by {key} at payload 0x{pending.Payload:x}";
                            return result;
                        }
                    }
                    int relativeTarget = ReadInt32(words, targetsStart + i * 2);
                    long absoluteTarget = (long)pending.Source + relativeTarget;
                    if (absoluteTarget < 0 || absoluteTarget >= words.Length || !instructionStarts.Contains(absoluteTarget))
                    {
                        complete = false;
                        note = $"Invalid {(pending.Packed ? "packed" : "sparse")}-switch case target 0x{absoluteTarget:x} for key {key} from code-unit address 0x{pending.Source:x}; target must be an instruction boundary";
                        return result;
                    }
                    mappings.Add($"{key}->0x{absoluteTarget:x}");
                }
                int payloadIndex = result.FindIndex(item => item.Address == pending.Payload);
                if (payloadIndex >= 0)
                {
                    var payload = result[payloadIndex];
                    result[payloadIndex] = payload with { Operands = payload.Operands + $", resolved_targets=[{string.Join(", ", mappings)}]" };
                }
            }
        }
        return result;
    }


    private static bool TryDecodePayload(ushort[] words, int pc, out DexInstructionInfo? instruction, out string? error)
    {
        instruction = null;
        error = null;
        ushort ident = words[pc];
        if (ident is not (0x0100 or 0x0200 or 0x0300)) return false;

        ulong width;
        string mnemonic;
        string operands;
        if (ident == 0x0100)
        {
            if (pc > words.Length - 4) { error = $"Truncated packed-switch payload at code-unit address 0x{pc:x}"; return true; }
            int size = words[pc + 1];
            width = 4UL + (ulong)size * 2UL;
            if (width > (ulong)(words.Length - pc)) { error = $"Packed-switch payload exceeds instruction array at 0x{pc:x}"; return true; }
            int firstKey = ReadInt32(words, pc + 2);
            var targets = new List<string>(size);
            for (int i = 0; i < size; i++) targets.Add(ReadInt32(words, pc + 4 + i * 2).ToString());
            mnemonic = "packed-switch-payload";
            operands = $"size={size}, first_key={firstKey}, targets=[{string.Join(", ", targets)}]";
        }
        else if (ident == 0x0200)
        {
            if (pc > words.Length - 2) { error = $"Truncated sparse-switch payload at code-unit address 0x{pc:x}"; return true; }
            int size = words[pc + 1];
            width = 2UL + (ulong)size * 4UL;
            if (width > (ulong)(words.Length - pc)) { error = $"Sparse-switch payload exceeds instruction array at 0x{pc:x}"; return true; }
            var keys = new List<string>(size);
            var targets = new List<string>(size);
            int targetStart = pc + 2 + size * 2;
            for (int i = 0; i < size; i++) keys.Add(ReadInt32(words, pc + 2 + i * 2).ToString());
            for (int i = 0; i < size; i++) targets.Add(ReadInt32(words, targetStart + i * 2).ToString());
            mnemonic = "sparse-switch-payload";
            operands = $"size={size}, keys=[{string.Join(", ", keys)}], targets=[{string.Join(", ", targets)}]";
        }
        else
        {
            if (pc > words.Length - 4) { error = $"Truncated fill-array-data payload at code-unit address 0x{pc:x}"; return true; }
            int elementWidth = words[pc + 1];
            uint size = (uint)words[pc + 2] | ((uint)words[pc + 3] << 16);
            if (elementWidth is not (1 or 2 or 4 or 8))
            {
                error = $"Invalid fill-array-data element width {elementWidth} at 0x{pc:x}";
                return true;
            }
            ulong byteCount = (ulong)elementWidth * size;
            width = 4UL + (byteCount + 1UL) / 2UL;
            if (width > (ulong)(words.Length - pc))
            {
                error = $"Fill-array-data payload exceeds instruction array at 0x{pc:x}";
                return true;
            }
            mnemonic = "fill-array-data-payload";
            operands = $"element_width={elementWidth}, size={size} elements ({byteCount} bytes)";
        }
        instruction = new((uint)pc, ident, mnemonic, operands, checked((int)width));
        return true;
    }

    private static int ReadInt32(ushort[] words, int index) =>
        unchecked((int)((uint)words[index] | ((uint)words[index + 1] << 16)));

    private static uint ReadUleb128(ReadOnlySpan<byte> data, ref int offset)
    {
        uint value = 0;
        for (int i = 0; i < 5; i++)
        {
            if (offset >= data.Length) throw new InvalidDataException("truncated ULEB128 in code_item");
            byte next = data[offset++];
            if (i == 4 && (next & 0xf0) != 0) throw new InvalidDataException("ULEB128 overflow in code_item");
            value |= (uint)(next & 0x7f) << (i * 7);
            if ((next & 0x80) == 0) return value;
        }
        throw new InvalidDataException("invalid ULEB128 in code_item");
    }

    private static int ReadSleb128(ReadOnlySpan<byte> data, ref int offset)
    {
        int value = 0, shift = 0;
        byte next;
        do
        {
            if (offset >= data.Length || shift >= 35)
                throw new InvalidDataException("invalid SLEB128 in code_item");
            next = data[offset++];
            value |= (next & 0x7f) << shift;
            shift += 7;
        } while ((next & 0x80) != 0);
        if (shift < 32 && (next & 0x40) != 0) value |= -1 << shift;
        return value;
    }

    private static ushort Need(ushort[] words, int pc, int index)
    {
        if (pc + index >= words.Length) throw new InvalidDataException("truncated instruction operand");
        return words[pc + index];
    }

    private static ushort U16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
}
