using System.Buffers.Binary;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public sealed class DexCodeItemInspectorTests
{
    [Fact]
    public void ReadsCodeItemAndDecodesConst4AndReturn()
    {
        var bytes = CreateCodeItem(0x3012, 0x000f);

        var report = DexCodeItemInspector.Inspect(bytes, 112);

        Assert.Null(report.Warning);
        Assert.Equal((ushort)2, report.RegistersSize);
        Assert.Equal((uint)2, report.InstructionCount);
        Assert.True(report.DisassemblyComplete);
        Assert.Collection(report.Instructions,
            instruction =>
            {
                Assert.Equal("const/4", instruction.Mnemonic);
                Assert.Equal("v3, 0", instruction.Operands);
            },
            instruction =>
            {
                Assert.Equal("return", instruction.Mnemonic);
                Assert.Equal("v0", instruction.Operands);
            });
    }

    [Fact]
    public void StopsSafelyAtUnsupportedOpcode()
    {
        var bytes = CreateCodeItem(0x002e, 0x000f);

        var report = DexCodeItemInspector.Inspect(bytes, 112);

        Assert.Null(report.Warning);
        Assert.False(report.DisassemblyComplete);
        Assert.Empty(report.Instructions);
        Assert.Contains("unsupported opcode", report.Note);
    }

    [Fact]
    public void RejectsInstructionArrayOutsideFile()
    {
        var bytes = CreateCodeItem(0x000e);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), 100);

        var report = DexCodeItemInspector.Inspect(bytes, 112);

        Assert.Contains("instruction array exceeds", report.Warning);
    }

    private static byte[] CreateCodeItem(params ushort[] instructions)
    {
        var bytes = new byte[checked(128 + instructions.Length * 2)];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(112), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(114), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(116), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(118), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(120), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), (uint)instructions.Length);
        for (int i = 0; i < instructions.Length; i++)
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(128 + i * 2), instructions[i]);
        return bytes;
    }
}
