using System.Buffers.Binary;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public sealed class DexCodeItemInspectorTests
{
    [Fact]
    public void ReadsCodeItemAndDecodesConst4AndReturn()
    {
        var bytes = CreateCodeItem(0x0312, 0x000f);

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
        var bytes = CreateCodeItem(0x003e, 0x000f);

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

    [Fact]
    public void RejectsTryRangeOutsideInstructionArray()
    {
        var bytes = new byte[141];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(118), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(124), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(128), 0x000e);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(132), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(136), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(138), 1);
        bytes[140] = 0;

        var report = DexCodeItemInspector.Inspect(bytes, 112);

        Assert.Contains("try_item instruction range exceeds", report.Warning);
    }

    [Fact]
    public void DecodesConstStringJumboAndTypeOperations()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x011b, 0x5678, 0x1234, 0x1221, 0x003f), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Equal("const-string/jumbo", report.Instructions[0].Mnemonic);
        Assert.Contains("string@305419896", report.Instructions[0].Operands);
        Assert.Equal("array-length", report.Instructions[1].Mnemonic);
        Assert.Equal("v2, v1", report.Instructions[1].Operands);
    }

    [Fact]
    public void DecodesUnaryConversionAndComparisonInstructions()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x217b, 0x032d, 0x0504, 0x2181), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("neg-int", report.Instructions[0].Mnemonic);
        Assert.Equal("v1, v2", report.Instructions[0].Operands);
        Assert.Equal("cmpl-float", report.Instructions[1].Mnemonic);
        Assert.Equal("v3, v4, v5", report.Instructions[1].Operands);
        Assert.Equal("int-to-long", report.Instructions[2].Mnemonic);
        Assert.Equal("v1, v2", report.Instructions[2].Operands);
    }

    [Fact]
    public void DecodesArithmeticThreeRegisterAndTwoAddressInstructions()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x0390, 0x0504, 0x21b0, 0x00c1), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("add-int", report.Instructions[0].Mnemonic);
        Assert.Equal("v3, v4, v5", report.Instructions[0].Operands);
        Assert.Equal("add-int/2addr", report.Instructions[1].Mnemonic);
        Assert.Equal("v1, v2", report.Instructions[1].Operands);
    }

    [Fact]
    public void DecodesArithmeticLiteralInstructionsWithSignedValues()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0xa2d0, 0xfff9, 0x03d8, 0xfefe), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("add-int/lit16", report.Instructions[0].Mnemonic);
        Assert.Equal("v2, v10, -7", report.Instructions[0].Operands);
        Assert.Equal("add-int/lit8", report.Instructions[1].Mnemonic);
        Assert.Equal("v3, v254, -2", report.Instructions[1].Operands);
    }

    [Fact]
    public void DecodesArrayAndFieldAccessInstructions()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x0044, 0x0302, 0x1252, 0x0007, 0x0060, 0x0009), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("aget", report.Instructions[0].Mnemonic);
        Assert.Equal("v0, v2, v3", report.Instructions[0].Operands);
        Assert.Equal("iget", report.Instructions[1].Mnemonic);
        Assert.Equal("v2, v1, field@7", report.Instructions[1].Operands);
        Assert.Equal("sget", report.Instructions[2].Mnemonic);
        Assert.Equal("v0, field@9", report.Instructions[2].Operands);
    }

    [Fact]
    public void ResolvesGotoTargetToInstructionBoundary()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0128, 0x000e), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("goto", report.Instructions[0].Mnemonic);
        Assert.Contains("target=0x1", report.Instructions[0].Operands);
    }

    [Fact]
    public void RejectsGotoTargetOutsideInstructionArray()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0328, 0x000e), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Contains("Invalid goto target", report.Note);
    }

    [Fact]
    public void RejectsBranchTargetInsideInstructionOperand()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0029, 1, 0x000e), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Contains("instruction boundary", report.Note);
    }

    [Fact]
    public void DecodesConditionalBranchAndUsesCorrectRegisterOrder()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x2132, 2, 0x000e, 0x000e), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("if-eq", report.Instructions[0].Mnemonic);
        Assert.Contains("v1, v2", report.Instructions[0].Operands);
        Assert.Contains("target=0x2", report.Instructions[0].Operands);
    }

    [Fact]
    public void DecodesZeroComparisonBranchMnemonic()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x0138, 2, 0x000e), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("if-eqz", report.Instructions[0].Mnemonic);
        Assert.Contains("v1", report.Instructions[0].Operands);
    }

    [Fact]
    public void RejectsSparseSwitchKeysThatAreNotStrictlyIncreasing()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x002c, 4, 0, 0x0000, 0x0200, 2, 9, 0, 7, 0, 3, 0, 4, 0), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Contains("Sparse-switch keys must be strictly increasing", report.Note);
    }

    [Fact]
    public void DecodesPackedSwitchPayload()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0100, 1, 5, 0, 2, 0), 112);
        Assert.True(report.DisassemblyComplete);
        Assert.Equal("packed-switch-payload", Assert.Single(report.Instructions).Mnemonic);
        Assert.Contains("first_key=5", report.Instructions[0].Operands);
        Assert.Contains("targets=[2]", report.Instructions[0].Operands);
    }

    [Fact]
    public void DecodesSparseSwitchPayload()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0200, 1, 7, 0, 3, 0), 112);
        Assert.True(report.DisassemblyComplete);
        Assert.Equal("sparse-switch-payload", Assert.Single(report.Instructions).Mnemonic);
        Assert.Contains("keys=[7]", report.Instructions[0].Operands);
        Assert.Contains("targets=[3]", report.Instructions[0].Operands);
    }

    [Fact]
    public void DecodesFillArrayDataPayload()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0300, 1, 3, 0, 0x2211, 0x0033), 112);
        Assert.True(report.DisassemblyComplete);
        Assert.Equal("fill-array-data-payload", Assert.Single(report.Instructions).Mnemonic);
        Assert.Contains("element_width=1", report.Instructions[0].Operands);
        Assert.Contains("3 elements (3 bytes)", report.Instructions[0].Operands);
    }

    [Fact]
    public void DecodesPackedSwitchInstructionAndResolvesPayload()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x002b, 4, 0, 0x0000, 0x0100, 1, 5, 0, 3, 0), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("packed-switch", report.Instructions[0].Mnemonic);
        Assert.Contains("payload@0x4", report.Instructions[0].Operands);
        Assert.Equal("packed-switch-payload", report.Instructions[^1].Mnemonic);
        Assert.Contains("resolved_targets=[5->0x3]", report.Instructions[^1].Operands);
    }

    [Fact]
    public void ResolvesSparseSwitchCaseTargets()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x002c, 4, 0, 0x0000, 0x0200, 1, 7, 0, 3, 0), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Contains("resolved_targets=[7->0x3]", report.Instructions[^1].Operands);
    }

    [Fact]
    public void RejectsSwitchCaseTargetInsideInstructionOperand()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x002b, 4, 0, 0x0000, 0x0100, 1, 5, 0, 2, 0), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Contains("Invalid packed-switch case target", report.Note);
        Assert.Contains("instruction boundary", report.Note);
    }

    [Fact]
    public void DecodesFillArrayDataInstructionAndResolvesPayload()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x0026, 4, 0, 0x0000, 0x0300, 1, 1, 0, 0x0011), 112);

        Assert.True(report.DisassemblyComplete);
        Assert.Equal("fill-array-data", report.Instructions[0].Mnemonic);
        Assert.Contains("payload@0x4", report.Instructions[0].Operands);
        Assert.Equal("fill-array-data-payload", report.Instructions[^1].Mnemonic);
    }

    [Fact]
    public void RejectsSwitchInstructionPointingAtWrongPayloadKind()
    {
        var report = DexCodeItemInspector.Inspect(
            CreateCodeItem(0x002c, 4, 0, 0x0000, 0x0100, 0, 0, 0), 112);

        Assert.False(report.DisassemblyComplete);
        Assert.Contains("Invalid sparse-switch payload target", report.Note);
    }

    [Fact]
    public void StopsSafelyAtTruncatedSwitchPayload()
    {
        var report = DexCodeItemInspector.Inspect(CreateCodeItem(0x0100, 2, 5, 0), 112);
        Assert.False(report.DisassemblyComplete);
        Assert.Contains("payload exceeds instruction array", report.Note);
        Assert.Null(report.Warning);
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
