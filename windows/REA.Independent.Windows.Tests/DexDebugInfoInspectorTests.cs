using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public sealed class DexDebugInfoInspectorTests
{
    private static byte[] CreateDex(params byte[] debugInfo)
    {
        byte[] image = new byte[0x70 + debugInfo.Length];
        debugInfo.CopyTo(image, 0x70);
        return image;
    }

    [Fact]
    public void ParsesParametersAndDebugStateMachine()
    {
        byte[] bytes = CreateDex(0, 0, 0, 0, 0, 0, 0, 0, 10, 1, 1, 3, 1, 1, 1, 2, 0x7f, 0x0a, 0);
        var report = DexDebugInfoInspector.Inspect(bytes, 0x70, ["arg", "local"], ["I"], 8, 2);
        Assert.True(report.Complete);
        Assert.Null(report.Warning);
        Assert.Equal("arg", report.ParameterNames[0]);
        Assert.Contains(report.Events, e => e.Description.StartsWith("start-local v1"));
        Assert.Contains(report.Events, e => e.Description == "advance-line");
    }

    [Fact]
    public void RejectsOutOfRangeParameterNameIndex()
    {
        byte[] bytes = CreateDex(1, 2, 0);
        var report = DexDebugInfoInspector.Inspect(bytes, 0x70, ["only"], [], 1, 1);
        Assert.Contains("parameter name index", report.Warning);
    }

    [Fact]
    public void RejectsLocalRegisterOutsideRegisterFile()
    {
        byte[] bytes = CreateDex(1, 0, 3, 1, 0, 0, 0);
        var report = DexDebugInfoInspector.Inspect(bytes, 0x70, ["local"], ["I"], 1, 1);
        Assert.Contains("register is outside", report.Warning);
    }

    [Fact]
    public void RequiresEndSequence()
    {
        byte[] bytes = CreateDex(1, 0, 1);
        var report = DexDebugInfoInspector.Inspect(bytes, 0x70, [], [], 1, 1);
        Assert.Contains("no END_SEQUENCE", report.Warning);
    }
}
