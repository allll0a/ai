using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public sealed class DexDebugInfoInspectorTests
{
    [Fact]
    public void ParsesParametersAndDebugStateMachine()
    {
        byte[] bytes = [0, 0, 0, 0, 0, 0, 0, 0, 10, 1, 1, 3, 1, 1, 1, 2, 0x7f, 0x0a, 0];
        var report = DexDebugInfoInspector.Inspect(bytes, 8, ["arg", "local"], ["I"], 8, 2);
        Assert.True(report.Complete);
        Assert.Null(report.Warning);
        Assert.Equal("arg", report.ParameterNames[0]);
        Assert.Contains(report.Events, e => e.Description.StartsWith("start-local v1"));
        Assert.Contains(report.Events, e => e.Description == "advance-line");
    }

    [Fact]
    public void RejectsOutOfRangeParameterNameIndex()
    {
        byte[] bytes = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0];
        var report = DexDebugInfoInspector.Inspect(bytes, 8, ["only"], [], 1, 1);
        Assert.Contains("parameter name index", report.Warning);
    }

    [Fact]
    public void RejectsLocalRegisterOutsideRegisterFile()
    {
        byte[] bytes = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 3, 1, 0, 0, 0];
        var report = DexDebugInfoInspector.Inspect(bytes, 8, ["local"], ["I"], 1, 1);
        Assert.Contains("register is outside", report.Warning);
    }

    [Fact]
    public void RequiresEndSequence()
    {
        byte[] bytes = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        var report = DexDebugInfoInspector.Inspect(bytes, 8, [], [], 1, 1);
        Assert.Contains("no END_SEQUENCE", report.Warning);
    }
}
