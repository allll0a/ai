using System.Buffers.Binary;
using System.Text;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class AndroidResourceTableInspectorTests
{
    [Fact]
    public void ReadsAnEmptyButValidResourceTableHeader()
    {
        byte[] bytes = new byte[12];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 0);
        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        Assert.Empty(report.Packages);
        Assert.Empty(report.GlobalStrings);
    }

    [Fact]
    public void ReadsGlobalUtf8StringPool()
    {
        byte[] bytes = new byte[48];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), 48);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1);
        int p = 12;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(p, 2), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(p + 2, 2), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 4, 4), 36);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 8, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 16, 4), 0x100);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 20, 4), 32);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(p + 28, 4), 0);
        bytes[p + 32] = 1; bytes[p + 33] = 1; bytes[p + 34] = (byte)'A'; bytes[p + 35] = 0;
        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        Assert.Equal(new[] { "A" }, report.GlobalStrings);
    }

    [Fact]
    public void DecodesSimpleIntegerResourceValueFromPackageTypeChunk()
    {
        byte[] bytes = new byte[12 + 284 + 44];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), (uint)bytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1);
        int package = 12;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package, 2), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package + 2, 2), 284);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 4, 4), 328);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 8, 4), 0x7f);
        int type = package + 284;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type, 2), 0x0201);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 2, 2), 24);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 4, 4), 44);
        bytes[type + 8] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 12, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 16, 4), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 24, 4), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 28, 2), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 32, 4), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 36, 2), 8);
        bytes[type + 39] = 0x10;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 40, 4), 42);

        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        var value = Assert.Single(Assert.Single(report.Packages).Values);
        Assert.Equal(0x7f010000u, value.ResourceId);
        Assert.Equal("42", value.Value);
    }

    [Fact]
    public void DecodesComplexResourceMapEntries()
    {
        byte[] bytes = new byte[12 + 284 + 56];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), (uint)bytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1);
        int package = 12;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package, 2), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package + 2, 2), 284);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 4, 4), 340);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 8, 4), 0x7f);
        int type = package + 284;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type, 2), 0x0201);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 2, 2), 24);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 4, 4), 56);
        bytes[type + 8] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 12, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 16, 4), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 24, 4), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 28, 2), 16);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 30, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 32, 4), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 36, 4), 0x7f010000);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 40, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 44, 4), 0x01010000);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 48, 2), 8);
        bytes[type + 51] = 0x10;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 52, 4), 42);

        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        var resource = Assert.Single(Assert.Single(report.Packages).Values);
        Assert.True(resource.IsComplex);
        Assert.Equal((uint?)0x7f010000u, resource.ParentResourceId);
        Assert.Equal("1 map item(s)", resource.Value);
        var map = Assert.Single(resource.MapItems!);
        Assert.Equal(0x01010000u, map.NameResourceId);
        Assert.Equal("42", map.Value);
    }

    [Fact]
    public void RetainsResourceConfigurationQualifiers()
    {
        byte[] bytes = new byte[12 + 284 + 96];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), (uint)bytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8, 4), 1);
        int package = 12;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package, 2), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(package + 2, 2), 284);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 4, 4), 380);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(package + 8, 4), 0x7f);
        int type = package + 284;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type, 2), 0x0201);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 2, 2), 76);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 4, 4), 96);
        bytes[type + 8] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 12, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 16, 4), 80);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 20, 4), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 24, 2), 310);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 26, 2), 260);
        bytes[type + 28] = (byte)'e'; bytes[type + 29] = (byte)'n';
        bytes[type + 30] = (byte)'U'; bytes[type + 31] = (byte)'S';
        bytes[type + 32] = 2;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 34, 2), 240);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 44, 2), 35);
        bytes[type + 48] = 0xa2; // normal, long, RTL
        bytes[type + 49] = 0x22; // car, night
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 50, 2), 600);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 52, 2), 720);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 54, 2), 1280);
        bytes[type + 56] = (byte)'L'; bytes[type + 57] = (byte)'a';
        bytes[type + 58] = (byte)'t'; bytes[type + 59] = (byte)'n';
        bytes[type + 60] = (byte)'P'; bytes[type + 61] = (byte)'O';
        bytes[type + 62] = (byte)'S'; bytes[type + 63] = (byte)'I';
        bytes[type + 64] = (byte)'X';
        bytes[type + 68] = 2; // round
        bytes[type + 69] = 0x0a; // wide color gamut and high dynamic range
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(type + 80, 2), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 84, 4), 0); // key index
        bytes[type + 88] = 8; // Res_value size
        bytes[type + 90] = 0x10; // integer data type
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(type + 92, 4), 7);

        var report = AndroidResourceTableInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        var value = Assert.Single(Assert.Single(report.Packages).Values);
        Assert.Contains("mcc=310", value.Configuration);
        Assert.Contains("mnc=260", value.Configuration);
        Assert.Contains("en-rUS", value.Configuration);
        Assert.Contains("land", value.Configuration);
        Assert.Contains("density=240dpi", value.Configuration);
        Assert.Contains("sdk=35", value.Configuration);
        Assert.Contains("normal", value.Configuration);
        Assert.Contains("ldrtl", value.Configuration);
        Assert.Contains("long", value.Configuration);
        Assert.Contains("car", value.Configuration);
        Assert.Contains("night", value.Configuration);
        Assert.Contains("sw600dp", value.Configuration);
        Assert.Contains("w720dp", value.Configuration);
        Assert.Contains("h1280dp", value.Configuration);
        Assert.Contains("script=Latn", value.Configuration);
        Assert.Contains("variant=POSIX", value.Configuration);
        Assert.Contains("round", value.Configuration);
        Assert.Contains("widecg", value.Configuration);
        Assert.Contains("highdr", value.Configuration);
    }
    [Fact]
    public void RejectsNonResourceAndTruncatedTables()
    {
        Assert.NotNull(AndroidResourceTableInspector.Inspect(new byte[] { 1, 0, 8, 0, 8, 0, 0, 0 }).Warning);
        byte[] truncated = new byte[12];
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(0, 2), 0x0002);
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(2, 2), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(truncated.AsSpan(4, 4), 64);
        Assert.NotNull(AndroidResourceTableInspector.Inspect(truncated).Warning);
    }
}