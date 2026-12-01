using System.Buffers.Binary;
using System.Text;
using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class AndroidBinaryXmlInspectorTests
{
    [Fact]
    public void RejectsPlainTextAndTruncatedDocuments()
    {
        Assert.NotNull(AndroidBinaryXmlInspector.Inspect(Encoding.UTF8.GetBytes("<manifest/>")).Warning);
        Assert.NotNull(AndroidBinaryXmlInspector.Inspect(new byte[] { 3, 0, 8, 0, 20, 0, 0, 0 }).Warning);
    }

    [Fact]
    public void ReadsManifestPackageFromCompiledXml()
    {
        var bytes = BuildManifest();
        var report = AndroidBinaryXmlInspector.Inspect(bytes);
        Assert.Null(report.Warning);
        Assert.Equal("dev.example.app", report.PackageName);
        Assert.Equal("2.4", report.VersionName);
        Assert.Contains(report.Elements, e => e.Name == "manifest");
    }

    private static byte[] BuildManifest()
    {
        string[] values = ["manifest", "package", "dev.example.app", "versionName", "2.4"];
        using var pool = new MemoryStream();
        using (var writer = new BinaryWriter(pool, Encoding.UTF8, true))
        {
            writer.Write((ushort)0x0001); writer.Write((ushort)28);
            int sizePos = (int)pool.Position; writer.Write(0u);
            writer.Write((uint)values.Length); writer.Write(0u); writer.Write(0x100u);
            int stringsStartPos = (int)pool.Position; writer.Write(0u);
            writer.Write(0u);
            int offsetsStart = (int)pool.Position;
            for (int i = 0; i < values.Length; i++) writer.Write(0u);
            int stringsStart = (int)pool.Position;
            for (int i = 0; i < values.Length; i++)
            {
                long save = pool.Position;
                pool.Position = offsetsStart + i * 4;
                writer.Write((uint)(save - stringsStart));
                pool.Position = save;
                byte[] utf8 = Encoding.UTF8.GetBytes(values[i]);
                writer.Write((byte)values[i].Length); writer.Write((byte)utf8.Length);
                writer.Write(utf8); writer.Write((byte)0);
            }
            while (pool.Position % 4 != 0) writer.Write((byte)0);
            long end = pool.Position;
            pool.Position = stringsStartPos; writer.Write((uint)stringsStart);
            pool.Position = sizePos; writer.Write((uint)end);
            pool.Position = end;
        }

        using var output = new MemoryStream();
        using (var writer = new BinaryWriter(output, Encoding.UTF8, true))
        {
            writer.Write((ushort)0x0003); writer.Write((ushort)8); writer.Write(0u);
            writer.Write(pool.ToArray());
            writer.Write((ushort)0x0102); writer.Write((ushort)16); writer.Write(76u);
            writer.Write(1u); writer.Write(0xffffffffu);
            writer.Write(0u); writer.Write(0u);
            writer.Write((ushort)20); writer.Write((ushort)20); writer.Write((ushort)2);
            writer.Write((ushort)0); writer.Write(0u);
            WriteAttribute(writer, 1, 2);
            WriteAttribute(writer, 3, 4);
            writer.Write((ushort)0x0103); writer.Write((ushort)16); writer.Write(24u);
            writer.Write(2u); writer.Write(0xffffffffu);
            writer.Write(0u); writer.Write(0u);
            long end = output.Position;
            output.Position = 4; writer.Write((uint)end);
        }
        return output.ToArray();
    }

    private static void WriteAttribute(BinaryWriter writer, uint name, uint value)
    {
        writer.Write(0xffffffffu); writer.Write(name); writer.Write(value);
        writer.Write((ushort)8); writer.Write((byte)0); writer.Write((byte)0x03); writer.Write(value);
    }
}
