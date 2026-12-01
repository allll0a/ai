using Microsoft.Win32;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Windows;

namespace REA.Independent.Windows;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
    }

    private void ChooseApk_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog
        {
            Title = "Select Android APK",
            Filter = "Android packages (*.apk)|*.apk|All files (*.*)|*.*",
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) != true) return;

        SelectedFileText.Text = picker.FileName;
        try
        {
            ReportText.Text = Analyze(picker.FileName);
        }
        catch (Exception ex)
        {
            ReportText.Text = "Analysis failed: " + ex.Message;
        }
    }

    private static string Analyze(string path)
    {
        var info = new FileInfo(path);
        var dex = new List<string>();
        var native = new List<(string Path, string Details)>();
        var abis = new SortedSet<string>(StringComparer.Ordinal);
        var resourceCount = 0;
        using (var archive = ZipFile.OpenRead(path))
        {
            foreach (var entry in archive.Entries)
            {
                var name = entry.FullName;
                if (IsDex(name)) dex.Add(name);
                else if (name.StartsWith("lib/", StringComparison.Ordinal) &&
                         name.EndsWith(".so", StringComparison.OrdinalIgnoreCase))
                {
                    var parts = name.Split('/');
                    if (parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[1]))
                        abis.Add(parts[1]);
                    native.Add((name, ReadElfDetails(entry)));
                }
                else if (name.StartsWith("res/", StringComparison.Ordinal)) resourceCount++;
            }
        }

        string hash;
        using (var stream = File.OpenRead(path))
            hash = Convert.ToHexString(SHA256.HashData(stream));

        var output = new StringBuilder();
        output.AppendLine("REA INDEPENDENT — APK REPORT");
        output.AppendLine(new string('=', 72));
        output.AppendLine($"File:             {info.Name}");
        output.AppendLine($"Size:             {FormatBytes(info.Length)}");
        output.AppendLine($"SHA-256:          {hash}");
        output.AppendLine();
        output.AppendLine($"DEX files ({dex.Count}):");
        foreach (var item in dex.OrderBy(x => x, StringComparer.Ordinal)) output.AppendLine("  • " + item);
        if (dex.Count == 0) output.AppendLine("  (none found)");
        output.AppendLine();
        output.AppendLine($"Native ABIs ({abis.Count}): {string.Join(", ", abis)}");
        output.AppendLine($"Native libraries ({native.Count}):");
        foreach (var item in native.OrderBy(x => x.Path, StringComparer.Ordinal))
        {
            output.AppendLine($"  • {item.Path}");
            foreach (var line in item.Details.Split(Environment.NewLine))
                output.AppendLine("      " + line);
        }
        if (native.Count == 0) output.AppendLine("  (none found)");
        output.AppendLine();
        output.AppendLine($"Resource entries: {resourceCount}");
        output.AppendLine();
        output.AppendLine("Limitations: Android binary manifest/resource decoding, DEX decompilation,");
        output.AppendLine("Full Android manifest/resource decoding, DEX decompilation and APK signature verification are not implemented yet.");
        return output.ToString();
    }

    private static bool IsDex(string name)
    {
        if (name == "classes.dex") return true;
        if (!name.StartsWith("classes", StringComparison.Ordinal) ||
            !name.EndsWith(".dex", StringComparison.Ordinal)) return false;
        var digits = name.AsSpan(7, name.Length - 11);
        return digits.Length > 0 && digits[0] is >= '2' and <= '9' &&
               digits.ToString().All(char.IsAsciiDigit);
    }

    private static string ReadElfDetails(ZipArchiveEntry entry)
    {
        const long maximumInspectionSize = 128L * 1024 * 1024;
        if (entry.Length > maximumInspectionSize)
            return "Skipped: library exceeds 128 MiB inspection limit";
        using var input = entry.Open();
        using var buffer = new MemoryStream();
        input.CopyTo(buffer);
        var report = ElfFileInspector.Inspect(buffer.ToArray());
        var lines = new List<string>
        {
            $"{report.Header.FileType} {report.Header.Architecture} ({report.Header.ByteOrder})",
            $"Sections: {report.Sections.Count}; symbols: {report.Symbols.Count}"
        };
        if (report.Warning is not null) lines.Add("Warning: " + report.Warning);
        foreach (var section in report.Sections.Take(24))
            lines.Add($"[{section.Type}] {section.Name} — {FormatBytes((long)Math.Min(section.Size, (ulong)long.MaxValue))}");
        if (report.Sections.Count > 24) lines.Add($"… {report.Sections.Count - 24} more sections");
        foreach (var symbol in report.Symbols.Take(30))
            lines.Add($"{symbol.Table}: {symbol.Name}");
        if (report.Symbols.Count > 30) lines.Add($"… {report.Symbols.Count - 30} more symbols (display limit)");
        return string.Join(Environment.NewLine, lines);
    }

    private static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB"];
        double size = bytes;
        var unit = 0;
        while (size >= 1024 && unit < units.Length - 1) { size /= 1024; unit++; }
        return $"{size:0.##} {units[unit]}";
    }
}
