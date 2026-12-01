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
            ReportText.Text = Analyze(picker.FileName, BuildResourceRequest());
        }
        catch (Exception ex)
        {
            ReportText.Text = "Analysis failed: " + ex.Message;
        }
    }

    private ResourceConfigurationRequest BuildResourceRequest()
    {
        static int? Number(string value) =>
            int.TryParse(value, System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var parsed) && parsed > 0
                ? parsed : null;
        var orientation = (OrientationBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString();
        bool? night = NightModeBox.SelectedIndex switch { 0 => false, 1 => true, _ => null };
        return new ResourceConfigurationRequest(
            LocaleBox.Text,
            orientation,
            night,
            Number(SdkBox.Text),
            Number(SmallestWidthBox.Text),
            Number(ScreenWidthBox.Text),
            Number(ScreenHeightBox.Text),
            Number(DensityBox.Text),
            (LayoutDirectionBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString(),
            (ScreenSizeBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString(),
            LongScreenBox.SelectedIndex switch { 0 => false, 1 => true, _ => null },
            UiModeBox.SelectedIndex > 0 ? (UiModeBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString() : null,
            RoundScreenBox.SelectedIndex switch { 0 => null, 1 => true, 2 => false, _ => null },
            WideColorBox.SelectedIndex switch { 0 => null, 1 => true, 2 => false, _ => null },
            HdrBox.SelectedIndex switch { 0 => null, 1 => true, 2 => false, _ => null },
            Number(MccBox.Text),
            Number(MncBox.Text));
    }

    private static string Analyze(string path, ResourceConfigurationRequest resourceRequest)
    {
        var info = new FileInfo(path);
        var dex = new List<(string Path, string Details)>();
        var native = new List<(string Path, string Details)>();
        var abis = new SortedSet<string>(StringComparer.Ordinal);
        var resourceCount = 0;
        AndroidManifestReport? manifestReport = null;
        AndroidResourceTableReport? resourceReport = null;
        using (var archive = ZipFile.OpenRead(path))
        {
            foreach (var entry in archive.Entries)
            {
                var name = entry.FullName;
                if (IsDex(name)) dex.Add((name, ReadDexDetails(entry)));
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
            var resourcesEntry = archive.GetEntry("resources.arsc");
            if (resourcesEntry is not null && resourcesEntry.Length <= 64 * 1024 * 1024)
            {
                using var resourcesStream = resourcesEntry.Open();
                using var resourcesBuffer = new MemoryStream();
                resourcesStream.CopyTo(resourcesBuffer);
                resourceReport = AndroidResourceTableInspector.Inspect(resourcesBuffer.ToArray());
            }
            var manifestEntry = archive.GetEntry("AndroidManifest.xml");
            if (manifestEntry is not null && manifestEntry.Length <= 16 * 1024 * 1024)
            {
                using var manifestStream = manifestEntry.Open();
                using var manifestBuffer = new MemoryStream();
                manifestStream.CopyTo(manifestBuffer);
                manifestReport = AndroidBinaryXmlInspector.Inspect(manifestBuffer.ToArray());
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
        foreach (var item in dex.OrderBy(x => x.Path, StringComparer.Ordinal))
{
    output.AppendLine("  • " + item.Path);
    foreach (var line in item.Details.Split(Environment.NewLine))
        output.AppendLine("      " + line);
}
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
        output.AppendLine("ANDROID RESOURCE TABLE");
        output.AppendLine(new string('-', 72));
        if (resourceReport is null)
            output.AppendLine("resources.arsc is missing or exceeds the 64 MiB inspection limit.");
        else if (resourceReport.Warning is not null)
            output.AppendLine("Resource table warning: " + resourceReport.Warning);
        else
        {
            output.AppendLine($"Chunks: {resourceReport.ChunkCount}");
            output.AppendLine($"Global strings: {resourceReport.GlobalStrings.Count}");
            foreach (var value in resourceReport.GlobalStrings.Take(40))
                output.AppendLine("  " + value);
            if (resourceReport.GlobalStrings.Count > 40)
                output.AppendLine($"  … {resourceReport.GlobalStrings.Count - 40} more strings");
            output.AppendLine($"Packages: {resourceReport.Packages.Count}");
            foreach (var package in resourceReport.Packages)
            {
                output.AppendLine($"  {package.Name} (0x{package.Id:x2})");
                output.AppendLine($"    Types ({package.TypeNames.Count}): {string.Join(", ", package.TypeNames.Take(60))}");
                output.AppendLine($"    Keys ({package.KeyNames.Count}): {string.Join(", ", package.KeyNames.Take(60))}");
                output.AppendLine($"    Resource entries decoded: {package.Values.Count}");
                foreach (var resource in package.Values.Take(100))
                {
                    output.AppendLine($"      0x{resource.ResourceId:x8} {resource.TypeName}/{resource.Name} [{resource.Configuration}] = {resource.Value}");
                    if (resource.IsComplex)
                    {
                        output.AppendLine($"        parent: 0x{resource.ParentResourceId.GetValueOrDefault():x8}");
                        foreach (var mapItem in resource.MapItems ?? [])
                            output.AppendLine($"        map 0x{mapItem.NameResourceId:x8} = {mapItem.Value} (type=0x{mapItem.DataType:x2})");
                    }
                }
                if (package.Values.Count > 100)
                    output.AppendLine($"      … {package.Values.Count - 100} more values");
            }
        }
        output.AppendLine();
        output.AppendLine("RESOURCE CONFIGURATION PREVIEW");
        output.AppendLine(new string('-', 72));
        output.AppendLine($"Profile: locale={resourceRequest.Locale ?? "(unset)"}, orientation={resourceRequest.Orientation ?? "(unset)"}, " +
            $"night={resourceRequest.NightMode?.ToString() ?? "(unset)"}, sdk={resourceRequest.SdkVersion?.ToString() ?? "(unset)"}, " +
            $"sw={resourceRequest.SmallestWidthDp?.ToString() ?? "(unset)"}dp, " +
            $"screen={resourceRequest.ScreenWidthDp?.ToString() ?? "(unset)"}x{resourceRequest.ScreenHeightDp?.ToString() ?? "(unset)"}dp, " +
            $"density={resourceRequest.DensityDpi?.ToString() ?? "160"}dpi, " +
            $"layout={resourceRequest.LayoutDirection ?? "(unset)"}, screenSize={resourceRequest.ScreenSize ?? "(unset)"}, " +
            $"longScreen={resourceRequest.LongScreen?.ToString() ?? "(unset)"}, " +
            $"uiMode={resourceRequest.UiMode ?? "(any)"}, roundScreen={resourceRequest.RoundScreen?.ToString() ?? "(any)"}, " +
            $"wideColor={resourceRequest.WideColorGamut?.ToString() ?? "(any)"}, hdr={resourceRequest.HighDynamicRange?.ToString() ?? "(any)"}, " +
            $"mcc={resourceRequest.MobileCountryCode?.ToString() ?? "(any)"}, mnc={resourceRequest.MobileNetworkCode?.ToString() ?? "(any)"}");
        if (resourceReport is null || resourceReport.Warning is not null)
            output.AppendLine("Preview unavailable because the resource table could not be decoded.");
        else
        {
            var resourceGroups = resourceReport.Packages.SelectMany(p => p.Values)
                .GroupBy(v => v.ResourceId).Where(g => g.Count() > 1)
                .OrderBy(g => g.Key).ToArray();
            output.AppendLine($"Resources with configuration variants: {resourceGroups.Length}");
            foreach (var group in resourceGroups.Take(60))
            {
                var candidates = group.ToArray();
                var selection = ResourceConfigurationSelector.SelectBest(candidates, resourceRequest);
                var first = candidates[0];
                output.AppendLine($"  0x{group.Key:x8} {first.TypeName}/{first.Name} ({candidates.Length} variants)");
                if (selection.Selected is { } selected)
                    output.AppendLine($"    SELECTED [{selected.Configuration}] = {selected.Value}");
                else
                    output.AppendLine("    NO SELECTION: " + selection.Warning);
                output.AppendLine($"    Compatible candidates: {selection.MatchingCandidates.Count}");
                foreach (var candidate in selection.MatchingCandidates.Take(8))
                    output.AppendLine($"      [{candidate.Configuration}] = {candidate.Value}" +
                        (ReferenceEquals(candidate, selection.Selected) ? "  < selected" : ""));
                if (selection.MatchingCandidates.Count > 8)
                    output.AppendLine($"      … {selection.MatchingCandidates.Count - 8} more compatible candidates");
            }
            if (resourceGroups.Length > 60)
                output.AppendLine($"  … {resourceGroups.Length - 60} more resource IDs");
            output.AppendLine("Note: this is a conservative preview for the qualifier dimensions currently implemented, not Android's complete Resources matching/merging engine.");
        }
        output.AppendLine();
        output.AppendLine("ANDROID MANIFEST");
        output.AppendLine(new string('-', 72));
        if (manifestReport is null)
            output.AppendLine("AndroidManifest.xml is missing or exceeds the 16 MiB inspection limit.");
        else if (manifestReport.Warning is not null)
            output.AppendLine("Manifest decode warning: " + manifestReport.Warning);
        else
        {
            output.AppendLine($"Package:      {manifestReport.PackageName ?? "(not declared)"}");
            output.AppendLine($"Version name: {manifestReport.VersionName ?? "(not declared)"}");
            output.AppendLine($"Version code: {manifestReport.VersionCode ?? "(not declared)"}");
            var sdk = manifestReport.Elements.FirstOrDefault(e => e.Name == "uses-sdk");
            if (sdk is not null)
            {
                string? SdkValue(string key) => sdk.Attributes.FirstOrDefault(a => a.Name == key)?.Value;
                output.AppendLine($"Minimum SDK: {SdkValue("minSdkVersion") ?? "(not declared)"}");
                output.AppendLine($"Target SDK:  {SdkValue("targetSdkVersion") ?? "(not declared)"}");
                output.AppendLine($"Maximum SDK: {SdkValue("maxSdkVersion") ?? "(not declared)"}");
            }
            output.AppendLine("Elements:");
            foreach (var element in manifestReport.Elements)
            {
                output.AppendLine(new string(' ', Math.Min(element.Depth, 12) * 2) + "<" + element.Name + ">");
                foreach (var attribute in element.Attributes)
                    output.AppendLine(new string(' ', (Math.Min(element.Depth, 12) + 1) * 2) +
                                      attribute.Name + " = " + attribute.Value);
            }
            var permissions = manifestReport.Elements
                .Where(e => e.Name.StartsWith("uses-permission", StringComparison.Ordinal))
                .Select(e => e.Attributes.FirstOrDefault(a => a.Name == "name")?.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v)).Distinct().OrderBy(v => v).ToList();
            output.AppendLine();
            output.AppendLine($"Declared permissions ({permissions.Count}):");
            foreach (var permission in permissions) output.AppendLine("  " + permission);
            var componentKinds = new[] { "activity", "activity-alias", "service", "receiver", "provider" };
            output.AppendLine();
            output.AppendLine("Application components:");
            foreach (var component in manifestReport.Elements.Where(e => componentKinds.Contains(e.Name)))
            {
                var componentName = component.Attributes.FirstOrDefault(a => a.Name == "name")?.Value ?? "(unnamed)";
                output.AppendLine($"  {component.Name}: {componentName}");
            }
        }
        output.AppendLine();
        output.AppendLine("Limitations: resource selection is a conservative subset of Android qualifier matching; DEX decompilation,");
        output.AppendLine("APK signature verification and ADB/logcat integration are not implemented yet.");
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

    private static string ReadDexDetails(ZipArchiveEntry entry)
    {
        const long maximumInspectionSize = 256L * 1024 * 1024;
        if (entry.Length > maximumInspectionSize)
            return "Skipped: DEX file exceeds 256 MiB inspection limit";
        using var input = entry.Open();
        using var buffer = new MemoryStream();
        input.CopyTo(buffer);
        var bytes = buffer.ToArray();
        var report = DexHeaderInspector.Inspect(bytes);
        if (report.Warning is not null) return "Warning: " + report.Warning;
        var identifiers = DexIdentifierInspector.Inspect(bytes);
        var lines = new List<string>
        {
            $"DEX version: {report.Version}; declared size: {FormatBytes(report.FileSize)}",
            $"Checksum: 0x{report.Checksum:x8}; SHA-1: {report.SignatureSha1}",
            $"Map offset: 0x{report.MapOffset:x}; data: {FormatBytes(report.DataSize)} at 0x{report.DataOffset:x}"
        };
        foreach (var section in report.Sections)
            lines.Add($"{section.Name}: {section.Count:N0} (offset 0x{section.Offset:x})");
        lines.Add($"Map items: {report.MapItems.Count}");
        foreach (var item in report.MapItems)
            lines.Add($"  {item.Name}: {item.Count:N0} (offset 0x{item.Offset:x})");
        lines.Add("Resolved identifiers:");
        if (identifiers.Warning is not null)
            lines.Add("  Warning: " + identifiers.Warning);
        else
        {
            lines.Add($"  Types ({identifiers.Types.Count}):");
            foreach (var type in identifiers.Types.Take(60)) lines.Add("    " + type);
            if (identifiers.Types.Count > 60) lines.Add($"    … {identifiers.Types.Count - 60} more");
            lines.Add($"  Classes ({identifiers.Classes.Count}):");
            foreach (var item in identifiers.Classes.Take(60))
                lines.Add($"    {item.Type}" + (item.SuperType is null ? "" : " extends " + item.SuperType) +
                          $" [access=0x{item.AccessFlags:x}]" +
                          (item.SourceFile is null ? "" : $" — {item.SourceFile}"));
            lines.Add($"  Fields ({identifiers.Fields.Count}):");
            foreach (var item in identifiers.Fields.Take(60))
                lines.Add($"    {item.DeclaringType} {item.Name}: {item.Type}");
            lines.Add($"  Methods ({identifiers.Methods.Count}):");
            foreach (var item in identifiers.Methods.Take(100))
                lines.Add($"    {item.DeclaringType}->{item.Name}({string.Join(", ", item.Parameters)}): {item.ReturnType}");
            lines.Add($"  Defined methods ({identifiers.DefinedMethods.Count}):");
            foreach (var item in identifiers.DefinedMethods.Take(100))
            {
                lines.Add($"    {(item.IsDirect ? "direct" : "virtual")} {item.DeclaringType}->{item.Name}({string.Join(", ", item.Parameters)}): {item.ReturnType} [access=0x{item.AccessFlags:x}, code_off=0x{item.CodeOffset:x}]");
                if (item.CodeItem is { } code)
                {
                    lines.Add($"      Code item: registers={code.RegistersSize}, ins={code.InsSize}, outs={code.OutsSize}, tries={code.TriesSize}, instructions={code.InstructionCount}, debug_info_off=0x{code.DebugInfoOffset:x}");
                    foreach (var instruction in code.Instructions.Take(40))
                        lines.Add($"        +0x{instruction.Address:x4}: {instruction.Mnemonic} {instruction.Operands}".TrimEnd());
                    if (!code.DisassemblyComplete && code.Note is not null)
                        lines.Add("        " + code.Note);
                    if (item.DebugInfo is { } debug)
                    {
                        lines.Add($"      Debug info: line_start={debug.LineStart}, parameters={debug.ParameterNames.Count}, events={debug.Events.Count}, complete={debug.Complete}");
                        foreach (var parameter in debug.ParameterNames.Select((name, index) => (name, index)))
                            lines.Add($"        parameter[{parameter.index}]: {parameter.name ?? "(null)"}");
                        foreach (var debugEvent in debug.Events.Take(40))
                            lines.Add($"        dbg +0x{debugEvent.Address:x4} line {debugEvent.Line}: {debugEvent.Description}");
                        if (debug.Events.Count > 40) lines.Add($"        … {debug.Events.Count - 40} more debug events");
                        if (debug.Warning is not null) lines.Add("        Debug warning: " + debug.Warning);
                    }
                }
            }
            if (identifiers.DefinedMethods.Count > 100)
                lines.Add($"    … {identifiers.DefinedMethods.Count - 100} more defined methods");
        }
        return string.Join(Environment.NewLine, lines);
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
