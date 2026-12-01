# REA Independent for Windows

The primary desktop client is a native WPF application targeting .NET 8.

## Build and run

On Windows with the .NET 8 SDK:

```powershell
dotnet build windows/REA.Independent.Windows/REA.Independent.Windows.csproj -c Release
dotnet run --project windows/REA.Independent.Windows/REA.Independent.Windows.csproj
```

## Test

```powershell
dotnet test windows/REA.Independent.Windows.Tests/REA.Independent.Windows.Tests.csproj -c Release
```

The Windows CI workflow runs the unit tests, builds the app, publishes a self-contained win-x64 single-file application, and uploads it as the `rea-independent-windows-x64` artifact.

## Current Windows milestone

- Select a local APK with a native Windows file picker.
- Calculate APK SHA-256.
- Inventory DEX entries and validate each DEX header (version, declared size, checksum/signature fields, endian tag, map/data offsets, map-list entries and identifier-table bounds); resolve modified UTF-8 strings, type descriptors, class hierarchy, fields, method signatures, and class-defined direct/virtual methods with access flags, parsed code_item headers, bounded try/catch handler validation, DEX debug_info_item state-machine events (parameter/local names and source-line positions), and a conservative instruction decoder for common move/constant, arithmetic, conversion, comparison, field/array, invoke, return and branch instructions; branch and packed/sparse switch case targets are resolved to validated instruction boundaries.
- Inspect ELF identification, 32/64-bit class, byte order and machine architecture; parse section headers, section names, symbol tables and dynamic symbol names with bounds validation.
- Decode core Android binary XML manifest string pools, element trees and typed attributes; report package/version, SDK levels, declared permissions and app components.
- Inspect `resources.arsc` table headers, global and package string pools, package/type/key metadata, simple scalar values (strings, references, booleans, integers, floats and colors), and complex/bag map entries with parent IDs and typed map values, while retaining locale/device configuration qualifiers on each value, all with bounds checks.

## Scope

This remains an early APK-inspection tool, not a full REA replacement. Resource configuration selection/merging (qualifiers are reported per type chunk but variants are not merged or selected), complete DEX instruction coverage and decompilation, APK signature verification and ADB/logcat integration are not implemented yet. Unsupported or malformed DEX instructions stop decoding safely and are reported; configuration variants are not merged or selected. Simple scalar values are decoded per encountered type chunk; configuration variants are not merged or selected. Binary XML support intentionally covers common chunks and typed values, not every Android resource encoding.
