# REA Independent for Windows

The initial Windows desktop client is a native WPF application targeting .NET 8.

## Build

On Windows with the .NET 8 SDK:

```powershell
dotnet build windows/REA.Independent.Windows/REA.Independent.Windows.csproj -c Release
dotnet run --project windows/REA.Independent.Windows/REA.Independent.Windows.csproj
```

## Current Windows milestone

- Select a local APK with a native Windows file picker.
- Calculate APK SHA-256.
- Inventory DEX entries, native library paths, ABI directories and resource entries.
- Read ELF identification and machine type for common Android native architectures.

This is an initial Windows APK-inspection shell, not yet a full REA replacement. Android binary XML/resources, DEX disassembly/decompilation and full ELF section/symbol inspection remain planned.
