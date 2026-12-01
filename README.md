# REA Independent

An independent, clean-room implementation inspired by reverse-engineering workflows. This project does not copy REA's implementation.

## Windows (primary desktop target)
The native Windows desktop MVP is a .NET 8 WPF application. It opens APKs locally, calculates SHA-256, inventories DEX/native/resource entries, parses Android binary manifests and resources.arsc (including scalar and complex map values), resolves DEX identifiers and defined methods, decodes common DEX instructions and validates branch/switch targets, and inspects ELF headers, sections and symbols.

Build on Windows with the .NET 8 SDK:

```powershell
dotnet build windows/REA.Independent.Windows/REA.Independent.Windows.csproj -c Release
dotnet run --project windows/REA.Independent.Windows/REA.Independent.Windows.csproj
```

See [Windows project notes](windows/README.md). Windows CI builds this desktop project on changes to `windows/**`.

## Android companion
The Kotlin/Jetpack Compose Android MVP imports APKs and reports package metadata, permissions, DEX inventory, native libraries and ABIs, resource-entry counts, APK SHA-256 and signing-certificate fingerprints.

Build requirements: JDK 17, Android SDK API 35, Gradle 8.11.1. Run `gradle assembleDebug` or open the Android project in Android Studio. GitHub Actions publishes a debug APK artifact.

## Scope
Neither client is a full REA replacement yet. Windows resource configuration selection, full DEX instruction coverage and decompilation, APK signature verification, ADB/logcat integration and parity with the original feature set remain future work. The Android companion currently provides APK metadata inventory; deeper binary parsing is being developed first in the Windows client.

All analysis is local. Analyze only packages you are authorized to inspect.

## License
Project code: MIT. Third-party tools and libraries retain their own licenses.