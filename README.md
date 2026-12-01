# REA Independent — Android

An independent, clean-room Android companion for reverse-engineering workflows. It is not a port or copy of REA's implementation.

## Current MVP
- Import APK files through Android's Storage Access Framework.
- Read package name, version, min/target SDK and requested permissions.
- Inventory DEX entries, native `.so` libraries, native ABI folders and resource-file count from the APK ZIP archive.
- Calculate file size, APK SHA-256 and signing-certificate SHA-256 fingerprints locally.
- No APK contents are uploaded; optional AI-assisted interpretation is not connected and remains opt-in future work.

## Build
Requirements: JDK 17, Android SDK API 35, and Gradle 8.11.1.

```bash
gradle assembleDebug
```

Or open the project in Android Studio and sync the Gradle project. The debug APK is produced at `app/build/outputs/apk/debug/app-debug.apk`. GitHub Actions builds this artifact on pushes to `main`.

## Architecture
- `app`: Kotlin + Jetpack Compose UI.
- `ApkAnalyzer`: Android PackageManager metadata, ZIP inventory, signing fingerprints and SHA-256.
- Planned: binary AndroidManifest/resource decoding, DEX disassembly/decompilation, native ELF inspection, ADB/logcat integration, Windows desktop client, and an explicitly configured optional AI provider.

## Scope and safety
This milestone is an APK metadata and archive inventory tool, not a full decompiler or a replacement for all REA capabilities. Analyze only APKs you are authorized to inspect. Results are processed locally on-device.

## License
Project code: MIT. Third-party tools and libraries retain their own licenses.