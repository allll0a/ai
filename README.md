# REA Independent — Android

An independent, clean-room Android companion for reverse-engineering workflows. This repository hosts the Android app and its local-first analysis foundation; it does not copy REA's implementation.

## Current MVP
- Import an APK with Android's Storage Access Framework.
- Read APK package metadata using Android PackageManager.
- Display package name, version, SDK bounds, and requested permissions.
- Calculate a SHA-256 digest locally.
- Keep analysis on-device. Optional AI-assisted interpretation is an extension point and is disabled by default.

## Build
Requirements: JDK 17 and Android SDK (API 35).

```bash
gradle assembleDebug
```

Or open the repository in Android Studio and sync the Gradle project. The debug APK is produced at `app/build/outputs/apk/debug/app-debug.apk`.

## Architecture
- `app`: Kotlin + Jetpack Compose UI.
- `ApkAnalyzer`: local APK metadata and SHA-256 analysis.
- Future modules: DEX inspection, resource/manifest decoding, ADB/logcat integration, and an explicitly configured optional AI provider.

## Scope and safety
Only analyze APKs you are authorized to inspect. The first milestone performs metadata inspection; it does not claim full Java decompilation or native binary analysis.

## License
Project code: MIT. Third-party tools and libraries retain their own licenses.
