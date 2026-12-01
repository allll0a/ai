package dev.rea.independent

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

data class ApkReport(
    val fileName: String,
    val fileSizeBytes: Long,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int?,
    val targetSdk: Int?,
    val requestedPermissions: List<String>,
    val dexFiles: List<String>,
    val nativeLibraries: List<String>,
    val resourceFileCount: Int,
    val sha256: String
)

class ApkAnalyzer(private val context: Context) {
    @Suppress("DEPRECATION")
    fun analyze(apk: File): ApkReport {
        require(apk.isFile && apk.length() > 0L) { "The selected APK is empty or unavailable." }
        val flags = PackageManager.GET_PERMISSIONS
        val info: PackageInfo = if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageArchiveInfo(apk.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            context.packageManager.getPackageArchiveInfo(apk.absolutePath, flags)
        } ?: error("Android could not read this APK's package metadata.")

        val app = info.applicationInfo
        val dex = mutableListOf<String>()
        val native = mutableListOf<String>()
        var resources = 0
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val name = entries.nextElement().name
                when {
                    name.matches(Regex("classes([2-9][0-9]*)?\\.dex")) -> dex += name
                    name.startsWith("lib/") && name.endsWith(".so") -> native += name
                    name.startsWith("res/") -> resources++
                }
            }
        }

        val digest = MessageDigest.getInstance("SHA-256")
        apk.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val versionCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

        return ApkReport(
            fileName = apk.name,
            fileSizeBytes = apk.length(),
            packageName = info.packageName.orEmpty(),
            versionName = info.versionName ?: "—",
            versionCode = versionCode,
            minSdk = app?.minSdkVersion?.takeIf { it > 0 },
            targetSdk = app?.targetSdkVersion?.takeIf { it > 0 },
            requestedPermissions = info.requestedPermissions?.toList().orEmpty().sorted(),
            dexFiles = dex.sorted(),
            nativeLibraries = native.sorted(),
            resourceFileCount = resources,
            sha256 = digest.digest().joinToString("") { "%02x".format(it) }
        )
    }
}
