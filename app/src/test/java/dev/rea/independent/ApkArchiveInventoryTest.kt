package dev.rea.independent

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Test

class ApkArchiveInventoryTest {
    @Test
    fun detectsPrimaryAndMultidexIncludingMoreThanNine() {
        val apk = zipOf("classes.dex", "classes2.dex", "classes9.dex", "classes10.dex", "classes12.dex", "classes1.dex", "classesx.dex")
        try {
            assertEquals(
                listOf("classes.dex", "classes10.dex", "classes12.dex", "classes2.dex", "classes9.dex"),
                ApkArchiveInventory.inspect(apk).dexFiles
            )
        } finally { apk.delete() }
    }

    @Test
    fun inventoriesNativeLibrariesAndResourcesOnly() {
        val apk = zipOf("lib/arm64-v8a/libsample.so", "lib/x86/libother.so", "res/drawable/icon.png", "res/layout/main.xml", "assets/data.bin", "lib/arm64-v8a/readme.txt")
        try {
            val result = ApkArchiveInventory.inspect(apk)
            assertEquals(listOf("lib/arm64-v8a/libsample.so", "lib/x86/libother.so"), result.nativeLibraries)
            assertEquals(listOf("arm64-v8a", "x86"), result.nativeAbis)
            assertEquals(2, result.resourceFileCount)
            assertEquals(emptyList<String>(), result.dexFiles)
        } finally { apk.delete() }
    }

    @Test
    fun ignoresMalformedNativeLibraryPathsForAbiDetection() {
        val apk = zipOf("lib/libroot.so", "lib//libempty.so", "lib/armeabi-v7a/libvalid.so")
        try {
            assertEquals(listOf("armeabi-v7a"), ApkArchiveInventory.inspect(apk).nativeAbis)
        } finally { apk.delete() }
    }

    private fun zipOf(vararg names: String): File {
        val file = File.createTempFile("rea-inventory-test", ".apk")
        ZipOutputStream(file.outputStream()).use { zip ->
            names.forEach { name ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(byteArrayOf(1))
                zip.closeEntry()
            }
        }
        return file
    }
}
