package dev.rea.independent

import java.io.File
import java.util.zip.ZipFile

internal data class ArchiveInventory(
    val dexFiles: List<String>,
    val nativeLibraries: List<String>,
    val nativeAbis: List<String>,
    val resourceFileCount: Int
)

internal object ApkArchiveInventory {
    private val dexName = Regex("""classes(?:[2-9]|[1-9][0-9]+)?\.dex""")

    fun inspect(apk: File): ArchiveInventory {
        val dex = mutableListOf<String>()
        val native = mutableListOf<String>()
        val abis = mutableSetOf<String>()
        var resources = 0
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val name = entries.nextElement().name
                when {
                    dexName.matches(name) -> dex += name
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        native += name
                        val segments = name.removePrefix("lib/").split('/')
                        if (segments.size >= 2) {
                            segments.first().takeIf { it.isNotBlank() }?.let(abis::add)
                        }
                    }
                    name.startsWith("res/") -> resources++
                }
            }
        }
        return ArchiveInventory(dex.sorted(), native.sorted(), abis.sorted(), resources)
    }
}
