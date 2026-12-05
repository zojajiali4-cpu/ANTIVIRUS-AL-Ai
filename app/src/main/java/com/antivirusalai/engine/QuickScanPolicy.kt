package com.antivirusalai.engine

import java.io.File
import java.util.Locale

internal object QuickScanPolicy {
    private val topLevelPriority = mapOf(
        "downloads" to 0, "download" to 1, "bluetooth" to 2
    )
    private val executableAndArchiveExtensions = setOf(
        "apk", "apks", "xapk", "aab", "dex", "jar", "zip", "rar", "7z",
        "tar", "gz", "so", "elf", "apkm", "odex", "vdex", "oat"
    )
    private val documentExtensions = setOf(
        "pdf", "doc", "docx", "docm", "dotx", "dotm",
        "xls", "xlsx", "xlsm", "xltx", "xltm",
        "ppt", "pptx", "pptm", "potx", "potm",
        "rtf", "xml", "odt", "ods", "odp", "epub"
    )
    // These document formats are ZIP containers internally. They remain outside
    // quick scan even though their first bytes look like an executable archive.
    private val zipDocumentExtensions = setOf(
        "docx", "docm", "dotx", "dotm",
        "xlsx", "xlsm", "xltx", "xltm",
        "pptx", "pptm", "potx", "potm",
        "odt", "ods", "odp", "epub"
    )

    /** Quick scan only visits common executable-ingress folders, not bulk user data. */
    fun shouldVisitDirectory(storageRoot: File, directory: File): Boolean {
        val parts = relativeParts(storageRoot, directory) ?: return false
        if (parts.isEmpty()) return true
        return parts[0].lowercase(Locale.ROOT) in setOf("download", "downloads", "bluetooth")
    }

    fun isSecurityRelevantFile(file: File): Boolean {
        val extension = file.name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        if (extension in zipDocumentExtensions) return false
        return extension in executableAndArchiveExtensions || hasExecutableContainerMagic(file)
    }

    /**
     * Detect common Android executable/container formats by their bytes as well
     * as their filename. This catches APK/ELF/DEX payloads renamed as documents
     * without opening or extracting the file; the read is strictly bounded.
     */
    private fun hasExecutableContainerMagic(file: File): Boolean = runCatching {
        file.inputStream().buffered().use { input ->
            val header = ByteArray(8)
            var count = 0
            while (count < header.size) {
                val read = input.read(header, count, header.size - count)
                if (read <= 0) break
                count += read
            }
            if (count < 4) return@use false

            val elf = header[0] == 0x7f.toByte() &&
                header[1] == 'E'.code.toByte() &&
                header[2] == 'L'.code.toByte() &&
                header[3] == 'F'.code.toByte()
            val dex = header[0] == 'd'.code.toByte() &&
                header[1] == 'e'.code.toByte() &&
                header[2] == 'x'.code.toByte() &&
                header[3] == 0x0a.toByte()
            val zip = header[0] == 'P'.code.toByte() &&
                header[1] == 'K'.code.toByte() &&
                header[2] in setOf(0x03.toByte(), 0x05.toByte(), 0x07.toByte())
            val sevenZip = header.take(6) == listOf(
                0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c
            ).map(Int::toByte)
            val rar = header.take(7) == listOf(
                0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00
            ).map(Int::toByte) || header.take(6) == listOf(
                0x52, 0x61, 0x72, 0x21, 0x1a, 0x07
            ).map(Int::toByte)
            val gzip = header[0] == 0x1f.toByte() && header[1] == 0x8b.toByte()
            val javaClass = header[0] == 0xca.toByte() &&
                header[1] == 0xfe.toByte() &&
                header[2] == 0xba.toByte() &&
                header[3] == 0xbe.toByte()
            elf || dex || zip || sevenZip || rar || gzip || javaClass
        }
    }.getOrDefault(false)

    fun orderChildren(storageRoot: File, directory: File, children: Array<File>): List<File> =
        children.asSequence()
            .filter { child -> !child.isDirectory || shouldVisitDirectory(storageRoot, child) }
            .sortedWith(
                compareBy<File> { priority(storageRoot, it) }
                    .thenByDescending { if (it.isFile) it.lastModified() else Long.MIN_VALUE }
                    .thenBy { it.name.lowercase(Locale.ROOT) }
            )
            .toList()

    fun priority(storageRoot: File, entry: File): Int {
        if (entry.isDirectory) {
            val parts = relativeParts(storageRoot, entry) ?: return Int.MAX_VALUE
            if (parts.isEmpty()) return 0
            val first = parts[0].lowercase(Locale.ROOT)
            if (first == "android") {
                return if (parts.size == 1) 4
                else if (parts[1].equals("media", ignoreCase = true)) 5
                else Int.MAX_VALUE
            }
            return topLevelPriority[first] ?: 20
        }
        val extension = entry.name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return when {
            extension in executableAndArchiveExtensions -> 6
            extension in documentExtensions -> 7
            else -> 8
        }
    }

    private fun relativeParts(root: File, child: File): List<String>? = try {
        val rootPath = root.canonicalPath.trimEnd(File.separatorChar)
        val childPath = child.canonicalPath
        if (childPath == rootPath) emptyList()
        else if (!childPath.startsWith(rootPath + File.separator)) null
        else childPath.removePrefix(rootPath + File.separator)
            .split(File.separatorChar)
            .filter { it.isNotBlank() }
    } catch (_: Exception) {
        null
    }
}
