package com.antivirusalai

import java.io.File
import java.util.Locale

/**
 * Conservative storage-cleaner classification. These rules only create review
 * candidates; they never authorize deletion by themselves.
 */
internal object CleanerPolicy {
    // Only generic scratch extensions are eligible for the optional bulk-selection shortcut.
    // Download fragments and files named "cache" can still be active or valuable.
    private val temporaryExtensions = setOf("tmp", "temp")
    private val quickScanDirectoryNames = setOf(
        "download", "downloads", "dcim", "pictures", "movies", "music", "documents", "bluetooth"
    )
    private val reviewOnlyExtensions = setOf(
        "part", "crdownload", "cache", "download", "log", "bak", "old"
    )

    /**
     * Fast cleaner inventory is deliberately limited to common user-visible
     * media/download folders and Android/media. Private Android/data and OBB
     * trees are never included in the fast traversal.
     */
    fun isQuickScanRoot(relativePath: String): Boolean {
        val segments = relativePath
            .replace('\\', '/')
            .split('/')
            .filter { it.isNotBlank() }
            .map { it.lowercase(Locale.ROOT) }
        return when {
            segments.size == 1 -> segments[0] in quickScanDirectoryNames
            segments.size == 2 -> segments[0] == "android" && segments[1] == "media"
            else -> false
        }
    }

    fun isLikelyTemporaryName(name: String): Boolean =
        extensionOf(name) in temporaryExtensions

    fun needsManualReviewName(name: String): Boolean =
        extensionOf(name) in reviewOnlyExtensions

    fun extensionOf(name: String): String =
        name.substringAfterLast('.', "").lowercase(Locale.ROOT)

    /**
     * A null listing means the provider did not let us inspect the directory.
     * An empty list is different: it is a successfully inspected empty folder.
     */
    fun <T> directoryListing(entries: List<T>?): CleanerDirectoryListing<T> =
        if (entries == null) CleanerDirectoryListing(emptyList(), complete = false)
        else CleanerDirectoryListing(entries, complete = true)

    /**
     * Android/data and Android/obb are protected by scoped-storage rules.
     * Within Android/, only Android/media is traversed by this cleaner.
     */
    fun isProtectedRelativePath(relativePath: String): Boolean {
        val segments = relativePath
            .replace('\\', '/')
            .split('/')
            .filter { it.isNotBlank() }
        if (segments.isEmpty() || !segments.first().equals("Android", ignoreCase = true)) {
            return false
        }
        return segments.size >= 2 && !segments[1].equals("media", ignoreCase = true)
    }

    /** A cleanup candidate must never resolve through a symbolic link. */
    fun isSymbolicLink(candidate: File): Boolean =
        runCatching { java.nio.file.Files.isSymbolicLink(candidate.toPath()) }.getOrDefault(true)

    fun isWithinRoot(candidate: File, root: File): Boolean {
        val candidatePath = runCatching { candidate.canonicalPath }.getOrNull() ?: return false
        val rootPath = runCatching { root.canonicalPath }.getOrNull() ?: return false
        return candidatePath == rootPath || candidatePath.startsWith(rootPath + File.separator)
    }

    /** Reject deletion when a candidate changed after the review scan. */
    fun isUnchangedSnapshot(
        expectedSize: Long,
        currentSize: Long,
        expectedModifiedMillis: Long,
        currentModifiedMillis: Long
    ): Boolean =
        expectedSize >= 0L &&
            currentSize == expectedSize &&
            (expectedModifiedMillis <= 0L || currentModifiedMillis == expectedModifiedMillis)

    fun saturatedAdd(total: Long, value: Long): Long =
        if (value > 0L && total > Long.MAX_VALUE - value) Long.MAX_VALUE
        else total + value
}

internal data class CleanerDirectoryListing<T>(
    val entries: List<T>,
    val complete: Boolean
)
