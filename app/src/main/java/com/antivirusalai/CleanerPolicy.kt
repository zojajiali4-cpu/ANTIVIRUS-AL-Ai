package com.antivirusalai

import java.io.File
import java.util.Locale

/**
 * Conservative storage-cleaner classification. These rules only create review
 * candidates; they never authorize deletion by themselves.
 */
internal object CleanerPolicy {
    private val temporaryExtensions = setOf("tmp", "temp")
    private val reviewOnlyExtensions = setOf(
        "log", "bak", "old", "part", "crdownload", "cache", "download"
    )
    private const val MIN_TEMPORARY_AGE_MILLIS = 24L * 60L * 60L * 1_000L

    fun isLikelyTemporaryName(name: String): Boolean =
        extensionOf(name) in temporaryExtensions

    /** Recent or timestamp-unknown temp files may still be in use; never bulk-classify them. */
    fun isStaleTemporaryFile(name: String, lastModifiedMillis: Long, nowMillis: Long): Boolean =
        isLikelyTemporaryName(name) &&
            lastModifiedMillis > 0L &&
            nowMillis >= lastModifiedMillis &&
            nowMillis - lastModifiedMillis >= MIN_TEMPORARY_AGE_MILLIS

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

    fun isWithinRoot(candidate: File, root: File): Boolean {
        val candidatePath = runCatching { candidate.canonicalPath }.getOrNull() ?: return false
        val rootPath = runCatching { root.canonicalPath }.getOrNull() ?: return false
        return candidatePath == rootPath || candidatePath.startsWith(rootPath + File.separator)
    }

    fun saturatedAdd(total: Long, value: Long): Long =
        if (value > 0L && total > Long.MAX_VALUE - value) Long.MAX_VALUE
        else total + value
}

internal data class CleanerDirectoryListing<T>(
    val entries: List<T>,
    val complete: Boolean
)
