package com.antivirusalai

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CleanerPolicyTest {
    @Test
    fun treatsOnlyPlainTempExtensionsAsTemporaryAndKeepsDownloadFragmentsForReview() {
        assertTrue(CleanerPolicy.isLikelyTemporaryName("session.tmp"))
        assertTrue(CleanerPolicy.isLikelyTemporaryName("session.temp"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("download.part"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("video.crdownload"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("item.cache"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("family-photo.jpg"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("invoice.pdf"))
        assertTrue(CleanerPolicy.needsManualReviewName("download.part"))
        assertTrue(CleanerPolicy.needsManualReviewName("video.crdownload"))
        assertTrue(CleanerPolicy.needsManualReviewName("item.cache"))
        assertTrue(CleanerPolicy.needsManualReviewName("finished.download"))
    }

    @Test
    fun onlyOldTimestampedTempFilesQualifyForTemporaryCleanup() {
        val now = 2_000_000_000_000L
        val olderThanOneDay = now - 24L * 60L * 60L * 1_000L - 1L
        val newerThanOneDay = now - 60L * 60L * 1_000L
        assertTrue(CleanerPolicy.isStaleTemporaryFile("session.tmp", olderThanOneDay, now))
        assertFalse(CleanerPolicy.isStaleTemporaryFile("session.tmp", newerThanOneDay, now))
        assertFalse(CleanerPolicy.isStaleTemporaryFile("session.tmp", 0L, now))
        assertFalse(CleanerPolicy.isStaleTemporaryFile("family-photo.jpg", olderThanOneDay, now))
    }

    @Test
    fun marksPotentiallyImportantExtensionsForReviewInsteadOfJunk() {
        assertTrue(CleanerPolicy.needsManualReviewName("diagnostic.log"))
        assertTrue(CleanerPolicy.needsManualReviewName("backup.old"))
        assertTrue(CleanerPolicy.needsManualReviewName("profile.bak"))
        assertTrue(CleanerPolicy.needsManualReviewName("item.cache"))
        assertTrue(CleanerPolicy.needsManualReviewName("unfinished.part"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("diagnostic.log"))
    }

    @Test
    fun protectsAndroidPrivateAndObbFoldersButAllowsMedia() {
        assertTrue(CleanerPolicy.isProtectedRelativePath("Android/data/com.example"))
        assertTrue(CleanerPolicy.isProtectedRelativePath("Android/obb/com.example"))
        assertTrue(CleanerPolicy.isProtectedRelativePath("Android/cache"))
        assertFalse(CleanerPolicy.isProtectedRelativePath("Android"))
        assertFalse(CleanerPolicy.isProtectedRelativePath("Android/media/com.example"))
        assertFalse(CleanerPolicy.isProtectedRelativePath("Download"))
    }

    @Test
    fun pathMustRemainInsideStorageRoot() {
        val root = File("/storage/emulated/0")
        assertTrue(CleanerPolicy.isWithinRoot(File("/storage/emulated/0/Download/file.tmp"), root))
        assertFalse(CleanerPolicy.isWithinRoot(File("/storage/emulated/0-backup/file.tmp"), root))
        assertFalse(CleanerPolicy.isWithinRoot(File("/data/user/0/com.example/files"), root))
    }

    @Test
    fun byteTotalsSaturateInsteadOfOverflowing() {
        assertEquals(Long.MAX_VALUE, CleanerPolicy.saturatedAdd(Long.MAX_VALUE - 2, 10))
        assertEquals(17L, CleanerPolicy.saturatedAdd(10L, 7L))
    }

    @Test
    fun failedDirectoryListingIsIncompleteButReadableEmptyDirectoryIsComplete() {
        val failed = CleanerPolicy.directoryListing<String>(null)
        assertTrue(failed.entries.isEmpty())
        assertFalse(failed.complete)

        val empty = CleanerPolicy.directoryListing(emptyList<String>())
        assertTrue(empty.entries.isEmpty())
        assertTrue(empty.complete)
    }
}
