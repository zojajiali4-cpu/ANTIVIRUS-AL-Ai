package com.antivirusalai

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CleanerPolicyTest {
    @Test
    fun recognizesOnlyNarrowTemporaryExtensions() {
        assertTrue(CleanerPolicy.isLikelyTemporaryName("session.tmp"))
        assertTrue(CleanerPolicy.isLikelyTemporaryName("session.temp"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("download.part"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("video.crdownload"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("item.cache"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("unfinished.download"))
        assertTrue(CleanerPolicy.needsManualReviewName("download.part"))
        assertTrue(CleanerPolicy.needsManualReviewName("video.crdownload"))
        assertTrue(CleanerPolicy.needsManualReviewName("item.cache"))
        assertTrue(CleanerPolicy.needsManualReviewName("unfinished.download"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("family-photo.jpg"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("invoice.pdf"))
    }

    @Test
    fun marksPotentiallyImportantExtensionsForReviewInsteadOfJunk() {
        assertTrue(CleanerPolicy.needsManualReviewName("diagnostic.log"))
        assertTrue(CleanerPolicy.needsManualReviewName("backup.old"))
        assertTrue(CleanerPolicy.needsManualReviewName("profile.bak"))
        assertFalse(CleanerPolicy.isLikelyTemporaryName("diagnostic.log"))
    }

    @Test
    fun fastScanIsLimitedToCommonSharedFoldersAndAndroidMedia() {
        assertTrue(CleanerPolicy.isQuickScanRoot("Download"))
        assertTrue(CleanerPolicy.isQuickScanRoot("DCIM"))
        assertTrue(CleanerPolicy.isQuickScanRoot("Pictures"))
        assertTrue(CleanerPolicy.isQuickScanRoot("Android/media"))
        assertFalse(CleanerPolicy.isQuickScanRoot("Android/data"))
        assertFalse(CleanerPolicy.isQuickScanRoot("Android/obb"))
        assertFalse(CleanerPolicy.isQuickScanRoot("Android/cache"))
        assertFalse(CleanerPolicy.isQuickScanRoot("Alarms"))
        assertFalse(CleanerPolicy.isQuickScanRoot("Download/nested"))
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
    fun deletionRequiresTheReviewedFileSnapshotToRemainUnchanged() {
        assertTrue(CleanerPolicy.isUnchangedSnapshot(128L, 128L, 1_000L, 1_000L))
        assertTrue(CleanerPolicy.isUnchangedSnapshot(128L, 128L, 0L, 0L))
        assertFalse(CleanerPolicy.isUnchangedSnapshot(128L, 129L, 1_000L, 1_000L))
        assertFalse(CleanerPolicy.isUnchangedSnapshot(128L, 128L, 1_000L, 1_001L))
    }

    @Test
    fun cleanupRejectsSymbolicLinksInsteadOfFollowingTheirTargets() {
        val base = java.nio.file.Files.createTempDirectory("alai-cleaner-symlink-").toFile()
        try {
            val root = java.io.File(base, "root").apply { mkdirs() }
            val target = java.io.File(root, "real.tmp").apply { writeText("temporary") }
            val link = java.io.File(root, "linked.tmp")
            java.nio.file.Files.createSymbolicLink(link.toPath(), target.toPath())

            assertFalse(CleanerPolicy.isSymbolicLink(target))
            assertTrue(CleanerPolicy.isSymbolicLink(link))
            assertTrue(CleanerPolicy.isWithinRoot(target, root))
        } finally {
            base.deleteRecursively()
        }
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
