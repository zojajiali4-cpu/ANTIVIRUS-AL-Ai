package com.antivirusalai.engine

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickScanPolicyTest {
    private val root = File("/storage/emulated/0")

    @Test
    fun quickScanVisitsOnlyExecutableIngressFolders() {
        assertTrue(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Download")))
        assertTrue(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Downloads")))
        assertTrue(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Bluetooth")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Documents")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Android")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Android/media")))
    }

    @Test
    fun quickScanDoesNotDescendIntoBulkMediaOrProtectedAndroidFolders() {
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "DCIM")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Pictures")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Movies")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Music")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Android/data")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Android/obb")))
        assertFalse(QuickScanPolicy.shouldVisitDirectory(root, File(root, "Android/other")))
    }

    @Test
    fun quickScanSelectsExecutablesAndArchivesButIgnoresPersonalMediaAndDocuments() {
        assertTrue(QuickScanPolicy.isSecurityRelevantFile(File("update.apk")))
        assertTrue(QuickScanPolicy.isSecurityRelevantFile(File("payload.dex")))
        assertTrue(QuickScanPolicy.isSecurityRelevantFile(File("library.so")))
        assertTrue(QuickScanPolicy.isSecurityRelevantFile(File("bundle.zip")))
        assertFalse(QuickScanPolicy.isSecurityRelevantFile(File("notes.pdf")))
        assertFalse(QuickScanPolicy.isSecurityRelevantFile(File("photo.jpg")))
        assertFalse(QuickScanPolicy.isSecurityRelevantFile(File("video.mp4")))
        assertFalse(QuickScanPolicy.isSecurityRelevantFile(File("music.mp3")))
    }

    @Test
    fun executableAndArchiveFilesArePrioritizedBeforeOrdinaryFiles() {
        val apk = File(root, "Download/update.apk")
        val document = File(root, "Download/notes.pdf")
        val image = File(root, "Download/photo.jpg")
        assertTrue(QuickScanPolicy.priority(root, apk) < QuickScanPolicy.priority(root, document))
        assertTrue(QuickScanPolicy.priority(root, document) < QuickScanPolicy.priority(root, image))
    }

    @Test
    fun childOrderingKeepsHighRiskFilesAheadOfOrdinaryFiles() {
        val apk = File(root, "Download/update.apk")
        val image = File(root, "Download/photo.jpg")
        val ordered = QuickScanPolicy.orderChildren(root, File(root, "Download"), arrayOf(image, apk))
        assertEquals(apk, ordered.first())
    }
}
