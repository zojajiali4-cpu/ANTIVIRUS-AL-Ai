package com.antivirusalai

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CacheCleanupAccessibilityPolicyTest {
    @Test
    fun acceptsOnlyKnownAndroidSettingsPackages() {
        assertTrue(CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage("com.android.settings"))
        assertTrue(CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage("com.samsung.android.settings"))
        assertFalse(CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage("com.android.systemui"))
        assertFalse(CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage("com.example.app"))
        assertFalse(CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage(null))
    }

    @Test
    fun recognizesStorageSectionsInSupportedLocales() {
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("Storage"))
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("Storage & cache"))
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("Speicher"))
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("Speicher und Cache"))
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("حافظه"))
        assertTrue(CacheCleanupAccessibilityPolicy.isStorageLabel("التخزين"))
        assertFalse(CacheCleanupAccessibilityPolicy.isStorageLabel("Clear data"))
    }

    @Test
    fun clearCacheMatcherNeverMatchesDataOrUninstallActions() {
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Clear cache"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Cache leeren"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Cache löschen"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("مسح ذاكرة التخزين المؤقت"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("پاکسازی حافظه پنهان"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("پاک کردن حافظه نهان"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Limpar cache"))

        assertFalse(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Clear data"))
        assertFalse(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Clear storage"))
        assertFalse(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Clear cache and data"))
        assertFalse(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Uninstall"))
        assertFalse(CacheCleanupAccessibilityPolicy.isClearCacheLabel("Permissions"))
    }

    @Test
    fun destructiveControlsAreExplicitlyRecognizedAsForbidden() {
        assertTrue(CacheCleanupAccessibilityPolicy.isClearDataLabel("Clear data"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearDataLabel("Clear storage"))
        assertTrue(CacheCleanupAccessibilityPolicy.isClearDataLabel("پاک کردن داده‌ها"))
        assertFalse(CacheCleanupAccessibilityPolicy.isClearDataLabel("Clear cache"))
    }
}
