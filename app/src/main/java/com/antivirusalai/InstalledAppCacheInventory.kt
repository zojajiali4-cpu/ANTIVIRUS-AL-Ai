package com.antivirusalai

import android.app.AppOpsManager
import android.app.usage.StorageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.storage.StorageManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Read-only inventory of per-package cache sizes.
 *
 * Android does not expose a public API for a normal third-party app to delete
 * another package's private cache. Deletion is handed off to that package's
 * Android App Info screen so the device owner confirms it in system UI.
 */
data class InstalledAppCacheEntry(
    val packageName: String,
    val label: String,
    val cacheBytes: Long?,
    val isSystemApp: Boolean
)

object InstalledAppCacheInventory {
    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    suspend fun load(context: Context): List<InstalledAppCacheEntry> =
        withContext(Dispatchers.IO) {
            require(hasUsageAccess(context)) { "USAGE_ACCESS_NOT_GRANTED" }
            val packageManager = context.packageManager
            val storageStats = context.getSystemService(StorageStatsManager::class.java)
                ?: throw IllegalStateException("STORAGE_STATS_SERVICE_UNAVAILABLE")

            val applications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledApplications(
                    PackageManager.ApplicationInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledApplications(0)
            }

            applications.asSequence()
                .filter { it.packageName != context.packageName }
                .map { info ->
                    val label = runCatching { info.loadLabel(packageManager).toString() }
                        .getOrNull()
                        ?.takeIf { it.isNotBlank() }
                        ?: info.packageName
                    val cacheBytes = runCatching {
                        val volume = info.storageUuid ?: StorageManager.UUID_DEFAULT
                        storageStats.queryStatsForPackage(
                            volume,
                            info.packageName,
                            Process.myUserHandle()
                        ).cacheBytes.coerceAtLeast(0L)
                    }.getOrNull()
                    InstalledAppCacheEntry(
                        packageName = info.packageName,
                        label = label,
                        cacheBytes = cacheBytes,
                        isSystemApp = info.flags and (
                            ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                        ) != 0
                    )
                }
                .sortedWith(
                    compareByDescending<InstalledAppCacheEntry> { it.cacheBytes ?: -1L }
                        .thenBy { it.label.lowercase() }
                )
                .toList()
        }
}
