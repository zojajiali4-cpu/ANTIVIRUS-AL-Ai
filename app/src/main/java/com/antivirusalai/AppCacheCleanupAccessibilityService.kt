package com.antivirusalai

import android.accessibilityservice.AccessibilityService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.app.usage.StorageStatsManager
import android.os.storage.StorageManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Deterministic, user-started helper for one operation only:
 * tap the exact "Clear cache" control on Android's Settings screen for
 * packages explicitly selected by the user in CleanerScreen.
 *
 * It never taps Clear data, Uninstall, permissions, or controls in other apps.
 */
internal object CacheCleanupAccessibilityPolicy {
    private val storageLabels = setOf(
        "storage", "storage & cache", "app storage", "storage usage",
        "storage and cache", "speicher", "speicher und cache", "speicher & cache", "speicherplatz",
        "stockage", "stockage et cache", "almacenamiento",
        "almacenamiento y caché", "archiviazione", "memoria",
        "depolama", "hafıza", "lagring",
        "حافظه", "فضای ذخیره‌سازی", "ذخیره‌سازی", "التخزين",
        "التخزين والذاكرة المؤقتة"
    )

    private val clearCacheLabels = setOf(
        "clear cache",
        "cache leeren",
        "cache löschen",
        "vider le cache",
        "borrar caché",
        "limpiar caché",
        "pulisci cache",
        "önbelleği temizle",
        "wyczyść pamięć podręczną",
        "vymazat mezipaměť",
        "حذف حافظه پنهان",
        "پاک کردن حافظه پنهان",
        "پاک‌کردن حافظه پنهان",
        "پاکسازی حافظه پنهان",
        "پاک‌سازی حافظه پنهان",
        "خالی کردن حافظه پنهان",
        "پاک کردن حافظه نهان",
        "پاکسازی کش",
        "مسح ذاكرة التخزين المؤقت",
        "مسح التخزين المؤقت",
        "limpar cache",
        "limpar a cache",
        "清除缓存",
        "キャッシュを削除",
        "Borrar caché",
        "Effacer le cache"
    )

    fun isAllowedSettingsPackage(packageName: String?): Boolean =
        packageName == "com.android.settings" ||
            packageName == "com.samsung.android.settings"

    fun isStorageLabel(value: CharSequence?): Boolean =
        normalize(value) in storageLabels

    fun isClearCacheLabel(value: CharSequence?): Boolean =
        normalize(value) in clearCacheLabels

    fun isClearDataLabel(value: CharSequence?): Boolean {
        val normalized = normalize(value)
        return normalized == "clear data" ||
            normalized == "clear storage" ||
            normalized == "data löschen" ||
            normalized == "daten löschen" ||
            normalized == "effacer les données" ||
            normalized == "borrar datos" ||
            normalized == "مسح البيانات" ||
            normalized == "پاک کردن داده‌ها"
    }

    private fun normalize(value: CharSequence?): String =
        value?.toString()?.trim()?.lowercase() ?: ""
}

internal data class AppCacheCleanupRunStatus(
    val active: Boolean,
    val selected: Int,
    val processed: Int,
    val verifiedReductions: Int,
    val clickedUnverified: Int,
    val skipped: Int,
    val freedBytes: Long
)

internal object AppCacheCleanupCoordinator {
    const val PREFS = "app-cache-automation"
    const val DISCLOSURE_ACCEPTED = "accessibility_disclosure_accepted"

    private const val KEY_QUEUE = "queue_json"
    private const val KEY_BEFORE = "before_json"
    private const val KEY_RESULTS = "results_json"
    private const val KEY_INDEX = "queue_index"
    private const val KEY_CURRENT = "current_package"
    private const val KEY_STAGE = "stage"
    private const val KEY_ACTIVE = "active"
    private const val KEY_APP_INFO_READY_AT = "app_info_ready_at_elapsed"

    fun isServiceEnabled(context: Context): Boolean {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ).orEmpty()
        val target = ComponentName(
            context,
            AppCacheCleanupAccessibilityService::class.java
        ).flattenToString()
        return enabled.split(':').any { it.equals(target, ignoreCase = true) }
    }

    fun start(context: Context, entries: List<InstalledAppCacheEntry>): Boolean {
        val selected = entries.filter { it.packageName.isNotBlank() }.distinctBy { it.packageName }
        if (selected.isEmpty() || !isServiceEnabled(context)) return false

        val queue = JSONArray()
        val before = JSONObject()
        selected.forEach { entry ->
            queue.put(entry.packageName)
            entry.cacheBytes?.let { before.put(entry.packageName, it) }
        }

        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val saved = prefs.edit()
            .putString(KEY_QUEUE, queue.toString())
            .putString(KEY_BEFORE, before.toString())
            .putString(KEY_RESULTS, "[]")
            .putInt(KEY_INDEX, 0)
            .putString(KEY_CURRENT, selected.first().packageName)
            .putString(KEY_STAGE, AppCacheCleanupAccessibilityService.STAGE_FIND_STORAGE)
            .putBoolean(KEY_ACTIVE, true)
            .commit()
        if (!saved) return false

        return runCatching {
            context.startActivity(appInfoIntent(context, selected.first().packageName))
            markAppInfoLaunch(context)
            true
        }.getOrElse {
            prefs.edit()
                .putBoolean(KEY_ACTIVE, false)
                .putString(KEY_STAGE, "START_FAILED")
                .commit()
            false
        }
    }

    fun appInfoIntent(context: Context, packageName: String): Intent =
        Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName")
        ).apply {
            if (context !is android.app.Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    fun cancel(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ACTIVE, false)
            .putString(KEY_STAGE, "STOPPED_BY_USER")
            .commit()
    }

    fun status(context: Context): AppCacheCleanupRunStatus {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val queue = runCatching {
            JSONArray(prefs.getString(KEY_QUEUE, "[]").orEmpty())
        }.getOrNull() ?: JSONArray()
        val results = runCatching {
            JSONArray(prefs.getString(KEY_RESULTS, "[]").orEmpty())
        }.getOrNull() ?: JSONArray()
        var verified = 0
        var tapped = 0
        var skipped = 0
        var freed = 0L
        for (index in 0 until results.length()) {
            val item = results.optJSONObject(index) ?: continue
            when (item.optString("outcome")) {
                "CACHE_REDUCED" -> {
                    verified++
                    freed += item.optLong("freed_bytes", 0L).coerceAtLeast(0L)
                }
                "CACHE_BUTTON_CLICKED_UNVERIFIED" -> tapped++
                else -> skipped++
            }
        }
        return AppCacheCleanupRunStatus(
            active = prefs.getBoolean(KEY_ACTIVE, false),
            selected = queue.length(),
            processed = results.length(),
            verifiedReductions = verified,
            clickedUnverified = tapped,
            skipped = skipped,
            freedBytes = freed
        )
    }

    internal fun appendResult(
        context: Context,
        packageName: String,
        outcome: String,
        beforeBytes: Long?,
        afterBytes: Long?
    ) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val results = runCatching {
            JSONArray(prefs.getString(KEY_RESULTS, "[]").orEmpty())
        }.getOrElse { JSONArray() }
        val freed = if (beforeBytes != null && afterBytes != null && beforeBytes > afterBytes) {
            beforeBytes - afterBytes
        } else 0L
        results.put(
            JSONObject()
                .put("package", packageName)
                .put("outcome", outcome)
                .put("before_bytes", beforeBytes ?: JSONObject.NULL)
                .put("after_bytes", afterBytes ?: JSONObject.NULL)
                .put("freed_bytes", freed)
                .put("at", System.currentTimeMillis())
        )
        prefs.edit().putString(KEY_RESULTS, results.toString()).commit()
    }

    internal fun queue(context: Context): JSONArray {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_QUEUE, "[]")
        return runCatching { JSONArray(raw) }.getOrElse { JSONArray() }
    }

    internal fun beforeBytes(context: Context, packageName: String): Long? {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_BEFORE, "{}")
        return runCatching {
            val values = JSONObject(raw)
            if (!values.has(packageName) || values.isNull(packageName)) null
            else values.optLong(packageName).takeIf { it >= 0L }
        }.getOrNull()
    }

    internal fun currentPackage(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_CURRENT, null)

    internal fun index(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_INDEX, 0)

    internal fun stage(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_STAGE, "") ?: ""

    internal fun isActive(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ACTIVE, false)

    internal fun setStage(context: Context, stage: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_STAGE, stage)
            .putLong("stage_started_elapsed", SystemClock.elapsedRealtime())
            .commit()
    }

    internal fun setCurrent(context: Context, index: Int, packageName: String, stage: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_INDEX, index)
            .putString(KEY_CURRENT, packageName)
            .putString(KEY_STAGE, stage)
            .putLong("stage_started_elapsed", SystemClock.elapsedRealtime())
            .putLong(KEY_APP_INFO_READY_AT, Long.MAX_VALUE)
            .commit()
    }

    internal fun complete(context: Context, finalStage: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ACTIVE, false)
            .putString(KEY_STAGE, finalStage)
            .commit()
    }

    internal fun markAppInfoLaunch(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_APP_INFO_READY_AT, SystemClock.elapsedRealtime() + APP_INFO_SETTLE_DELAY_MS)
            .commit()
    }

    internal fun isAppInfoReady(context: Context): Boolean =
        SystemClock.elapsedRealtime() >= context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getLong(KEY_APP_INFO_READY_AT, Long.MAX_VALUE)

    private const val APP_INFO_SETTLE_DELAY_MS = 1_000L
}

/**
 * Accessibility is restricted to Android Settings and two exact actions:
 * open the Storage section of the selected app, then tap only "Clear cache".
 */
class AppCacheCleanupAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var timeoutRunnable: Runnable? = null
    private var armedStageKey: String? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null || !AppCacheCleanupCoordinator.isActive(this)) return

        val eventPackage = event.packageName?.toString()
        if (!CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage(eventPackage)) return

        val root = rootInActiveWindow ?: return
        if (!CacheCleanupAccessibilityPolicy.isAllowedSettingsPackage(root.packageName?.toString())) return

        val packageName = AppCacheCleanupCoordinator.currentPackage(this) ?: return
        val stage = AppCacheCleanupCoordinator.stage(this)
        if (!AppCacheCleanupCoordinator.isAppInfoReady(this)) return
        if (!isExpectedAppInfoScreen(root, packageName)) {
            armTimeoutIfNeeded("$packageName:WAIT_EXPECTED_APP:$stage")
            return
        }
        when (stage) {
            STAGE_FIND_STORAGE -> {
                val key = "$packageName:$STAGE_FIND_STORAGE"
                armTimeoutIfNeeded(key)
                val target = findClickableExact(root, CacheCleanupAccessibilityPolicy::isStorageLabel)
                    ?: return
                clearTimeout()
                if (target.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    AppCacheCleanupCoordinator.setStage(this, STAGE_FIND_CLEAR_CACHE)
                    armTimeoutIfNeeded("$packageName:$STAGE_FIND_CLEAR_CACHE")
                } else {
                    finishCurrent("STORAGE_CONTROL_CLICK_FAILED")
                }
            }

            STAGE_FIND_CLEAR_CACHE -> {
                val key = "$packageName:$STAGE_FIND_CLEAR_CACHE"
                armTimeoutIfNeeded(key)
                val target = findClickableExact(root, CacheCleanupAccessibilityPolicy::isClearCacheLabel)
                    ?: return
                clearTimeout()
                if (target.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    AppCacheCleanupCoordinator.setStage(this, STAGE_VERIFY_CACHE)
                    verifyAfterClick(packageName)
                } else {
                    finishCurrent("CLEAR_CACHE_CLICK_FAILED")
                }
            }
        }
    }

    override fun onInterrupt() {
        if (AppCacheCleanupCoordinator.isActive(this)) {
            AppCacheCleanupCoordinator.complete(this, "INTERRUPTED")
        }
        clearTimeout()
    }

    override fun onDestroy() {
        clearTimeout()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun isExpectedAppInfoScreen(root: AccessibilityNodeInfo, packageName: String): Boolean {
        val expectedLabel = runCatching {
            @Suppress("DEPRECATION")
            packageManager.getApplicationInfo(packageName, 0)
                .loadLabel(packageManager)
                .toString()
                .trim()
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: return false

        fun visit(node: AccessibilityNodeInfo, depth: Int): Boolean {
            val textValues = listOfNotNull(
                node.text?.toString(),
                node.contentDescription?.toString()
            )
            if (textValues.any { it.trim().equals(expectedLabel, ignoreCase = true) }) return true
            if (depth >= 18) return false
            for (index in 0 until node.childCount) {
                val child = node.getChild(index) ?: continue
                if (visit(child, depth + 1)) return true
            }
            return false
        }
        return visit(root, 0)
    }

    private fun findClickableExact(
        root: AccessibilityNodeInfo,
        matches: (CharSequence?) -> Boolean
    ): AccessibilityNodeInfo? {
        fun visit(node: AccessibilityNodeInfo, depth: Int): AccessibilityNodeInfo? {
            val exactText = matches(node.text) || matches(node.contentDescription)
            if (exactText) {
                var clickable: AccessibilityNodeInfo? = node
                repeat(5) {
                    if (clickable?.isClickable == true) return clickable
                    clickable = clickable?.parent
                }
            }
            if (depth >= 18) return null
            for (index in 0 until node.childCount) {
                val child = node.getChild(index) ?: continue
                val found = visit(child, depth + 1)
                if (found != null) return found
            }
            return null
        }
        return visit(root, 0)
    }

    private fun armTimeoutIfNeeded(key: String) {
        if (armedStageKey == key) return
        clearTimeout()
        armedStageKey = key
        val expectedPackage = AppCacheCleanupCoordinator.currentPackage(this) ?: return
        val expectedStage = AppCacheCleanupCoordinator.stage(this)
        timeoutRunnable = Runnable {
            if (!AppCacheCleanupCoordinator.isActive(this)) return@Runnable
            if (AppCacheCleanupCoordinator.currentPackage(this) != expectedPackage) return@Runnable
            if (AppCacheCleanupCoordinator.stage(this) != expectedStage) return@Runnable
            val outcome = if (expectedStage == STAGE_FIND_STORAGE) {
                "STORAGE_SECTION_NOT_FOUND"
            } else {
                "CLEAR_CACHE_CONTROL_NOT_FOUND"
            }
            finishCurrent(outcome)
        }.also { handler.postDelayed(it, STAGE_TIMEOUT_MS) }
    }

    private fun clearTimeout() {
        timeoutRunnable?.let(handler::removeCallbacks)
        timeoutRunnable = null
        armedStageKey = null
    }

    private fun verifyAfterClick(packageName: String) {
        serviceScope.launch {
            val before = AppCacheCleanupCoordinator.beforeBytes(
                this@AppCacheCleanupAccessibilityService,
                packageName
            )
            var after: Long? = null
            var attempt = 0
            while (attempt < 4) {
                delay(750L)
                if (!AppCacheCleanupCoordinator.isActive(this@AppCacheCleanupAccessibilityService)) return@launch
                if (AppCacheCleanupCoordinator.currentPackage(this@AppCacheCleanupAccessibilityService) != packageName) return@launch
                after = withContext(Dispatchers.IO) { readCacheBytes(packageName) }
                if (before != null && after != null && after < before) break
                attempt += 1
            }
            val outcome = if (before != null && after != null && after < before) {
                "CACHE_REDUCED"
            } else {
                "CACHE_BUTTON_CLICKED_UNVERIFIED"
            }
            finishCurrent(outcome, before, after)
        }
    }

    private fun readCacheBytes(packageName: String): Long? = runCatching {
        val packageManager = packageManager
        val applicationInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getApplicationInfo(
                packageName,
                android.content.pm.PackageManager.ApplicationInfoFlags.of(0L)
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getApplicationInfo(packageName, 0)
        }
        val storageStats = getSystemService(StorageStatsManager::class.java) ?: return null
        val volume = applicationInfo.storageUuid ?: StorageManager.UUID_DEFAULT
        storageStats.queryStatsForPackage(
            volume,
            packageName,
            Process.myUserHandle()
        ).cacheBytes.coerceAtLeast(0L)
    }.getOrNull()

    private fun finishCurrent(outcome: String, before: Long? = null, after: Long? = null) {
        clearTimeout()
        val packageName = AppCacheCleanupCoordinator.currentPackage(this) ?: return
        AppCacheCleanupCoordinator.appendResult(this, packageName, outcome, before, after)

        val queue = AppCacheCleanupCoordinator.queue(this)
        val nextIndex = AppCacheCleanupCoordinator.index(this) + 1
        if (nextIndex >= queue.length()) {
            AppCacheCleanupCoordinator.complete(this, "COMPLETED")
            handler.postDelayed({
                runCatching {
                    startActivity(
                        Intent(this, MainActivity::class.java).addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or
                                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP
                        )
                    )
                }
            }, 500L)
            return
        }

        val nextPackage = queue.optString(nextIndex)
        if (nextPackage.isBlank()) {
            AppCacheCleanupCoordinator.complete(this, "QUEUE_INVALID")
            return
        }
        AppCacheCleanupCoordinator.setCurrent(
            this,
            nextIndex,
            nextPackage,
            STAGE_FIND_STORAGE
        )
        handler.postDelayed({
            if (!AppCacheCleanupCoordinator.isActive(this)) return@postDelayed
            runCatching {
                startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:$nextPackage")
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
                AppCacheCleanupCoordinator.markAppInfoLaunch(this)
            }.onFailure {
                finishCurrent("APP_INFO_OPEN_FAILED")
            }
        }, 650L)
    }

    companion object {
        const val STAGE_FIND_STORAGE = "FIND_STORAGE"
        const val STAGE_FIND_CLEAR_CACHE = "FIND_CLEAR_CACHE"
        const val STAGE_VERIFY_CACHE = "VERIFY_CACHE"
        private const val STAGE_TIMEOUT_MS = 9_000L
    }
}
