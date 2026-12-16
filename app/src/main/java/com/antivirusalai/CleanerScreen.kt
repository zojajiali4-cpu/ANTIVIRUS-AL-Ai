package com.antivirusalai

import android.app.Activity
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.documentfile.provider.DocumentFile
import com.antivirusalai.engine.DeviceScanEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale

private val CleanerTextPrimary = Color(0xFFF3F7FC)
private val CleanerTextSecondary = Color(0xFFB9ADC9)
private val CleanerSurface = Color(0xFF211437)
private val CleanerSurfaceSoft = Color(0xFF2B1948)
private val CleanerSuccess = Color(0xFF58D99A)
private val CleanerWarning = Color(0xFFF2C66D)
private val CleanerAccent = Color(0xFFB98BFF)
private val CleanerDanger = Color(0xFFFF718C)

private const val CLEANER_MAX_FILES = 50_000
private const val CLEANER_MAX_DIRECTORIES = 15_000
private const val CLEANER_MAX_DEPTH = 32
private const val CLEANER_MAX_CANDIDATES = 1_500
private const val CLEANER_QUICK_MAX_FILES = 12_000
private const val CLEANER_QUICK_MAX_DIRECTORIES = 2_500
private const val CLEANER_QUICK_MAX_DEPTH = 8
private const val CLEANER_HASH_BUDGET_BYTES = 256L * 1024L * 1024L
private const val CLEANER_MAX_HASH_FILE_BYTES = 32L * 1024L * 1024L
private const val CLEANER_LARGE_FILE_BYTES = 100L * 1024L * 1024L
private const val CLEANER_PREVIEW_COUNT = 60

private fun cleanerTr(fa: Boolean, persian: String, english: String) =
    if (fa) persian else english

private enum class CleanerReason {
    TEMPORARY, DUPLICATE, LARGE, REVIEW
}

private data class CleanerItem(
    val id: String,
    val name: String,
    val location: String,
    val size: Long,
    val reasons: Set<CleanerReason>,
    val filePath: String? = null,
    val uri: Uri? = null,
    val lastModifiedMillis: Long = 0L
)

private data class CleanerScannableFile(
    val id: String,
    val name: String,
    val location: String,
    val size: Long,
    val file: File? = null,
    val uri: Uri? = null,
    val lastModifiedMillis: Long = 0L
)

private data class CleanerHashResult(
    val sha256: String?,
    val bytesRead: Long
)

private data class CleanerScanResult(
    val filesScanned: Int,
    val directoriesScanned: Int,
    val totalBytes: Long,
    val candidates: List<CleanerItem>,
    val truncated: Boolean,
    val issues: Int,
    val duplicateBytesChecked: Long
)

private data class CleanerStorageStats(
    val totalBytes: Long,
    val availableBytes: Long
)

@Composable
fun CleanerScreen(fa: Boolean, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var hasBroadAccess by remember { mutableStateOf(hasCleanerBroadAccess(context)) }
    var selectedTreeUri by remember { mutableStateOf<Uri?>(null) }
    var scanResult by remember { mutableStateOf<CleanerScanResult?>(null) }
    var selectedIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var scanning by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var showDeleteConfirmation by remember { mutableStateOf(false) }
    var cacheBytesCleared by remember { mutableStateOf<Long?>(null) }
    var cacheBytesEstimate by remember { mutableStateOf<Long?>(null) }
    var showCacheConfirmation by remember { mutableStateOf(false) }
    var storageStatsRevision by remember { mutableStateOf(0) }
    var message by remember { mutableStateOf<String?>(null) }
    var visibleLimit by remember { mutableStateOf(CLEANER_PREVIEW_COUNT) }
    var globalCacheClearPending by remember { mutableStateOf(false) }
    var globalCacheBytesBefore by remember { mutableStateOf<Long?>(null) }
    var globalCacheBytesCleared by remember { mutableStateOf<Long?>(null) }
    var appCacheConsent by remember {
        mutableStateOf(
            context.getSharedPreferences("alai-privacy-consent", Context.MODE_PRIVATE)
                .getBoolean("per_app_cache_inventory_consent", false)
        )
    }
    var showAppCacheConsent by remember { mutableStateOf(false) }
    var hasUsageStatsAccess by remember { mutableStateOf(InstalledAppCacheInventory.hasUsageAccess(context)) }
    var appCacheEntries by remember { mutableStateOf<List<InstalledAppCacheEntry>>(emptyList()) }
    var appCacheSelectedPackages by remember { mutableStateOf<Set<String>>(emptySet()) }
    var appCacheSearch by remember { mutableStateOf("") }
    var appCacheLoading by remember { mutableStateOf(false) }
    var appCacheLoaded by remember { mutableStateOf(false) }
    var appCacheSelectionInitialized by remember { mutableStateOf(false) }
    var ownAppCacheEstimate by remember { mutableStateOf(0L) }
    var cacheRefreshAfterRun by remember { mutableStateOf(false) }
    var appCacheMessage by remember { mutableStateOf<String?>(null) }
    var showCacheAutomationDisclosure by remember { mutableStateOf(false) }
    var cacheAutomationAccepted by remember {
        mutableStateOf(
            context.getSharedPreferences(
                AppCacheCleanupCoordinator.PREFS,
                Context.MODE_PRIVATE
            ).getBoolean(AppCacheCleanupCoordinator.DISCLOSURE_ACCEPTED, false)
        )
    }
    var cacheAutomationEnabled by remember {
        mutableStateOf(AppCacheCleanupCoordinator.isServiceEnabled(context))
    }
    var cacheAutomationStatus by remember {
        mutableStateOf(AppCacheCleanupCoordinator.status(context))
    }

    val globalCacheClearLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val after = readCleanerStorageStats()?.availableBytes
            val before = globalCacheBytesBefore
            globalCacheBytesCleared = if (after != null && before != null && after >= before) after - before else null
            message = if (fa) {
                val freed = globalCacheBytesCleared
                if (freed != null) "اندروید پاکسازی کش برنامه‌ها را تأیید کرد؛ افزایش فضای آزاد اندازه‌گیری‌شده: ${formatCleanerBytes(freed)}."
                else "اندروید پاکسازی کش برنامه‌ها را تأیید کرد؛ مقدار فضای آزاد قابل اندازه‌گیری نبود."
            } else {
                val freed = globalCacheBytesCleared
                if (freed != null) "Android confirmed app-cache cleanup; measured increase in free space: ${formatCleanerBytes(freed)}."
                else "Android confirmed app-cache cleanup; freed space could not be measured."
            }
        } else {
            globalCacheBytesCleared = null
            message = cleanerTr(fa, "پاکسازی کش توسط کاربر لغو شد یا Android آن را کامل نکرد.",
                "Cache cleanup was cancelled or Android did not complete it.")
        }
        globalCacheClearPending = false
        if (result.resultCode == Activity.RESULT_OK && appCacheConsent && hasUsageStatsAccess) {
            appCacheLoaded = false
        }
    }

    val settingsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        hasBroadAccess = hasCleanerBroadAccess(context)
        if (hasBroadAccess && globalCacheClearPending) {
            globalCacheClearPending = false
            globalCacheBytesCleared = null
            globalCacheBytesBefore = readCleanerStorageStats()?.availableBytes
            globalCacheClearLauncher.launch(Intent(StorageManager.ACTION_CLEAR_APP_CACHE))
        } else if (globalCacheClearPending) {
            globalCacheClearPending = false
            message = cleanerTr(fa, "دسترسی مدیریت همه فایل‌ها فعال نشد؛ کش برنامه‌ها پاک نشد.",
                "All-files access was not enabled; app caches were not cleared.")
        } else {
            message = if (hasBroadAccess) {
                cleanerTr(fa, "دسترسی حافظه فعال شد. اکنون می‌توانی حافظهٔ مشترک را بررسی کنی.",
                    "Storage access granted. Shared storage can now be inspected.")
            } else {
                cleanerTr(fa, "دسترسی فعال نشد؛ می‌توانی یک پوشه را جداگانه انتخاب کنی.",
                    "Access was not granted. You can still choose an individual folder.")
            }
        }
    }

    suspend fun refreshPerAppCacheInventory() {
        appCacheLoading = true
        appCacheMessage = null
        try {
            val loadedEntries = InstalledAppCacheInventory.load(context.applicationContext)
            appCacheEntries = loadedEntries
            if (!appCacheSelectionInitialized) {
                // Default to the measured caches shown in the list. Deletion
                // still requires a separate, explicit user-started action.
                appCacheSelectedPackages = loadedEntries
                    .filter { (it.cacheBytes ?: 0L) > 0L }
                    .map { it.packageName }
                    .toSet()
                appCacheSelectionInitialized = true
            } else {
                appCacheSelectedPackages = appCacheSelectedPackages.intersect(
                    loadedEntries.map { it.packageName }.toSet()
                )
            }
            appCacheLoaded = true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            appCacheLoaded = false
            appCacheMessage = when (error.message) {
                "USAGE_ACCESS_NOT_GRANTED" -> cleanerTr(fa, "دسترسی آمار مصرف برنامه‌ها فعال نیست.", "Usage access is not enabled.")
                else -> error.message ?: cleanerTr(fa, "فهرست حجم کش برنامه‌ها خوانده نشد.", "Could not read installed-app cache statistics.")
            }
        } finally {
            appCacheLoading = false
        }
    }

    val usageAccessLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        hasUsageStatsAccess = InstalledAppCacheInventory.hasUsageAccess(context)
        if (hasUsageStatsAccess && appCacheConsent) {
            appCacheLoaded = false
        } else if (!hasUsageStatsAccess) {
            appCacheMessage = cleanerTr(fa, "دسترسی Usage Access فعال نشد؛ اندازه کش برنامه‌ها قابل خواندن نیست.",
                "Usage Access was not enabled; per-app cache sizes cannot be read.")
        }
    }

    fun openAccessibilitySettings() {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }.onFailure {
            appCacheMessage = cleanerTr(
                fa,
                "تنظیمات دسترس‌پذیری Android باز نشد.",
                "Android Accessibility settings could not be opened."
            )
        }
    }

    fun openOwnAppInfoForRestrictedSettings() {
        runCatching {
            context.startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + context.packageName)
                )
            )
        }.onFailure {
            appCacheMessage = cleanerTr(
                fa,
                "صفحه اطلاعات ANTIVIRUS AL AI باز نشد.",
                "ANTIVIRUS AL AI App Info could not be opened."
            )
        }
    }

    fun startSelectedCacheQueue() {
        val selected = appCacheEntries.filter {
            appCacheSelectedPackages.contains(it.packageName)
        }
        if (selected.isEmpty()) {
            appCacheMessage = cleanerTr(
                fa,
                "ابتدا حداقل یک برنامه را انتخاب کن.",
                "Select at least one app first."
            )
            return
        }
        if (!cacheAutomationAccepted) {
            showCacheAutomationDisclosure = true
            return
        }
        cacheAutomationEnabled = AppCacheCleanupCoordinator.isServiceEnabled(context)
        if (!cacheAutomationEnabled) {
            appCacheMessage = cleanerTr(
                fa,
                "سرویس پاک‌سازی هنوز در تنظیمات Android روشن نشده است.",
                "The cache-cleanup service is not enabled in Android Settings."
            )
            openAccessibilitySettings()
            return
        }
        val started = AppCacheCleanupCoordinator.start(context, selected)
        cacheAutomationStatus = AppCacheCleanupCoordinator.status(context)
        cacheRefreshAfterRun = started
        appCacheMessage = if (started) {
            cleanerTr(
                fa,
                "پاک‌سازی انتخابی شروع شد. فقط دکمهٔ دقیق Clear cache در تنظیمات برنامه‌های انتخاب‌شده لمس می‌شود.",
                "Selected-app cleanup started. Only the exact Clear cache control is tapped in the selected apps' Android Settings pages."
            )
        } else {
            cleanerTr(
                fa,
                "شروع پاک‌سازی ممکن نشد؛ وضعیت دسترس‌پذیری و انتخاب برنامه‌ها را بررسی کن.",
                "Could not start cleanup; check Accessibility status and the selected app list."
            )
        }
    }

    LaunchedEffect(Unit) {
        ownAppCacheEstimate = withContext(Dispatchers.IO) {
            estimateOwnAppCache(context.applicationContext)
        }
        while (true) {
            cacheAutomationEnabled = AppCacheCleanupCoordinator.isServiceEnabled(context)
            val latestStatus = AppCacheCleanupCoordinator.status(context)
            cacheAutomationStatus = latestStatus
            if (cacheRefreshAfterRun && !latestStatus.active) {
                cacheRefreshAfterRun = false
                if (appCacheConsent && hasUsageStatsAccess) refreshPerAppCacheInventory()
            }
            delay(900L)
        }
    }

    val folderPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            val persisted = runCatching {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }.isSuccess
            selectedTreeUri = uri
            scanResult = null
            selectedIds = emptySet()
            message = if (persisted) {
                cleanerTr(fa, "پوشه انتخاب شد. با اسکن، فایل‌های داخل آن بررسی می‌شوند.",
                    "Folder selected. Start a scan to inspect its files.")
            } else {
                cleanerTr(fa, "پوشه انتخاب شد، اما نگه‌داشتن دسترسی پایدار ممکن نشد. اسکن را همین حالا اجرا کن.",
                    "Folder selected, but persistent access could not be retained. Run the scan now.")
            }
        }
    }

    val selectedBytes = scanResult?.candidates
        ?.filter { selectedIds.contains(it.id) }
        ?.fold(0L) { total, item -> CleanerPolicy.saturatedAdd(total, item.size) } ?: 0L
    val knownAppCacheBytes = appCacheEntries.fold(0L) { total, entry ->
        CleanerPolicy.saturatedAdd(total, entry.cacheBytes ?: 0L)
    }
    val selectedAppCacheBytes = appCacheEntries
        .filter { appCacheSelectedPackages.contains(it.packageName) }
        .fold(0L) { total, entry ->
            CleanerPolicy.saturatedAdd(total, entry.cacheBytes ?: 0L)
        }
    val safeBulkSelectionIds = scanResult?.candidates
        ?.filter { item ->
            (CleanerReason.TEMPORARY in item.reasons || CleanerReason.DUPLICATE in item.reasons) &&
                CleanerReason.LARGE !in item.reasons &&
                CleanerReason.REVIEW !in item.reasons
        }
        ?.map { it.id }
        ?.toSet()
        ?: emptySet()
    val storageStats = remember(hasBroadAccess, storageStatsRevision) {
        if (hasBroadAccess) readCleanerStorageStats() else null
    }

    fun startScan(deepScan: Boolean = false) {
        if (scanning || deleting) return
        scope.launch {
            scanning = true
            message = null
            scanResult = null
            selectedIds = emptySet()
            visibleLimit = CLEANER_PREVIEW_COUNT
            try {
                val result = withContext(Dispatchers.IO) {
                    if (hasBroadAccess) scanSharedStorage(context, quick = !deepScan)
                    else {
                        val tree = selectedTreeUri
                        if (tree != null) scanSelectedTree(context, tree, compareDuplicates = deepScan)
                        else CleanerScanResult(0, 0, 0L, emptyList(), false, 0, 0L)
                    }
                }
                scanResult = result
                // Deliberately select nothing automatically. Every deletion is an explicit user choice.
                selectedIds = emptySet()
                message = if (result.truncated) {
                    cleanerTr(fa,
                        "بررسی ناقص است؛ به‌دلیل محدودیت ایمنی یا دسترسی، همه مسیرها بررسی نشده‌اند.",
                        "The scan is partial; safety or access limits prevented every path from being inspected.")
                } else {
                    cleanerTr(fa, "بررسی کامل شد. موارد پیشنهادی را بازبینی کن.",
                        "Inspection completed. Review the suggested items.")
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                message = error.message ?: cleanerTr(fa, "اسکن حافظه انجام نشد.", "Storage inspection failed.")
            } finally {
                scanning = false
            }
        }
    }

    LaunchedEffect(hasBroadAccess, selectedTreeUri) {
        if ((hasBroadAccess || selectedTreeUri != null) && scanResult == null && !scanning) {
            startScan()
        }
    }
    LaunchedEffect(appCacheConsent, hasUsageStatsAccess, appCacheLoaded) {
        if (appCacheConsent && hasUsageStatsAccess && !appCacheLoaded && !appCacheLoading) {
            refreshPerAppCacheInventory()
        }
    }

    val activityTitle = when {
        scanning -> cleanerTr(fa, "در حال بررسی فایل‌های قابل‌دسترسی…", "Inspecting accessible files…")
        deleting -> cleanerTr(fa, "در حال پاک‌سازی فایل‌های انتخاب‌شده…", "Cleaning selected files…")
        appCacheLoading -> cleanerTr(fa, "در حال دریافت اطلاعات Cache برنامه‌ها…", "Loading app-cache information…")
        globalCacheClearPending -> cleanerTr(fa, "در انتظار تکمیل پاک‌سازی توسط Android…", "Waiting for Android to complete cache cleanup…")
        else -> null
    }

    Column(verticalArrangement = Arrangement.spacedBy(13.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CleanerHeroIcon()
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(cleanerTr(fa, "پاک‌سازی هوشمند حافظه", "Smart Storage Cleaner"),
                    color = CleanerTextPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text(cleanerTr(fa, "بررسی فضای ذخیره‌سازی و پیشنهاد موارد قابل بازبینی",
                    "Inspect storage and review cleanup candidates"),
                    color = CleanerTextSecondary, fontSize = 11.sp)
            }
        }

        activityTitle?.let { title ->
            CleanerFileActivityIndicator(fa = fa, title = title)
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = CleanerSurface),
            shape = RoundedCornerShape(20.dp)
        ) {
            Column(
                Modifier.fillMaxWidth().padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Text(
                    cleanerTr(fa, "فضای قابل آزادسازی", "Potentially recoverable space"),
                    color = CleanerTextSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    if (appCacheLoaded) formatCleanerBytes(selectedAppCacheBytes) else "—",
                    color = CleanerDanger,
                    fontSize = 39.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    when {
                        !appCacheConsent -> cleanerTr(
                            fa,
                            "برای محاسبه کش برنامه‌ها، اجازه محلی لازم است.",
                            "Local consent is needed to calculate app-cache sizes."
                        )
                        !hasUsageStatsAccess -> cleanerTr(
                            fa,
                            "برای محاسبه دقیق کش برنامه‌ها، Usage Access را فعال کن.",
                            "Enable Usage Access to measure app caches accurately."
                        )
                        !appCacheLoaded -> cleanerTr(
                            fa,
                            "در حال خواندن آمار واقعی کش برنامه‌ها…",
                            "Reading Android's app-cache statistics…"
                        )
                        else -> cleanerTr(
                            fa,
                            "کش انتخاب‌شده: ${formatCleanerBytes(selectedAppCacheBytes)} از ${formatCleanerBytes(knownAppCacheBytes)}  •  Cache خود AL AI: ${formatCleanerBytes(ownAppCacheEstimate)}",
                            "Selected app caches: ${formatCleanerBytes(selectedAppCacheBytes)} of ${formatCleanerBytes(knownAppCacheBytes)}  •  AL AI cache: ${formatCleanerBytes(ownAppCacheEstimate)}"
                        )
                    },
                    color = CleanerTextSecondary,
                    fontSize = 10.sp
                )
                Button(
                    onClick = {
                        when {
                            !appCacheConsent -> showAppCacheConsent = true
                            !hasUsageStatsAccess -> runCatching {
                                usageAccessLauncher.launch(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                            }.onFailure {
                                appCacheMessage = cleanerTr(fa, "تنظیمات Usage Access باز نشد.", "Could not open Usage Access settings.")
                            }
                            !appCacheLoaded -> scope.launch { refreshPerAppCacheInventory() }
                            else -> startSelectedCacheQueue()
                        }
                    },
                    enabled = !scanning && !deleting && !appCacheLoading,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = CleanerSuccess,
                        contentColor = Color.White
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        when {
                            appCacheLoaded && selectedAppCacheBytes > 0L ->
                                cleanerTr(fa, "CLEAN (${formatCleanerBytes(selectedAppCacheBytes)})",
                                    "CLEAN (${formatCleanerBytes(selectedAppCacheBytes)})")
                            appCacheLoaded -> cleanerTr(fa, "کش قابل پاک‌سازی انتخاب نشده", "No app cache selected")
                            else -> cleanerTr(fa, "محاسبه و پاک‌سازی Cache برنامه‌ها", "Calculate and clean app caches")
                        }
                    )
                }
                if (appCacheLoaded) {
                    Text(
                        cleanerTr(
                            fa,
                            "${appCacheEntries.size} برنامه بررسی شد • ${appCacheSelectedPackages.size} برنامه انتخاب شده",
                            "${appCacheEntries.size} apps checked • ${appCacheSelectedPackages.size} selected"
                        ),
                        color = CleanerSuccess,
                        fontSize = 10.sp
                    )
                } else if (appCacheConsent && hasUsageStatsAccess) {
                    Text(
                        cleanerTr(fa, "فهرست کش در حال آماده‌سازی است…", "App-cache inventory is being prepared…"),
                        color = CleanerWarning,
                        fontSize = 10.sp
                    )
                }
            }
        }

        Card(colors = CardDefaults.cardColors(containerColor = CleanerSurface)) {
            Column(
                Modifier.fillMaxWidth().padding(15.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(cleanerTr(fa, "دسترسی حافظهٔ مشترک", "Shared storage access"),
                        color = CleanerTextPrimary, fontWeight = FontWeight.SemiBold)
                    Surface(
                        color = if (hasBroadAccess) CleanerSuccess.copy(alpha = 0.16f)
                        else CleanerWarning.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(30.dp)
                    ) {
                        Text(
                            if (hasBroadAccess) cleanerTr(fa, "فعال", "GRANTED")
                            else cleanerTr(fa, "محدود", "LIMITED"),
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            color = if (hasBroadAccess) CleanerSuccess else CleanerWarning,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
                Text(
                    when {
                        hasBroadAccess -> cleanerTr(
                            fa,
                            "دسترسی همهٔ فایل‌ها فعال است. فایل‌های قابل‌دسترسی در حافظهٔ مشترک و رسانه‌ها بررسی می‌شوند؛ پوشه‌های خصوصی برنامه‌های دیگر و Android/data و Android/obb قابل‌دسترسی نیستند.",
                            "All files access is enabled. Accessible shared-storage files and media are inspected; other apps' private folders and Android/data and Android/obb remain inaccessible."
                        )
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> cleanerTr(
                            fa,
                            "برای بررسی گسترده، دسترسی ویژهٔ «مدیریت همهٔ فایل‌ها» را از تنظیمات Android فعال کن. این مجوز به داده‌های خصوصی برنامه‌های دیگر دسترسی نمی‌دهد.",
                            "For a wider scan, enable Android's special All files access. This does not expose other apps' private data."
                        )
                        else -> cleanerTr(
                            fa,
                            "در این نسخهٔ Android، پوشه‌ها را از انتخاب‌گر رسمی فایل انتخاب کن. فقط همان پوشه‌های انتخاب‌شده قابل بررسی و پاکسازی هستند.",
                            "On this Android version, choose folders with the system file picker. Only selected folders can be inspected and cleaned."
                        )
                    },
                    color = CleanerTextSecondary, fontSize = 11.sp, lineHeight = 16.sp
                )
                if (!hasBroadAccess && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    Button(
                        onClick = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                val appSettings = Intent(
                                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                                    Uri.parse("package:${context.packageName}")
                                )
                                try {
                                    settingsLauncher.launch(appSettings)
                                } catch (_: Exception) {
                                    settingsLauncher.launch(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(cleanerTr(fa, "فعال‌سازی دسترسی حافظه", "Enable storage access"))
                    }
                } else {
                    Button(
                        onClick = { startScan() },
                        enabled = !scanning && !deleting,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(cleanerTr(fa, "اسکن سریع فایل‌های قابل بررسی", "Quick cleanup scan"))
                    }
                    TextButton(
                        onClick = { startScan(deepScan = true) },
                        enabled = !scanning && !deleting,
                        modifier = Modifier.align(Alignment.End)
                    ) {
                        Text(
                            cleanerTr(fa, "بررسی گسترده‌تر و فایل‌های تکراری", "Deeper inspection and duplicate checks"),
                            color = CleanerAccent,
                            fontSize = 10.sp
                        )
                    }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && hasBroadAccess) {
                    TextButton(
                        onClick = {
                            val intent = Intent(
                                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                                Uri.parse("package:${context.packageName}")
                            )
                            runCatching { settingsLauncher.launch(intent) }
                        },
                        modifier = Modifier.align(Alignment.End)
                    ) { Text(cleanerTr(fa, "مدیریت مجوز", "Manage access"), color = CleanerAccent) }
                }
                if (storageStats != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "کل حافظه", "Total"),
                            formatCleanerBytes(storageStats.totalBytes)
                        )
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "فضای آزاد", "Available"),
                            formatCleanerBytes(storageStats.availableBytes)
                        )
                    }
                }
            }
        }

        if (!hasBroadAccess) {
            Card(colors = CardDefaults.cardColors(containerColor = CleanerSurfaceSoft)) {
                Column(
                    Modifier.fillMaxWidth().padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(cleanerTr(fa, "بررسی یک پوشه بدون دسترسی گسترده",
                        "Inspect a folder without broad access"),
                        color = CleanerTextPrimary, fontWeight = FontWeight.SemiBold)
                    Text(
                        selectedTreeUri?.lastPathSegment
                            ?: cleanerTr(fa, "می‌توانی Downloads، تصاویر یا پوشهٔ دلخواه را انتخاب کنی.",
                                "Choose Downloads, Pictures, or another folder."),
                        color = CleanerTextSecondary, fontSize = 11.sp
                    )
                    OutlinedButton(
                        onClick = { folderPicker.launch(null) },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(cleanerTr(fa, "انتخاب پوشه", "Choose folder")) }
                    Button(
                        onClick = { startScan() },
                        enabled = selectedTreeUri != null && !scanning && !deleting,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(cleanerTr(fa, "اسکن پوشهٔ انتخابی", "Scan selected folder")) }
                }
            }
        }

        Card(colors = CardDefaults.cardColors(containerColor = CleanerSurface)) {
            Column(
                Modifier.fillMaxWidth().padding(15.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(cleanerTr(fa, "حافظهٔ موقت برنامه", "App temporary cache"),
                    color = CleanerTextPrimary, fontWeight = FontWeight.SemiBold)
                Text(
                    cleanerTr(fa,
                        "این گزینه فقط Cache خود ANTIVIRUS AL AI را پاک می‌کند؛ تنظیمات، قرنطینه و گزارش‌ها حفظ می‌شوند.",
                        "This clears only ANTIVIRUS AL AI's own cache. Settings, quarantine and scan reports are preserved."),
                    color = CleanerTextSecondary, fontSize = 11.sp, lineHeight = 16.sp
                )
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            deleting = true
                            val estimate = withContext(Dispatchers.IO) {
                                estimateOwnAppCache(context)
                            }
                            deleting = false
                            cacheBytesEstimate = estimate
                            if (estimate > 0L) {
                                showCacheConfirmation = true
                            } else {
                                message = cleanerTr(fa, "Cache موقتی برای پاک‌سازی پیدا نشد.",
                                    "No temporary app cache was found to clear.")
                            }
                        }
                    },
                    enabled = !scanning && !deleting,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(cleanerTr(fa, "بررسی و پاک‌سازی Cache", "Review and clear app cache")) }
                cacheBytesCleared?.let {
                    Text(
                        cleanerTr(fa, "حجم پاک‌شده: ${formatCleanerBytes(it)}",
                            "Estimated cleared: ${formatCleanerBytes(it)}"),
                        color = CleanerSuccess, fontSize = 11.sp
                    )
                }
            }
        }

        Card(colors = CardDefaults.cardColors(containerColor = CleanerSurface)) {
            Column(
                Modifier.fillMaxWidth().padding(15.dp),
                verticalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Text(
                    cleanerTr(fa, "انتخاب برنامه‌ها برای پاک‌سازی کش", "Select apps to clear their cache"),
                    color = CleanerTextPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    cleanerTr(
                        fa,
                        "حجم کش هر برنامه با آمار Android خوانده می‌شود. برای برنامه‌های انتخاب‌شده، سرویس دسترس‌پذیری که جداگانه فعال کرده‌ای فقط کنترل دقیق Clear cache را در تنظیمات Android لمس می‌کند و سپس اندازهٔ کش را دوباره بررسی می‌کند.",
                        "Each app's cache size is read from Android's storage statistics. For selected apps, the separately enabled Accessibility service taps only the exact Clear cache control in Android Settings and then checks the reported cache size again."
                    ),
                    color = CleanerTextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )

                if (!appCacheConsent) {
                    Button(
                        onClick = { showAppCacheConsent = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(cleanerTr(fa, "اجازه مشاهده فهرست و حجم کش برنامه‌ها", "Allow app list and cache-size access"))
                    }
                } else if (!hasUsageStatsAccess) {
                    Button(
                        onClick = {
                            runCatching {
                                usageAccessLauncher.launch(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                            }.onFailure {
                                appCacheMessage = cleanerTr(fa, "تنظیمات Usage Access باز نشد.", "Could not open Usage Access settings.")
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(cleanerTr(fa, "فعال‌سازی دسترسی آمار مصرف برنامه‌ها", "Enable app storage statistics access"))
                    }
                    Text(
                        cleanerTr(
                            fa,
                            "این دسترسی ویژه را باید خودت در تنظیمات Android برای ANTIVIRUS AL AI فعال کنی. برنامه فقط نام و حجم کش را محلی می‌خواند.",
                            "You must enable this special access for ANTIVIRUS AL AI in Android Settings. The app reads names and cache sizes locally only."
                        ),
                        color = CleanerWarning,
                        fontSize = 10.sp
                    )
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        OutlinedButton(
                            onClick = { scope.launch { refreshPerAppCacheInventory() } },
                            enabled = !appCacheLoading,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(
                                if (appCacheLoading) cleanerTr(fa, "در حال خواندن…", "Loading…")
                                else cleanerTr(fa, "به‌روزرسانی فهرست", "Refresh app list")
                            )
                        }
                        TextButton(
                            onClick = {
                                appCacheConsent = false
                                context.getSharedPreferences("alai-privacy-consent", Context.MODE_PRIVATE)
                                    .edit().putBoolean("per_app_cache_inventory_consent", false).apply()
                                appCacheEntries = emptyList()
                                appCacheSelectedPackages = emptySet()
                                appCacheLoaded = false
                                appCacheSelectionInitialized = false
                                appCacheMessage = cleanerTr(fa, "رضایت لغو شد.", "Consent revoked.")
                            }
                        ) {
                            Text(cleanerTr(fa, "لغو رضایت", "Revoke consent"), color = CleanerAccent)
                        }
                    }
                    if (appCacheEntries.isEmpty() && !appCacheLoading) {
                        Button(
                            onClick = { scope.launch { refreshPerAppCacheInventory() } },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(cleanerTr(fa, "خواندن برنامه‌های نصب‌شده", "Load installed apps"))
                        }
                    }
                    if (appCacheEntries.isNotEmpty()) {
                        OutlinedTextField(
                            value = appCacheSearch,
                            onValueChange = { appCacheSearch = it },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                            label = { Text(cleanerTr(fa, "جستجوی برنامه", "Search apps")) }
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            TextButton(
                                onClick = {
                                    appCacheSelectedPackages = appCacheEntries
                                        .filter { (it.cacheBytes ?: 0L) > 0L }
                                        .map { it.packageName }
                                        .toSet()
                                }
                            ) { Text(cleanerTr(fa, "انتخاب برنامه‌های دارای کش", "Select apps with cache")) }
                            TextButton(onClick = { appCacheSelectedPackages = emptySet() }) {
                                Text(cleanerTr(fa, "لغو انتخاب", "Clear selection"))
                            }
                        }
                        Text(
                            cleanerTr(
                                fa,
                                "برنامه‌ها: " + appCacheEntries.size + " • انتخاب‌شده: " + appCacheSelectedPackages.size,
                                "Apps: " + appCacheEntries.size + " • Selected: " + appCacheSelectedPackages.size
                            ),
                            color = CleanerTextSecondary,
                            fontSize = 10.sp
                        )
                        val filteredApps = appCacheEntries.filter {
                            appCacheSearch.isBlank() ||
                                it.label.contains(appCacheSearch, ignoreCase = true) ||
                                it.packageName.contains(appCacheSearch, ignoreCase = true)
                        }
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().height(300.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            items(filteredApps, key = { it.packageName }) { entry ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    // Compose lays out children in reverse visual order in RTL:
                                    // icon, label, size, checkbox => screenshot-like left-to-right result.
                                    InstalledAppCacheIcon(entry.packageName, entry.label)
                                    Column(
                                        modifier = Modifier.weight(1f),
                                        verticalArrangement = Arrangement.spacedBy(2.dp)
                                    ) {
                                        Text(
                                            entry.label,
                                            color = CleanerTextPrimary,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1
                                        )
                                        Text(
                                            if (entry.isSystemApp) entry.packageName + " • " + cleanerTr(fa, "سیستمی", "System")
                                            else entry.packageName,
                                            color = CleanerTextSecondary,
                                            fontSize = 8.sp,
                                            maxLines = 1
                                        )
                                    }
                                    Text(
                                        entry.cacheBytes?.let { formatCleanerBytes(it) }
                                            ?: cleanerTr(fa, "نامشخص", "Unavailable"),
                                        color = if ((entry.cacheBytes ?: 0L) > 0L) CleanerAccent else CleanerTextSecondary,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Checkbox(
                                        checked = appCacheSelectedPackages.contains(entry.packageName),
                                        onCheckedChange = { checked ->
                                            appCacheSelectedPackages =
                                                if (checked) appCacheSelectedPackages + entry.packageName
                                                else appCacheSelectedPackages - entry.packageName
                                        },
                                        colors = CheckboxDefaults.colors(
                                            checkedColor = CleanerSuccess,
                                            uncheckedColor = CleanerTextSecondary,
                                            checkmarkColor = Color.White
                                        )
                                    )
                                }
                            }
                        }
                        Text(
                            cleanerTr(
                                fa,
                                if (cacheAutomationEnabled) "دسترس‌پذیری پاک‌سازی روشن است" else "برای پاک‌سازی خودکار، دسترسی ویژه لازم است",
                                if (cacheAutomationEnabled) "Cache-cleanup accessibility is enabled" else "Special access is required for automatic cleanup"
                            ),
                            color = if (cacheAutomationEnabled) CleanerSuccess else CleanerWarning,
                            fontSize = 10.sp
                        )
                        if (!cacheAutomationAccepted || !cacheAutomationEnabled) {
                            OutlinedButton(
                                onClick = {
                                    if (!cacheAutomationAccepted) showCacheAutomationDisclosure = true
                                    else openAccessibilitySettings()
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    cleanerTr(
                                        fa,
                                        if (cacheAutomationAccepted) "بازکردن تنظیمات و فعال‌سازی پاک‌سازی" else "مشاهده توضیح و اجازهٔ پاک‌سازی انتخابی",
                                        if (cacheAutomationAccepted) "Open Settings to enable cache cleanup" else "Review disclosure and allow selected-app cleanup"
                                    )
                                )
                            }
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            cacheAutomationAccepted && !cacheAutomationEnabled
                        ) {
                            Text(
                                cleanerTr(
                                    fa,
                                    "نکتهٔ Android 13 به بعد: چون این نسخه با APK نصب شده، ممکن است Android دسترس‌پذیری را مسدود کند. اول در صفحه Accessibility روی سرویس ANTIVIRUS AL AI بزن و پیام Restricted settings را مشاهده کن؛ سپس به تنظیمات برنامه برگرد، منوی سه‌نقطه را بزن و Allow restricted settings را انتخاب کن. بعد دوباره به Accessibility برگرد و سرویس را روشن کن.",
                                    "Android 13+ sideload note: Android may block Accessibility for an APK installed outside an app store. First tap the ANTIVIRUS AL AI service in Accessibility and dismiss the Restricted settings warning. Then open this app's App Info, use the three-dot menu and choose Allow restricted settings. Return to Accessibility and enable the service."
                                ),
                                color = CleanerWarning,
                                fontSize = 10.sp,
                                lineHeight = 15.sp
                            )
                            OutlinedButton(
                                onClick = { openOwnAppInfoForRestrictedSettings() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    cleanerTr(
                                        fa,
                                        "بازکردن اطلاعات برنامه برای Allow restricted settings",
                                        "Open App Info for Allow restricted settings"
                                    )
                                )
                            }
                        }
                        Button(
                            onClick = { startSelectedCacheQueue() },
                            enabled = appCacheSelectedPackages.isNotEmpty() &&
                                cacheAutomationAccepted && cacheAutomationEnabled &&
                                !cacheAutomationStatus.active,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(cleanerTr(fa, "شروع پاک‌سازی خودکار برنامه‌های انتخاب‌شده", "Start automatic cleanup for selected apps"))
                        }
                        if (cacheAutomationStatus.active) {
                            Text(
                                cleanerTr(
                                    fa,
                                    "در حال پاک‌سازی: " + cacheAutomationStatus.processed + " از " + cacheAutomationStatus.selected,
                                    "Cleaning: " + cacheAutomationStatus.processed + " of " + cacheAutomationStatus.selected
                                ),
                                color = CleanerAccent,
                                fontSize = 11.sp
                            )
                            OutlinedButton(
                                onClick = {
                                    AppCacheCleanupCoordinator.cancel(context)
                                    cacheAutomationStatus = AppCacheCleanupCoordinator.status(context)
                                    appCacheMessage = cleanerTr(fa, "پاک‌سازی توسط کاربر متوقف شد.", "Cleanup stopped by user.")
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text(cleanerTr(fa, "توقف پاک‌سازی", "Stop cleanup")) }
                        }
                        if (cacheAutomationStatus.processed > 0) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    cleanerTr(
                                        fa,
                                        "نتیجه: " + cacheAutomationStatus.verifiedReductions + " کاهش حجم تأییدشده · " +
                                            cacheAutomationStatus.clickedUnverified + " لمس تأییدنشده · " +
                                            cacheAutomationStatus.skipped + " مورد ناموفق",
                                        "Results: " + cacheAutomationStatus.verifiedReductions + " verified reductions · " +
                                            cacheAutomationStatus.clickedUnverified + " unverified taps · " +
                                            cacheAutomationStatus.skipped + " skipped/failed"
                                    ),
                                    color = CleanerTextSecondary,
                                    fontSize = 10.sp
                                )
                                if (cacheAutomationStatus.freedBytes > 0L) {
                                    Text(
                                        cleanerTr(
                                            fa,
                                            "کاهش اندازهٔ کشِ اندازه‌گیری‌شده: " + formatCleanerBytes(cacheAutomationStatus.freedBytes),
                                            "Measured cache reduction: " + formatCleanerBytes(cacheAutomationStatus.freedBytes)
                                        ),
                                        color = CleanerSuccess,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                        if (cacheAutomationAccepted) {
                            TextButton(
                                onClick = {
                                    AppCacheCleanupCoordinator.cancel(context)
                                    context.getSharedPreferences(AppCacheCleanupCoordinator.PREFS, Context.MODE_PRIVATE)
                                        .edit().putBoolean(AppCacheCleanupCoordinator.DISCLOSURE_ACCEPTED, false).commit()
                                    cacheAutomationAccepted = false
                                    appCacheMessage = cleanerTr(
                                        fa,
                                        "رضایت لغو شد؛ برای خاموش‌کردن سرویس، تنظیمات دسترس‌پذیری Android را باز کن.",
                                        "Consent revoked. Open Android Accessibility settings to turn the service off."
                                    )
                                    openAccessibilitySettings()
                                }
                            ) {
                                Text(cleanerTr(fa, "لغو رضایت دسترس‌پذیری", "Revoke accessibility consent"), color = CleanerAccent)
                            }
                        }
                        if (showCacheAutomationDisclosure) {
                            AlertDialog(
                                onDismissRequest = { showCacheAutomationDisclosure = false },
                                title = {
                                    Text(
                                        cleanerTr(fa, "اجازه پاک‌سازی انتخابی کش", "Consent for selected-app cache cleanup"),
                                        color = CleanerTextPrimary
                                    )
                                },
                                text = {
                                    Text(
                                        cleanerTr(
                                            fa,
                                            "برای انجام پاک‌سازی خودکار، ANTIVIRUS AL AI از سرویس دسترس‌پذیری فقط هنگام عملیاتی که خودت شروع می‌کنی استفاده می‌کند. سرویس فقط صفحه‌های تنظیمات Android و برنامه‌هایی را که انتخاب کرده‌ای می‌بیند، بخش Storage را باز می‌کند و تنها کنترل دقیق «Clear cache» را لمس می‌کند. این سرویس پیام‌ها، رمزها یا محتوای برنامه‌ها را نمی‌خواند و چیزی به سرور نمی‌فرستد؛ هرگز «Clear data»، حذف برنامه یا تغییر مجوزها را لمس نمی‌کند. می‌توانی عملیات را متوقف یا رضایت را لغو کنی. برای ادامه موافقی؟",
                                            "To automate cleanup, ANTIVIRUS AL AI uses Accessibility only during a cleanup you start. It observes Android Settings pages for the apps you selected, opens Storage and taps only the exact Clear cache control. It does not read messages, passwords or app content, and sends nothing to a server. It never taps Clear data, Uninstall or permission controls. You can stop a run or revoke consent at any time. Do you agree?"
                                        ),
                                        color = CleanerTextSecondary,
                                        fontSize = 12.sp
                                    )
                                },
                                confirmButton = {
                                    TextButton(
                                        onClick = {
                                            cacheAutomationAccepted = true
                                            context.getSharedPreferences(AppCacheCleanupCoordinator.PREFS, Context.MODE_PRIVATE)
                                                .edit().putBoolean(AppCacheCleanupCoordinator.DISCLOSURE_ACCEPTED, true).commit()
                                            showCacheAutomationDisclosure = false
                                            openAccessibilitySettings()
                                        }
                                    ) { Text(cleanerTr(fa, "موافقم؛ بازکردن تنظیمات", "Agree and open Settings")) }
                                },
                                dismissButton = {
                                    TextButton(onClick = { showCacheAutomationDisclosure = false }) {
                                        Text(cleanerTr(fa, "انصراف", "Cancel"))
                                    }
                                },
                                containerColor = CleanerSurfaceSoft
                            )
                        }
                    }
                }
                appCacheMessage?.let {
                    Text(it, color = CleanerWarning, fontSize = 10.sp, lineHeight = 15.sp)
                }
                if (showAppCacheConsent) {
                    AlertDialog(
                        onDismissRequest = { showAppCacheConsent = false },
                        title = {
                            Text(
                                cleanerTr(fa, "رضایت برای فهرست کش برنامه‌ها", "Consent for app-cache inventory"),
                                color = CleanerTextPrimary
                            )
                        },
                        text = {
                            Text(
                                cleanerTr(
                                    fa,
                                    "ANTIVIRUS AL AI نام برنامه‌های نصب‌شده و آمار حجم کش آن‌ها را فقط روی همین دستگاه می‌خواند تا بتوانی برنامه‌ها را انتخاب کنی. محتوای فایل‌ها، حساب‌ها یا داده برنامه‌ها خوانده یا ارسال نمی‌شود. برای خواندن حجم کش باید دسترسی ویژه Usage Access را هم در تنظیمات Android فعال کنی. موافقی؟",
                                    "ANTIVIRUS AL AI reads installed app names and their cache-size statistics locally on this device so you can select apps. It does not read or upload files, accounts or app data. Reading cache sizes also requires Usage Access in Android Settings. Do you agree?"
                                ),
                                color = CleanerTextSecondary,
                                fontSize = 12.sp
                            )
                        },
                        confirmButton = {
                            TextButton(
                                onClick = {
                                    appCacheConsent = true
                                    context.getSharedPreferences("alai-privacy-consent", Context.MODE_PRIVATE)
                                        .edit().putBoolean("per_app_cache_inventory_consent", true).apply()
                                    showAppCacheConsent = false
                                    hasUsageStatsAccess = InstalledAppCacheInventory.hasUsageAccess(context)
                                    if (hasUsageStatsAccess) {
                                        appCacheLoaded = false
                                    } else {
                                        runCatching {
                                            usageAccessLauncher.launch(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                                        }.onFailure {
                                            appCacheMessage = cleanerTr(fa, "تنظیمات Usage Access باز نشد.", "Could not open Usage Access settings.")
                                        }
                                    }
                                }
                            ) { Text(cleanerTr(fa, "موافقم", "Agree")) }
                        },
                        dismissButton = {
                            TextButton(onClick = { showAppCacheConsent = false }) {
                                Text(cleanerTr(fa, "انصراف", "Cancel"))
                            }
                        },
                        containerColor = CleanerSurfaceSoft
                    )
                }
            }
        }

        Card(colors = CardDefaults.cardColors(containerColor = CleanerSurface)) {
            Column(
                Modifier.fillMaxWidth().padding(15.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    cleanerTr(fa, "کش سایر برنامه‌های دستگاه", "Other apps' device caches"),
                    color = CleanerTextPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    cleanerTr(
                        fa,
                        "این عملیات از مسیر رسمی Android درخواست پاکسازی کش برنامه‌ها را می‌دهد. اگر دسترسی مدیریت همه فایل‌ها فعال نباشد، ابتدا تنظیمات مجوز باز می‌شود؛ سپس خود Android پنجره تأیید پاکسازی را نمایش می‌دهد.",
                        "This uses Android's official system flow to request app-cache cleanup. If All files access is not enabled, its settings page opens first; Android then presents its own cache-cleanup confirmation."
                    ),
                    color = CleanerTextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
                Button(
                    onClick = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            globalCacheClearPending = true
                            globalCacheBytesCleared = null
                            if (hasCleanerBroadAccess(context)) {
                                globalCacheClearPending = false
                                globalCacheBytesBefore = readCleanerStorageStats()?.availableBytes
                                globalCacheClearLauncher.launch(Intent(StorageManager.ACTION_CLEAR_APP_CACHE))
                            } else {
                                val accessIntent = Intent(
                                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                                    Uri.parse("package:${context.packageName}")
                                )
                                runCatching { settingsLauncher.launch(accessIntent) }.onFailure {
                                    globalCacheClearPending = false
                                    message = cleanerTr(fa, "تنظیمات دسترسی Android باز نشد.",
                                        "Android storage-access settings could not be opened.")
                                }
                            }
                        }
                    },
                    enabled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !scanning && !deleting,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(cleanerTr(fa, "درخواست پاکسازی کش برنامه‌ها", "Request app-cache cleanup"))
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
                    Text(
                        cleanerTr(fa, "این قابلیت رسمی به Android 11 یا بالاتر نیاز دارد.",
                            "This official system feature requires Android 11 or later."),
                        color = CleanerWarning,
                        fontSize = 10.sp
                    )
                } else {
                    Text(
                        cleanerTr(
                            fa,
                            "فقط کش‌هایی که Android در این فرایند اجازه پاکسازی‌شان را بدهد حذف می‌شوند. داده برنامه‌ها، حساب‌ها، تنظیمات و فایل‌های شخصی دست‌نخورده می‌مانند. کش خصوصی داخلی تک‌تک برنامه‌ها و کش سطح سیستم قابل حذف مستقیم توسط اپ معمولی نیست.",
                            "Only caches Android permits in this system flow are cleared. App data, accounts, settings and personal files remain untouched. A regular app cannot directly delete every app's private internal cache or system-level cache."
                        ),
                        color = CleanerWarning,
                        fontSize = 10.sp,
                        lineHeight = 15.sp
                    )
                }
                globalCacheBytesCleared?.let { bytes ->
                    Text(
                        cleanerTr(fa, "افزایش فضای آزاد اندازه‌گیری‌شده: ${formatCleanerBytes(bytes)}",
                            "Measured increase in free space: ${formatCleanerBytes(bytes)}"),
                        color = CleanerSuccess,
                        fontSize = 11.sp
                    )
                }
            }
        }

        scanResult?.let { result ->
            Card(colors = CardDefaults.cardColors(containerColor = CleanerSurface)) {
                Column(
                    Modifier.fillMaxWidth().padding(15.dp),
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    Text(cleanerTr(fa, "گزارش بررسی حافظه", "Storage inspection report"),
                        color = CleanerTextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "فایل فهرست‌شده", "Files indexed"),
                            result.filesScanned.toString()
                        )
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "پوشه بررسی‌شده", "Folders inspected"),
                            result.directoriesScanned.toString()
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "حجم کل فایل‌ها", "Total listed size"),
                            formatCleanerBytes(result.totalBytes)
                        )
                        CleanerMetric(
                            Modifier.weight(1f),
                            cleanerTr(fa, "موارد پیشنهادی", "Candidates"),
                            result.candidates.size.toString()
                        )
                    }
                    Text(
                        cleanerTr(
                            fa,
                            "حجم خوانده‌شده برای مقایسهٔ تکراری‌ها: ${formatCleanerBytes(result.duplicateBytesChecked)}",
                            "Data read for duplicate comparison: ${formatCleanerBytes(result.duplicateBytesChecked)}"
                        ),
                        color = CleanerTextSecondary,
                        fontSize = 10.sp
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        CleanerReasonBadge(
                            cleanerTr(fa, "موقت: ${result.candidates.count { CleanerReason.TEMPORARY in it.reasons }}",
                                "Temporary: ${result.candidates.count { CleanerReason.TEMPORARY in it.reasons }}"),
                            CleanerAccent
                        )
                        CleanerReasonBadge(
                            cleanerTr(fa, "تکراری: ${result.candidates.count { CleanerReason.DUPLICATE in it.reasons }}",
                                "Duplicates: ${result.candidates.count { CleanerReason.DUPLICATE in it.reasons }}"),
                            CleanerSuccess
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        CleanerReasonBadge(
                            cleanerTr(fa, "حجیم: ${result.candidates.count { CleanerReason.LARGE in it.reasons }}",
                                "Large: ${result.candidates.count { CleanerReason.LARGE in it.reasons }}"),
                            CleanerWarning
                        )
                        CleanerReasonBadge(
                            cleanerTr(fa, "نیازمند بررسی: ${result.candidates.count { CleanerReason.REVIEW in it.reasons }}",
                                "Review: ${result.candidates.count { CleanerReason.REVIEW in it.reasons }}"),
                            CleanerDanger
                        )
                    }
                    if (result.issues > 0 || result.truncated) {
                        Text(
                            cleanerTr(fa,
                                "موارد ردشده/غیرقابل‌دسترسی: ${result.issues} · محدودیت اعمال‌شده: ${if (result.truncated) "بله" else "خیر"}",
                                "Skipped/inaccessible entries: ${result.issues} · Partial coverage: ${result.truncated}"),
                            color = CleanerWarning, fontSize = 10.sp
                        )
                    }
                    Text(
                        cleanerTr(fa,
                            "فایل‌های بزرگ فقط برای بازبینی معرفی می‌شوند. فایل‌های .log، .bak و .old نیز زبالهٔ قطعی محسوب نمی‌شوند. هیچ موردی خودکار انتخاب نشده است.",
                            "Large files are shown for review only. .log, .bak and .old files are not assumed to be junk. Nothing is preselected."),
                        color = CleanerTextSecondary, fontSize = 10.sp, lineHeight = 15.sp
                    )
                }
            }

            if (result.candidates.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        cleanerTr(fa, "موارد قابل بازبینی", "Review candidates"),
                        color = CleanerTextPrimary, fontWeight = FontWeight.Bold
                    )
                    TextButton(
                        enabled = safeBulkSelectionIds.isNotEmpty(),
                        onClick = {
                            val allSafeItemsSelected = selectedIds.containsAll(safeBulkSelectionIds)
                            selectedIds = if (allSafeItemsSelected) {
                                selectedIds - safeBulkSelectionIds
                            } else {
                                selectedIds + safeBulkSelectionIds
                            }
                        }
                    ) {
                        Text(
                            if (selectedIds.containsAll(safeBulkSelectionIds) && safeBulkSelectionIds.isNotEmpty())
                                cleanerTr(fa, "لغو انتخاب موقت و تکراری‌ها", "Clear temporary and duplicate selection")
                            else cleanerTr(fa, "انتخاب موقت و تکراری‌ها", "Select temporary and duplicate files"),
                            color = CleanerAccent, fontSize = 11.sp
                        )
                    }
                }
                Text(
                    cleanerTr(fa, "انتخاب‌شده: ${selectedIds.size} مورد · ${formatCleanerBytes(selectedBytes)}",
                        "Selected: ${selectedIds.size} items · ${formatCleanerBytes(selectedBytes)}"),
                    color = CleanerTextSecondary, fontSize = 11.sp
                )
                Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    result.candidates.take(visibleLimit).forEach { item ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = selectedIds.contains(item.id),
                                onCheckedChange = { checked ->
                                    selectedIds = if (checked) selectedIds + item.id else selectedIds - item.id
                                }
                            )
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(item.name, color = CleanerTextPrimary, fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold)
                                Text(item.location, color = CleanerTextSecondary, fontSize = 9.sp,
                                    maxLines = 2)
                                Text(
                                    "${cleanerReasonLabel(item.reasons, fa)} · ${formatCleanerBytes(item.size)}",
                                    color = CleanerWarning, fontSize = 9.sp
                                )
                            }
                        }
                    }
                }
                if (result.candidates.size > visibleLimit) {
                    TextButton(onClick = {
                        visibleLimit = (visibleLimit + CLEANER_PREVIEW_COUNT).coerceAtMost(result.candidates.size)
                    }, modifier = Modifier.align(Alignment.End)) {
                        Text(cleanerTr(fa, "نمایش موارد بیشتر", "Show more"), color = CleanerAccent)
                    }
                }
                Button(
                    onClick = { showDeleteConfirmation = true },
                    enabled = selectedIds.isNotEmpty() && !deleting && !scanning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (deleting) cleanerTr(fa, "در حال حذف…", "Deleting…")
                    else cleanerTr(fa, "حذف موارد انتخاب‌شده", "Delete selected files"))
                }
            } else if (!scanning) {
                Text(
                    cleanerTr(fa, "مورد پیشنهادی برای پاکسازی پیدا نشد. این به معنی اسکن امنیتی یا تأیید سالم‌بودن همه فایل‌ها نیست.",
                        "No cleanup candidates were found. This is not a malware scan or a guarantee that every file is safe."),
                    color = CleanerSuccess, fontSize = 11.sp, lineHeight = 16.sp
                )
            }
        }

        message?.let {
            Text(it, color = CleanerTextSecondary, fontSize = 11.sp, lineHeight = 16.sp)
        }
        TextButton(onClick = onBack, modifier = Modifier.align(Alignment.End)) {
            Text(cleanerTr(fa, "بازگشت", "Back"), color = CleanerAccent)
        }
    }

    if (showDeleteConfirmation) {
        val chosen = scanResult?.candidates?.filter { selectedIds.contains(it.id) }.orEmpty()
        AlertDialog(
            onDismissRequest = { showDeleteConfirmation = false },
            title = { Text(cleanerTr(fa, "تأیید نهایی حذف", "Confirm file deletion")) },
            text = {
                val largeCount = chosen.count { CleanerReason.LARGE in it.reasons }
                val reviewCount = chosen.count { CleanerReason.REVIEW in it.reasons }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        cleanerTr(fa,
                            "${chosen.size} فایل با حجم تقریبی ${formatCleanerBytes(selectedBytes)} حذف شود؟ این کار قابل بازگشت نیست. فایل‌های سیستمی و داده‌های خصوصی سایر برنامه‌ها در این فهرست قرار نمی‌گیرند.",
                            "Delete ${chosen.size} files totaling about ${formatCleanerBytes(selectedBytes)}? This cannot be undone. System files and other apps' private data are not included.")
                    )
                    if (largeCount > 0 || reviewCount > 0) {
                        Text(
                            cleanerTr(fa,
                                "توجه: انتخاب تو شامل ${largeCount} فایل حجیم و ${reviewCount} فایل نیازمند بررسی دستی است. پیش از ادامه، نام و مسیر این موارد را دوباره بررسی کن.",
                                "Caution: your selection includes ${largeCount} large files and ${reviewCount} manual-review files. Check their names and locations before continuing."),
                            color = CleanerWarning
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !deleting,
                    onClick = {
                        showDeleteConfirmation = false
                        scope.launch {
                            deleting = true
                            val results = withContext(Dispatchers.IO) {
                                val roots = if (hasCleanerBroadAccess(context))
                                    findCleanerStorageRoots(context) else emptyList()
                                chosen.map { item ->
                                    val deleted = when {
                                        item.filePath != null && roots.isNotEmpty() ->
                                            deleteSharedStorageFile(context, item, roots)
                                        item.uri != null ->
                                            deleteSelectedTreeFile(context, item)
                                        else -> false
                                    }
                                    item.id to deleted
                                }
                            }
                            val deletedIds = results.filter { it.second }.map { it.first }.toSet()
                            val failed = results.size - deletedIds.size
                            scanResult = scanResult?.let { old ->
                                old.copy(candidates = old.candidates.filterNot { deletedIds.contains(it.id) })
                            }
                            selectedIds = selectedIds - deletedIds
                            storageStatsRevision++
                            deleting = false
                            message = cleanerTr(fa,
                                "${deletedIds.size} فایل حذف شد؛ ${failed} مورد حذف نشد. حجم آزادشده برآوردی است.",
                                "${deletedIds.size} files deleted; ${failed} could not be deleted. Reclaimed size is an estimate.")
                        }
                    }
                ) { Text(cleanerTr(fa, "حذف فایل‌ها", "Delete files")) }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirmation = false }) {
                    Text(cleanerTr(fa, "انصراف", "Cancel"))
                }
            }
        )
    }

    if (showCacheConfirmation) {
        val estimatedBytes = cacheBytesEstimate ?: 0L
        AlertDialog(
            onDismissRequest = { showCacheConfirmation = false },
            title = { Text(cleanerTr(fa, "تأیید پاک‌سازی Cache", "Confirm app cache cleanup")) },
            text = {
                Text(
                    cleanerTr(
                        fa,
                        "حدود ${formatCleanerBytes(estimatedBytes)} دادهٔ موقت متعلق به خود ANTIVIRUS AL AI پیدا شد. فقط Cache داخلی برنامه پاک می‌شود؛ تنظیمات، قرنطینه، بانک قوانین و گزارش‌ها حذف نمی‌شوند. ادامه می‌دهی؟",
                        "About ${formatCleanerBytes(estimatedBytes)} of temporary data belonging to ANTIVIRUS AL AI was found. Only this app's cache will be cleared; settings, quarantine, rule databases and reports are preserved. Continue?"
                    )
                )
            },
            confirmButton = {
                TextButton(
                    enabled = !deleting && !scanning,
                    onClick = {
                        showCacheConfirmation = false
                        scope.launch {
                            deleting = true
                            val deletedBytes = withContext(Dispatchers.IO) {
                                runCatching { clearOwnAppCache(context) }.getOrDefault(0L)
                            }
                            cacheBytesCleared = deletedBytes
                            cacheBytesEstimate = null
                            ownAppCacheEstimate = withContext(Dispatchers.IO) {
                                estimateOwnAppCache(context.applicationContext)
                            }
                            storageStatsRevision++
                            deleting = false
                            message = cleanerTr(
                                fa,
                                "پاک‌سازی Cache داخلی انجام شد؛ حجم دادهٔ حذف‌شده حدود ${formatCleanerBytes(deletedBytes)} است.",
                                "App cache cleanup finished; the deleted data size is approximately ${formatCleanerBytes(deletedBytes)}."
                            )
                        }
                    }
                ) { Text(cleanerTr(fa, "پاک‌سازی", "Clear cache")) }
            },
            dismissButton = {
                TextButton(onClick = { showCacheConfirmation = false }) {
                    Text(cleanerTr(fa, "انصراف", "Cancel"))
                }
            }
        )
    }
}

@Composable
private fun CleanerFileActivityIndicator(fa: Boolean, title: String) {
    val transition = rememberInfiniteTransition(label = "cleaner-file-processing")
    val rotation by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1_250, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "cleaner-file-ring-rotation"
    )

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = CleanerSurface),
        shape = RoundedCornerShape(18.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(13.dp)
        ) {
            Box(Modifier.size(76.dp), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) {
                    val stroke = size.minDimension * 0.065f
                    val inset = stroke / 2f
                    val arcSize = Size(size.width - stroke, size.height - stroke)
                    val topLeft = Offset(inset, inset)
                    drawArc(
                        color = CleanerAccent.copy(alpha = 0.20f),
                        startAngle = 0f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = stroke)
                    )
                    drawArc(
                        brush = Brush.sweepGradient(listOf(CleanerAccent, CleanerSuccess, CleanerAccent)),
                        startAngle = rotation,
                        sweepAngle = 235f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = stroke, cap = StrokeCap.Round)
                    )
                }
                Canvas(Modifier.size(31.dp)) {
                    val w = size.width
                    val h = size.height
                    drawRoundRect(
                        color = CleanerTextPrimary,
                        topLeft = Offset(w * 0.20f, h * 0.08f),
                        size = Size(w * 0.60f, h * 0.84f),
                        cornerRadius = CornerRadius(w * 0.08f)
                    )
                    drawRoundRect(
                        color = CleanerSurfaceSoft,
                        topLeft = Offset(w * 0.29f, h * 0.18f),
                        size = Size(w * 0.42f, h * 0.64f),
                        cornerRadius = CornerRadius(w * 0.035f)
                    )
                    for (line in 0..2) {
                        val y = h * (0.36f + line * 0.16f)
                        drawLine(
                            color = CleanerAccent,
                            start = Offset(w * 0.38f, y),
                            end = Offset(w * 0.62f, y),
                            strokeWidth = w * 0.045f,
                            cap = StrokeCap.Round
                        )
                    }
                }
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(title, color = CleanerAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text(
                    cleanerTr(fa, "نشانگر پردازش فایل‌ها در حال چرخش است.", "The file-processing indicator is running."),
                    color = CleanerTextSecondary,
                    fontSize = 10.sp
                )
            }
        }
    }
}

@Composable
private fun CleanerHeroIcon() {
    Box(
        modifier = Modifier
            .size(72.dp)
            .background(
                Brush.linearGradient(listOf(Color(0xFF6F35B8), Color(0xFF291B50), Color(0xFF176A68))),
                RoundedCornerShape(20.dp)
            ),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.size(45.dp)) {
            val w = size.width
            val h = size.height
            drawLine(Color(0xFFFFE6A6), Offset(w * 0.68f, h * 0.12f),
                Offset(w * 0.36f, h * 0.70f), strokeWidth = w * 0.085f, cap = StrokeCap.Round)
            drawRoundRect(
                Color(0xFFC8A0FF),
                topLeft = Offset(w * 0.20f, h * 0.65f),
                size = Size(w * 0.40f, h * 0.15f),
                cornerRadius = CornerRadius(w * 0.06f)
            )
            for (index in 0..3) {
                val x = w * (0.24f + index * 0.09f)
                drawLine(Color(0xFFEEDFFF), Offset(x, h * 0.78f),
                    Offset(x - w * 0.035f, h * 0.91f), strokeWidth = w * 0.035f,
                    cap = StrokeCap.Round)
            }
            val sparkle = Path().apply {
                moveTo(w * 0.78f, h * 0.22f)
                lineTo(w * 0.83f, h * 0.36f)
                lineTo(w * 0.96f, h * 0.41f)
                lineTo(w * 0.83f, h * 0.46f)
                lineTo(w * 0.78f, h * 0.60f)
                lineTo(w * 0.73f, h * 0.46f)
                lineTo(w * 0.60f, h * 0.41f)
                lineTo(w * 0.73f, h * 0.36f)
                close()
            }
            drawPath(sparkle, Color(0xFF9FFFE2))
            drawCircle(Color.White, radius = w * 0.035f, center = Offset(w * 0.17f, h * 0.23f))
            drawCircle(Color.White, radius = w * 0.025f, center = Offset(w * 0.88f, h * 0.76f))
        }
    }
}

@Composable
private fun InstalledAppCacheIcon(packageName: String, label: String) {
    val context = LocalContext.current
    var icon by remember(packageName) {
        mutableStateOf<androidx.compose.ui.graphics.ImageBitmap?>(null)
    }
    LaunchedEffect(packageName) {
        icon = withContext(Dispatchers.IO) {
            runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                val edge = 96
                val bitmap = Bitmap.createBitmap(edge, edge, Bitmap.Config.ARGB_8888)
                drawable.setBounds(0, 0, edge, edge)
                drawable.draw(AndroidCanvas(bitmap))
                bitmap.asImageBitmap()
            }.getOrNull()
        }
    }
    val loadedIcon = icon
    if (loadedIcon != null) {
        Image(
            bitmap = loadedIcon,
            contentDescription = label,
            modifier = Modifier.size(36.dp),
            contentScale = ContentScale.Fit
        )
    } else {
        Surface(
            modifier = Modifier.size(36.dp),
            color = CleanerSurfaceSoft,
            shape = RoundedCornerShape(9.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text(label.take(1).uppercase(), color = CleanerAccent, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun CleanerMetric(modifier: Modifier, label: String, value: String) {
    Surface(
        modifier = modifier,
        color = CleanerSurfaceSoft,
        shape = RoundedCornerShape(13.dp)
    ) {
        Column(Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(label, color = CleanerTextSecondary, fontSize = 9.sp)
            Text(value, color = CleanerTextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun CleanerReasonBadge(text: String, tint: Color) {
    Surface(color = tint.copy(alpha = 0.13f), shape = RoundedCornerShape(30.dp)) {
        Text(text, Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
            color = tint, fontSize = 9.sp, fontWeight = FontWeight.SemiBold)
    }
}

private fun cleanerReasonLabel(reasons: Set<CleanerReason>, fa: Boolean): String =
    reasons.sortedBy { it.ordinal }.joinToString(" · ") {
        when (it) {
            CleanerReason.TEMPORARY -> cleanerTr(fa, "احتمالاً موقت", "Possible temporary file")
            CleanerReason.DUPLICATE -> cleanerTr(fa, "تکراری با SHA-256", "Duplicate by SHA-256")
            CleanerReason.LARGE -> cleanerTr(fa, "فایل حجیم؛ بازبینی کن", "Large file; review")
            CleanerReason.REVIEW -> cleanerTr(fa, "نیازمند بررسی دستی", "Manual review")
        }
    }

private suspend fun scanSharedStorage(context: Context, quick: Boolean): CleanerScanResult {
    val roots = if (quick) findCleanerQuickScanRoots(context) else findCleanerStorageRoots(context)
    if (roots.isEmpty()) {
        return CleanerScanResult(
            0, 0, 0L, emptyList(),
            truncated = !quick,
            issues = if (quick) 0 else 1,
            duplicateBytesChecked = 0L
        )
    }

    val maxFiles = if (quick) CLEANER_QUICK_MAX_FILES else CLEANER_MAX_FILES
    val maxDirectories = if (quick) CLEANER_QUICK_MAX_DIRECTORIES else CLEANER_MAX_DIRECTORIES
    val maxDepth = if (quick) CLEANER_QUICK_MAX_DEPTH else CLEANER_MAX_DEPTH
    val files = ArrayList<CleanerScannableFile>()
    var failures = 0
    var visitedDirectories = 0
    var truncated = false

    for (root in roots) {
        val queue = ArrayDeque<Pair<File, Int>>()
        val visitedPaths = HashSet<String>()
        queue.add(root to 0)
        while (queue.isNotEmpty()) {
            currentCoroutineContext().ensureActive()
            if (files.size >= maxFiles || visitedDirectories >= maxDirectories) {
                truncated = true
                break
            }
            val (directory, depth) = queue.removeFirst()
            if (depth > maxDepth) {
                truncated = true
                continue
            }
            val canonicalDirectory = runCatching { directory.canonicalFile }.getOrNull()
            if (canonicalDirectory == null || !CleanerPolicy.isWithinRoot(canonicalDirectory, root)) {
                failures++
                truncated = true
                continue
            }
            if (!visitedPaths.add(canonicalDirectory.path)) continue
            val relativeDirectory = canonicalDirectory.relativeTo(root).invariantSeparatorsPath
            if (CleanerPolicy.isProtectedRelativePath(relativeDirectory)) continue

            visitedDirectories++
            val children = try {
                canonicalDirectory.listFiles()
            } catch (_: SecurityException) {
                null
            }
            if (children == null) {
                failures++
                truncated = true
                continue
            }
            for (child in children) {
                currentCoroutineContext().ensureActive()
                if (CleanerPolicy.isSymbolicLink(child)) {
                    failures++
                    truncated = true
                    continue
                }
                val canonicalChild = runCatching { child.canonicalFile }.getOrNull()
                if (canonicalChild == null || !CleanerPolicy.isWithinRoot(canonicalChild, root)) {
                    failures++
                    truncated = true
                    continue
                }
                if (child.isDirectory) {
                    val relative = canonicalChild.relativeTo(root).invariantSeparatorsPath
                    if (!CleanerPolicy.isProtectedRelativePath(relative)) {
                        queue.add(canonicalChild to depth + 1)
                    }
                } else if (child.isFile) {
                    if (!child.canRead()) {
                        failures++
                        truncated = true
                        continue
                    }
                    val path = canonicalChild.path
                    files.add(
                        CleanerScannableFile(
                            id = path,
                            name = canonicalChild.name,
                            location = relativePathForDisplay(root, canonicalChild),
                            size = canonicalChild.length().coerceAtLeast(0L),
                            file = canonicalChild,
                            lastModifiedMillis = canonicalChild.lastModified().coerceAtLeast(0L)
                        )
                    )
                    if (files.size >= maxFiles) {
                        truncated = true
                        break
                    }
                }
            }
            if (truncated && (files.size >= maxFiles ||
                    visitedDirectories >= maxDirectories)) break
        }
        if (files.size >= maxFiles || visitedDirectories >= maxDirectories) {
            truncated = true
            break
        }
    }

    return analyzeCleanerFiles(
        context = context,
        files = files,
        directoriesScanned = visitedDirectories,
        truncated = truncated,
        issues = failures,
        compareDuplicates = !quick
    )
}

private fun findCleanerQuickScanRoots(context: Context): List<File> {
    return findCleanerStorageRoots(context)
        .flatMap { storageRoot ->
            val commonFolders = listOf(
                "Download", "Downloads", "DCIM", "Pictures", "Movies",
                "Music", "Documents", "Bluetooth", "Android/media"
            )
            commonFolders
                .filter(CleanerPolicy::isQuickScanRoot)
                .map { relative -> File(storageRoot, relative) }
        }
        .mapNotNull { candidate ->
            val canonical = runCatching { candidate.canonicalFile }.getOrNull() ?: return@mapNotNull null
            canonical.takeIf { it.isDirectory && it.canRead() }
        }
        .distinctBy { it.path }
}

private suspend fun scanSelectedTree(
    context: Context,
    rootUri: Uri,
    compareDuplicates: Boolean = false
): CleanerScanResult {
    val root = DocumentFile.fromTreeUri(context, rootUri)
        ?: return CleanerScanResult(0, 0, 0L, emptyList(), true, 1, 0L)
    val queue = ArrayDeque<Pair<DocumentFile, Int>>()
    queue.add(root to 0)
    val files = ArrayList<CleanerScannableFile>()
    var directories = 0
    var issues = 0
    var truncated = false
    while (queue.isNotEmpty()) {
        currentCoroutineContext().ensureActive()
        if (files.size >= CLEANER_MAX_FILES || directories >= CLEANER_MAX_DIRECTORIES) {
            truncated = true
            break
        }
        val (folder, depth) = queue.removeFirst()
        if (depth > CLEANER_MAX_DEPTH) {
            truncated = true
            continue
        }
        directories++
        val listing = CleanerPolicy.directoryListing(
            runCatching { folder.listFiles().toList() }.getOrNull()
        )
        if (!listing.complete) {
            issues++
            truncated = true
        }
        for (child in listing.entries) {
            currentCoroutineContext().ensureActive()
            if (child.isDirectory) {
                queue.add(child to depth + 1)
            } else if (child.isFile) {
                val name = child.name ?: continue
                val size = runCatching { child.length() }.getOrDefault(0L).coerceAtLeast(0L)
                files.add(
                    CleanerScannableFile(
                        id = child.uri.toString(),
                        name = name,
                        location = child.uri.lastPathSegment ?: name,
                        size = size,
                        uri = child.uri,
                        lastModifiedMillis = runCatching { child.lastModified() }.getOrDefault(0L).coerceAtLeast(0L)
                    )
                )
                if (files.size >= CLEANER_MAX_FILES) {
                    truncated = true
                    break
                }
            }
        }
    }
    return analyzeCleanerFiles(context, files, directories, truncated, issues, compareDuplicates)
}

private suspend fun analyzeCleanerFiles(
    context: Context,
    files: List<CleanerScannableFile>,
    directoriesScanned: Int,
    truncated: Boolean,
    issues: Int,
    compareDuplicates: Boolean = true
): CleanerScanResult {
    val candidates = LinkedHashMap<String, CleanerItem>()
    var totalBytes = 0L

    fun addReason(file: CleanerScannableFile, reason: CleanerReason) {
        val existing = candidates[file.id]
        if (existing != null) {
            candidates[file.id] = existing.copy(reasons = existing.reasons + reason)
        } else if (candidates.size < CLEANER_MAX_CANDIDATES) {
            candidates[file.id] = CleanerItem(
                id = file.id,
                name = file.name,
                location = file.location,
                size = file.size,
                reasons = setOf(reason),
                filePath = file.file?.path,
                uri = file.uri,
                lastModifiedMillis = file.lastModifiedMillis
            )
        }
    }

    files.forEach { file ->
        totalBytes = CleanerPolicy.saturatedAdd(totalBytes, file.size)
        if (CleanerPolicy.isLikelyTemporaryName(file.name)) {
            addReason(file, CleanerReason.TEMPORARY)
        }
        if (CleanerPolicy.needsManualReviewName(file.name)) {
            addReason(file, CleanerReason.REVIEW)
        }
        if (file.size >= CLEANER_LARGE_FILE_BYTES) {
            addReason(file, CleanerReason.LARGE)
        }
    }

    var hashedBytes = 0L
    val sameSizeGroups = if (compareDuplicates) {
        files
            .filter { it.size >= 1_024L && it.size <= CLEANER_MAX_HASH_FILE_BYTES }
            .groupBy { it.size }
            .values
            .filter { it.size > 1 }
    } else {
        emptyList()
    }

    for (group in sameSizeGroups) {
        currentCoroutineContext().ensureActive()
        val firstByHash = HashMap<String, CleanerScannableFile>()
        for (file in group) {
            currentCoroutineContext().ensureActive()
            val remainingBudget = CLEANER_HASH_BUDGET_BYTES - hashedBytes
            // Keep a small positive margin so a file that grows during hashing
            // cannot consume the entire budget without a verifiable EOF.
            if (remainingBudget <= 0L || file.size >= remainingBudget) continue
            val hashResult = hashCleanerFile(context, file, remainingBudget)
            if (hashResult != null) {
                hashedBytes = CleanerPolicy.saturatedAdd(hashedBytes, hashResult.bytesRead)
                val hash = hashResult.sha256
                if (hash != null && firstByHash.putIfAbsent(hash, file) != null) {
                    addReason(file, CleanerReason.DUPLICATE)
                }
            }
        }
    }

    return CleanerScanResult(
        filesScanned = files.size,
        directoriesScanned = directoriesScanned,
        totalBytes = totalBytes,
        candidates = candidates.values.toList(),
        truncated = truncated || candidates.size >= CLEANER_MAX_CANDIDATES,
        issues = issues,
        duplicateBytesChecked = hashedBytes
    )
}

private fun hashCleanerFile(
    context: Context,
    candidate: CleanerScannableFile,
    byteLimit: Long
): CleanerHashResult? {
    val stream: InputStream = try {
        when {
            candidate.file != null -> candidate.file.inputStream()
            candidate.uri != null -> context.contentResolver.openInputStream(candidate.uri) ?: return null
            else -> return null
        }
    } catch (_: Exception) {
        return null
    }
    val digest = MessageDigest.getInstance("SHA-256")
    var bytesRead = 0L
    var reachedEndOfFile = false
    try {
        stream.buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val remaining = byteLimit - bytesRead
                if (remaining <= 0L) break
                val readLimit = minOf(buffer.size.toLong(), remaining).toInt()
                val count = input.read(buffer, 0, readLimit)
                if (count < 0) {
                    reachedEndOfFile = true
                    break
                }
                if (count == 0) continue
                bytesRead += count
                digest.update(buffer, 0, count)
            }
        }
    } catch (_: Exception) {
        // Account for bytes already consumed even when a provider or file fails.
        return CleanerHashResult(sha256 = null, bytesRead = bytesRead)
    }
    if (!reachedEndOfFile) {
        return CleanerHashResult(sha256 = null, bytesRead = bytesRead)
    }
    return CleanerHashResult(
        sha256 = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) },
        bytesRead = bytesRead
    )
}

private fun hasCleanerBroadAccess(context: Context): Boolean =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
        DeviceScanEngine.hasBroadStorageAccess(context)

private fun findCleanerStorageRoots(context: Context): List<File> {
    val roots = LinkedHashMap<String, File>()
    val candidates = ArrayList<File>()

    // Primary shared storage.
    candidates.add(Environment.getExternalStorageDirectory())

    // Public roots exposed by Android's StorageManager, including mounted
    // removable media when the platform exposes a filesystem directory.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val storageManager = context.getSystemService(StorageManager::class.java)
        storageManager?.storageVolumes?.forEach { volume ->
            runCatching { volume.directory }.getOrNull()?.let(candidates::add)
        }
    }

    // Fallback discovery for secondary app-visible volumes on supported devices.
    context.getExternalFilesDirs(null).filterNotNull().forEach { appFiles ->
        val marker = "/Android/data/"
        val index = appFiles.absolutePath.indexOf(marker)
        if (index > 0) candidates.add(File(appFiles.absolutePath.substring(0, index)))
    }

    candidates.forEach { candidate ->
        val root = runCatching { candidate.canonicalFile }.getOrNull() ?: return@forEach
        if (root.isDirectory && root.canRead()) roots[root.path] = root
    }
    return roots.values.toList()
}

private fun deleteSharedStorageFile(context: Context, item: CleanerItem, roots: List<File>): Boolean {
    if (!hasCleanerBroadAccess(context)) return false
    val path = item.filePath ?: return false
    val original = File(path)
    if (CleanerPolicy.isSymbolicLink(original)) return false
    val candidate = runCatching { original.canonicalFile }.getOrNull() ?: return false
    val allowedRoot = roots.firstOrNull { CleanerPolicy.isWithinRoot(candidate, it) } ?: return false
    val relative = runCatching { candidate.relativeTo(allowedRoot).invariantSeparatorsPath }.getOrNull()
        ?: return false
    if (CleanerPolicy.isProtectedRelativePath(relative)) return false
    val parent = candidate.parentFile ?: return false
    if (!candidate.exists() || !candidate.isFile || !parent.isDirectory || !parent.canWrite()) return false
    if (!CleanerPolicy.isUnchangedSnapshot(
            item.size,
            candidate.length(),
            item.lastModifiedMillis,
            candidate.lastModified()
        )
    ) return false
    return runCatching { candidate.delete() }.getOrDefault(false)
}

private fun deleteSelectedTreeFile(context: Context, item: CleanerItem): Boolean {
    val uri = item.uri ?: return false
    val document = DocumentFile.fromSingleUri(context, uri) ?: return false
    if (!runCatching { document.exists() && document.isFile }.getOrDefault(false)) return false
    val currentSize = runCatching { document.length() }.getOrDefault(-1L)
    val currentModified = runCatching { document.lastModified() }.getOrDefault(0L)
    if (!CleanerPolicy.isUnchangedSnapshot(
            item.size,
            currentSize,
            item.lastModifiedMillis,
            currentModified
        )
    ) return false
    return runCatching { document.delete() }.getOrDefault(false)
}

private fun relativePathForDisplay(root: File, file: File): String =
    runCatching { file.relativeTo(root).invariantSeparatorsPath }
        .getOrDefault(file.name)
        .take(180)

private fun appCacheRoots(context: Context): List<File> =
    listOfNotNull(context.cacheDir, context.externalCacheDir)
        .mapNotNull { runCatching { it.canonicalFile }.getOrNull() }
        .distinctBy { it.path }

private fun cacheEntrySize(entry: File): Long = runCatching {
    if (entry.isFile) {
        entry.length().coerceAtLeast(0L)
    } else {
        entry.walkTopDown()
            .filter { it.isFile && !CleanerPolicy.isSymbolicLink(it) }
            .fold(0L) { total, file ->
                CleanerPolicy.saturatedAdd(total, file.length().coerceAtLeast(0L))
            }
    }
}.getOrDefault(0L)

private fun estimateOwnAppCache(context: Context): Long {
    var bytes = 0L
    for (root in appCacheRoots(context)) {
        val children = runCatching { root.listFiles()?.toList() }.getOrNull() ?: continue
        for (child in children) {
            if (CleanerPolicy.isSymbolicLink(child)) continue
            val canonical = runCatching { child.canonicalFile }.getOrNull() ?: continue
            if (!CleanerPolicy.isWithinRoot(canonical, root)) continue
            bytes = CleanerPolicy.saturatedAdd(bytes, cacheEntrySize(canonical))
        }
    }
    return bytes
}

private fun clearOwnAppCache(context: Context): Long {
    var bytes = 0L
    for (root in appCacheRoots(context)) {
        val children = runCatching { root.listFiles()?.toList() }.getOrNull() ?: continue
        for (child in children) {
            if (CleanerPolicy.isSymbolicLink(child)) continue
            val canonical = runCatching { child.canonicalFile }.getOrNull() ?: continue
            if (!CleanerPolicy.isWithinRoot(canonical, root)) continue
            val before = cacheEntrySize(canonical)
            val deleted = runCatching { canonical.deleteRecursively() }.getOrDefault(false)
            if (deleted) bytes = CleanerPolicy.saturatedAdd(bytes, before)
        }
    }
    return bytes
}

private fun readCleanerStorageStats(): CleanerStorageStats? {
    val root = runCatching { Environment.getExternalStorageDirectory() }.getOrNull() ?: return null
    return runCatching {
        val stats = StatFs(root.path)
        val blockSize = stats.blockSizeLong
        CleanerStorageStats(
            totalBytes = stats.blockCountLong * blockSize,
            availableBytes = stats.availableBlocksLong * blockSize
        )
    }.getOrNull()
}

private fun formatCleanerBytes(bytes: Long): String {
    if (bytes < 1_024L) return "${bytes} B"
    val kb = bytes / 1_024.0
    if (kb < 1_024.0) return String.format(Locale.ROOT, "%.1f KB", kb)
    val mb = kb / 1_024.0
    if (mb < 1_024.0) return String.format(Locale.ROOT, "%.1f MB", mb)
    return String.format(Locale.ROOT, "%.2f GB", mb / 1_024.0)
}
