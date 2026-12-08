package com.antivirusalai

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import android.os.Build
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.lifecycle.Observer
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.res.imageResource
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.antivirusalai.engine.FolderScanItem
import com.antivirusalai.engine.DeviceScanEngine
import com.antivirusalai.engine.FolderScanReport
import com.antivirusalai.engine.EvidenceSeverity
import com.antivirusalai.engine.ScanResult
import com.antivirusalai.engine.ScanVerdict
import com.antivirusalai.engine.ScanReportStore
import com.antivirusalai.remediation.QuarantineVault
import com.antivirusalai.intel.ContentRuleBundleRuntime
import com.antivirusalai.intel.ContentRuleBundleState
import com.antivirusalai.intel.ThreatFeedFreshness
import com.antivirusalai.intel.ThreatFeedRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.antivirusalai.remediation.VaultEntry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val SUPPORT_EMAIL = "Zojajiali4@gmail.com"
private const val PRIVACY_POLICY_URL = "https://antivirus-al-ai-privacy.zojajiali4.workers.dev/"

private val AppBackground = Color(0xFF0B0618)
private val SurfaceBase = Color(0xFF171027)
private val SurfaceRaised = Color(0xFF211437)
private val SurfaceSoft = Color(0xFF2B1948)
private val BrandTeal = Color(0xFFC69BFF)
private val BrandBlue = Color(0xFF873CFA)
private val TextPrimary = Color(0xFFF3F7FC)
private val TextSecondary = Color(0xFFB9ADC9)
private val TextTertiary = Color(0xFF8A7BA0)
private val ColorWarning = Color(0xFFF2C66D)
private val ColorDanger = Color(0xFFFF718C)
private val ColorSuccess = Color(0xFF58D99A)

private enum class MainTab(val key: String) {
    HOME("home"),
    SCAN("scan"),
    TOOLS("tools"),
    CLEANER("cleaner"),
    STORE("store"),
    SETTINGS("settings"),
    VAULT("vault")
}

private fun findComponentActivity(context: android.content.Context): androidx.activity.ComponentActivity? {
    var current: android.content.Context? = context
    while (current != null) {
        if (current is androidx.activity.ComponentActivity) return current
        current = (current as? android.content.ContextWrapper)?.baseContext
    }
    return null
}

private enum class AppInventoryConsentAction {
    DEVICE_SCAN,
    PROTECTION,
    SETTINGS
}

@Composable
fun AntivirusApp(inPictureInPicture: Boolean = false) {
    val context = LocalContext.current
    var billingUiState by remember { mutableStateOf(BazaarBillingUiState()) }
    val billingActivity = findComponentActivity(context)
    val billingManager = remember(billingActivity) {
        billingActivity?.let { activity ->
            BazaarBillingManager(context, activity.activityResultRegistry) { state -> billingUiState = state }
        }
    }
    DisposableEffect(billingManager) {
        onDispose { billingManager?.close() }
    }
    val scope = rememberCoroutineScope()
    val workManager = remember(context) { WorkManager.getInstance(context.applicationContext) }
    val restoredScan = remember(context) { ScanReportStore.load(context.applicationContext) }
    var language by rememberSaveable { mutableStateOf("fa") }
    var activeTab by rememberSaveable { mutableStateOf(MainTab.HOME.key) }
    var showHomeMenu by remember { mutableStateOf(false) }
    // Access is granted only by a server-verified trial or paid subscription.
    LaunchedEffect(billingManager) { billingManager?.connect() }
    LaunchedEffect(activeTab) {
        if (activeTab == MainTab.STORE.key) billingManager?.connect()
    }
    LaunchedEffect(billingUiState.expiresAtEpochMillis) {
        val expiry = billingUiState.expiresAtEpochMillis ?: return@LaunchedEffect
        val remaining = expiry - System.currentTimeMillis()
        if (remaining > 0L) delay(remaining)
        billingManager?.refresh()
    }
    val accessGranted = billingUiState.entitled &&
        (billingUiState.expiresAtEpochMillis?.let { it > System.currentTimeMillis() } == true)
    // Basic on-device scans and the Cleaner remain free. Only the encrypted
    // quarantine vault is PLUS-gated.
    LaunchedEffect(accessGranted) {
        if (!accessGranted && activeTab == MainTab.VAULT.key) {
            activeTab = MainTab.STORE.key
        }
    }
    // Keep the full application shell visible; entitlement is checked at protected actions.
    val displayedTab = activeTab
    var scanning by remember { mutableStateOf(false) }
    var quarantining by remember { mutableStateOf(false) }
    var showQuarantineConfirmation by remember { mutableStateOf(false) }
    var selectedUri by rememberSaveable { mutableStateOf<Uri?>(null) }
    var scanResult by remember { mutableStateOf<ScanResult?>(null) }
    var batchReport by remember { mutableStateOf<FolderScanReport?>(restoredScan?.report) }
    var batchProgress by remember { mutableStateOf<String?>(null) }
    var scanProgress by remember { mutableStateOf(0f) }
    var scanCurrent by remember { mutableStateOf(0) }
    var scanTotal by remember { mutableStateOf(0) }
    var scanStartedAtMs by remember { mutableStateOf(0L) }
    var scanElapsedMs by remember { mutableStateOf(0L) }
    var pendingDeepScan by remember { mutableStateOf(false) }
    var deviceScanDeep by remember { mutableStateOf(restoredScan?.deep ?: false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var featureInfo by remember { mutableStateOf<String?>(null) }
    var showPrivacy by remember { mutableStateOf(false) }
    var showStoragePermissionRationale by remember { mutableStateOf(false) }
    var showAppInventoryDisclosure by remember { mutableStateOf(false) }
    var pendingInventoryConsentAction by remember { mutableStateOf<AppInventoryConsentAction?>(null) }
    var appInventoryConsent by remember { mutableStateOf(InstalledAppInventoryConsent.isGranted(context)) }
    var showAbout by remember { mutableStateOf(false) }
    var vaultRefresh by remember { mutableStateOf(0) }
    var protectionEnabled by remember { mutableStateOf(ProtectionRuntime.isEnabled(context)) }
    var threatIntelRefreshGeneration by remember { mutableStateOf(0) }
    val threatIntelPreferences = remember(context) {
        context.getSharedPreferences("threat-feed-status", Context.MODE_PRIVATE)
    }
    DisposableEffect(threatIntelPreferences) {
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "last_attempted_at") threatIntelRefreshGeneration++
        }
        threatIntelPreferences.registerOnSharedPreferenceChangeListener(listener)
        onDispose {
            threatIntelPreferences.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
    val fa = language == "fa"

    val refreshProtectionService: () -> Unit = {
        if (protectionEnabled) {
            runCatching {
                context.startForegroundService(Intent(context, ProtectionService::class.java))
            }.onFailure {
                errorMessage = tr(
                    fa,
                    "وضعیت سرویس محافظت به‌روزرسانی نشد؛ برنامه را دوباره باز کن و وضعیت اعلان را بررسی کن.",
                    "Protection service coverage could not be refreshed; reopen the app and check its notification."
                )
            }
        }
    }

    val performProtectionToggle: (Boolean) -> Unit = { enabled ->
        if (enabled) {
            try {
                ProtectionRuntime.setEnabled(context, true)
                context.startForegroundService(Intent(context, ProtectionService::class.java))
                protectionEnabled = true
                notice = tr(
                    fa,
                    "سرویس محافظت شروع شد؛ دامنه پایش در اعلان دائمی سرویس نمایش داده می‌شود.",
                    "The protection service started; its ongoing notification shows the actual monitoring coverage."
                )
            } catch (error: Exception) {
                ProtectionRuntime.setEnabled(context, false)
                protectionEnabled = false
                errorMessage = error.message ?: tr(
                    fa,
                    "سرویس محافظت شروع نشد. مجوز اعلان‌ها و تنظیمات Android را بررسی کن.",
                    "Protection could not start. Check notification permission and Android settings."
                )
            }
        } else {
            ProtectionRuntime.setEnabled(context, false)
            context.stopService(Intent(context, ProtectionService::class.java))
            protectionEnabled = false
            notice = tr(fa, "محافظت متوقف شد.", "Protection has been stopped.")
        }
    }

    val toggleProtection: (Boolean) -> Unit = { enabled ->
        if (enabled && !accessGranted) {
            activeTab = MainTab.STORE.key
        } else if (!enabled) {
            performProtectionToggle(false)
        } else if (!appInventoryConsent) {
            pendingInventoryConsentAction = AppInventoryConsentAction.PROTECTION
            showAppInventoryDisclosure = true
        } else {
            performProtectionToggle(true)
        }
    }

    LaunchedEffect(scanning, scanStartedAtMs) {
        while (scanning) {
            scanElapsedMs = (System.currentTimeMillis() - scanStartedAtMs).coerceAtLeast(0L)
            delay(1000L)
        }
    }

    val scanWorkInfoLiveData = remember(workManager) {
        workManager.getWorkInfosForUniqueWorkLiveData(DeviceScanWorker.WORK_NAME)
    }
    DisposableEffect(scanWorkInfoLiveData, context, fa) {
        val observer = Observer<List<WorkInfo>> { infos ->
            val info = infos.maxByOrNull { workInfo ->
            maxOf(
                workInfo.progress.getLong(DeviceScanWorker.KEY_STARTED_AT_MS, 0L),
                workInfo.outputData.getLong(DeviceScanWorker.KEY_STARTED_AT_MS, 0L)
            )
        }
            if (info != null) {
                val active = info.state == WorkInfo.State.ENQUEUED ||
                    info.state == WorkInfo.State.RUNNING ||
                    info.state == WorkInfo.State.BLOCKED
                val progressData = if (active) info.progress else info.outputData
                scanning = active
                ScanRuntime.isActive = active
                deviceScanDeep = progressData.getBoolean(DeviceScanWorker.KEY_DEEP, deviceScanDeep)
                val startedAt = progressData.getLong(DeviceScanWorker.KEY_STARTED_AT_MS, scanStartedAtMs)
                if (startedAt > 0L) scanStartedAtMs = startedAt

                scanCurrent = progressData.getInt(DeviceScanWorker.KEY_CURRENT, scanCurrent)
                scanTotal = progressData.getInt(DeviceScanWorker.KEY_TOTAL, scanTotal)
                val scopeComplete = progressData.getBoolean(DeviceScanWorker.KEY_SCOPE_COMPLETE, false)
                val reportedRatio = if (scanTotal > 0) {
                    (scanCurrent.toFloat() / scanTotal.toFloat()).coerceIn(0f, 1f)
                } else 0f
                scanProgress = when {
                    info.state == WorkInfo.State.SUCCEEDED && scopeComplete -> 1f
                    info.state == WorkInfo.State.SUCCEEDED -> reportedRatio.coerceAtMost(0.99f)
                    active -> reportedRatio.coerceAtMost(0.99f)
                    else -> reportedRatio
                }

                when (info.state) {
                    WorkInfo.State.ENQUEUED, WorkInfo.State.RUNNING, WorkInfo.State.BLOCKED -> {
                        batchProgress = progressData.getString(DeviceScanWorker.KEY_CURRENT_NAME)
                            ?: tr(fa, "در حال آماده‌سازی فهرست فایل‌ها…", "Preparing the file inventory…")
                    }
                    WorkInfo.State.SUCCEEDED -> {
                        val saved = ScanReportStore.load(context.applicationContext)
                        if (saved != null) {
                            batchReport = saved.report
                            deviceScanDeep = saved.deep
                        }
                        scanning = false
                        ScanRuntime.isActive = false
                        batchProgress = null
                    }
                    WorkInfo.State.FAILED -> {
                        errorMessage = info.outputData.getString(DeviceScanWorker.KEY_ERROR)
                            ?: tr(fa, "اسکن در پس‌زمینه کامل نشد.", "The background scan did not complete.")
                        scanning = false
                        ScanRuntime.isActive = false
                        batchProgress = null
                    }
                    WorkInfo.State.CANCELLED -> {
                        scanning = false
                        ScanRuntime.isActive = false
                        batchProgress = null
                    }
                }
            }
        }
        scanWorkInfoLiveData.observeForever(observer)
        onDispose { scanWorkInfoLiveData.removeObserver(observer) }
    }

    val executeDeviceScan: (Boolean) -> Unit = { deep ->
        val startedAt = System.currentTimeMillis()
        scanStartedAtMs = startedAt
        scanElapsedMs = 0L
        scanCurrent = 0
        scanTotal = 0
        scanning = true
        ScanRuntime.isActive = true
        deviceScanDeep = deep
        selectedUri = null
        scanResult = null
        batchReport = null
        ScanReportStore.clear(context.applicationContext)
        scanProgress = 0f
        batchProgress = tr(
            fa,
            "در حال آماده‌سازی فهرست فایل‌ها و برنامه‌های نصب‌شده…",
            "Preparing the file and installed-app inventory…"
        )
        errorMessage = null
        notice = null
        activeTab = MainTab.SCAN.key
        try {
            val request = OneTimeWorkRequestBuilder<DeviceScanWorker>()
                .setInputData(workDataOf(
                    DeviceScanWorker.KEY_DEEP to deep,
                    DeviceScanWorker.KEY_STARTED_AT_MS to startedAt
                ))
                .build()
            workManager.enqueueUniqueWork(
                DeviceScanWorker.WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
        } catch (error: Exception) {
            ScanRuntime.isActive = false
            scanning = false
            batchProgress = null
            errorMessage = error.message
                ?: tr(fa, "کار پس‌زمینهٔ اسکن شروع نشد.", "The background scan could not be started.")
        }
    }

    val storageSettingsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        if (DeviceScanEngine.hasBroadStorageAccess(context)) {
            executeDeviceScan(pendingDeepScan)
        } else {
            // The user declined broad shared-storage access. Still scan readable
            // installed APK components and explicitly label the report as partial.
            executeDeviceScan(pendingDeepScan)
            notice = tr(
                fa,
                "دسترسی کامل حافظه فعال نشد؛ اسکن برنامه‌های نصب‌شده و APKهای قابل‌خواندن ادامه پیدا می‌کند. فایل‌های حافظه مشترک در این نوبت بررسی نمی‌شوند.",
                "All-files access was not granted. The scan will continue with readable installed-app APKs; shared-storage files are not included."
            )
        }
    }

    val legacyStoragePermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) executeDeviceScan(pendingDeepScan)
        else errorMessage = tr(
            fa,
            "مجوز خواندن حافظه داده نشد.",
            "Storage read permission was denied."
        )
    }

    val requestDeviceScan: (Boolean) -> Unit = { deep ->
        if (!scanning) {
            pendingDeepScan = deep
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (DeviceScanEngine.hasBroadStorageAccess(context)) {
                    executeDeviceScan(deep)
                } else {
                    showStoragePermissionRationale = true
                }
            } else if (context.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                executeDeviceScan(deep)
            } else {
                legacyStoragePermissionLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
            }
        }
    }

    // Quick and deep on-device scans are core free features. They still
    // require Android storage access and the user's revocable app-inventory consent.
    val launchDeviceScan: (Boolean) -> Unit = { deep ->
        if (!scanning) {
            pendingDeepScan = deep
            if (!appInventoryConsent) {
                pendingInventoryConsentAction = AppInventoryConsentAction.DEVICE_SCAN
                showAppInventoryDisclosure = true
            } else {
                requestDeviceScan(deep)
            }
        }
    }

    val launchFileScan: () -> Unit = { launchDeviceScan(false) }
    val launchApkScan: () -> Unit = { launchDeviceScan(true) }

    val performQuarantine: () -> Unit = {
        showQuarantineConfirmation = false
        if (!accessGranted) {
            activeTab = MainTab.STORE.key
        } else {
        val uri = selectedUri
        val result = scanResult
        val actionableVerdicts = setOf(
            ScanVerdict.KNOWN_MALWARE,
            ScanVerdict.POTENTIALLY_UNWANTED,
            ScanVerdict.SUSPICIOUS
        )
        if (uri != null && result != null && !quarantining) {
            if (result.verdict !in actionableVerdicts) {
                // Defense in depth: never request source deletion for an unknown,
                // unsupported, clean-labelled, or harmless test-marker result.
                notice = tr(
                    fa,
                    "برای این نتیجه شواهد کافی جهت قرنطینه همراه با حذف فایل اصلی وجود ندارد؛ فایل مبدأ دست‌نخورده باقی ماند.",
                    "This result does not contain enough evidence for quarantine with source removal. The original file was left untouched."
                )
            } else {
                quarantining = true
                scope.launch {
                    try {
                        val receipt = QuarantineVault.quarantineAndRemoveSource(
                            context.applicationContext,
                            uri,
                            result.sha256
                        )
                        notice = if (receipt.sourceRemoved) {
                            tr(
                                fa,
                                "نسخه رمزنگاری‌شده و تأییدشده در قرنطینه ذخیره شد و Android حذف فایل مبدأ را تأیید کرد.",
                                "A verified encrypted copy was stored in quarantine and Android confirmed source removal."
                            )
                        } else {
                            tr(
                                fa,
                                "نسخه رمزنگاری‌شده در قرنطینه ذخیره شد؛ اما Android یا ارائه‌دهنده فایل اجازه حذف مبدأ را نداد. فایل اصلی ممکن است هنوز روی دستگاه باشد.",
                                "The encrypted quarantine copy was saved, but Android or the file provider did not allow source deletion. The original may still be on the device."
                            )
                        }
                        if (receipt.sourceRemoved) selectedUri = null
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        notice = error.message
                            ?: tr(fa, "عملیات قرنطینه انجام نشد.", "Quarantine operation failed.")
                    } finally {
                        quarantining = false
                    }
                }
            }
        }
        }
    }

    CompositionLocalProvider(
        LocalLayoutDirection provides if (fa) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        MaterialTheme(
            colorScheme = darkColorScheme(
                primary = BrandTeal,
                onPrimary = AppBackground,
                background = AppBackground,
                surface = SurfaceBase,
                onSurface = TextPrimary,
                secondary = BrandBlue,
                error = ColorDanger
            )
        ) {
            Scaffold(
                containerColor = AppBackground,
                bottomBar = {
                    if (!inPictureInPicture) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(62.dp)
                        ) {
                            if (displayedTab == MainTab.HOME.key) {
                                Image(
                                    painter = BitmapPainter(
                                        image = ImageBitmap.imageResource(id = R.drawable.home_earth_background),
                                        filterQuality = FilterQuality.High
                                    ),
                                    contentDescription = null,
                                    contentScale = ContentScale.Crop,
                                    alignment = Alignment.BottomCenter,
                                    modifier = Modifier.fillMaxSize()
                                )
                            }
                            MainNavigationBar(
                                activeTab = activeTab,
                                fa = fa,
                                onSelect = { activeTab = it.key }
                            )
                        }
                    }
                }
            ) { insets ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(
                            Brush.verticalGradient(
                                colors = listOf(Color(0xFF1B0B31), Color(0xFF11091F), AppBackground)
                            )
                        )
                        .padding(insets)
                ) {
                    if (displayedTab == MainTab.HOME.key) {
                        Image(
                            painter = BitmapPainter(
                                image = ImageBitmap.imageResource(id = R.drawable.home_earth_background),
                                filterQuality = FilterQuality.High
                            ),
                            contentDescription = null,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize()
                        )
                    }
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val w = size.width
                        val h = size.height
                        val a = Offset(w * 0.98f, h * 0.06f)
                        val b = Offset(w * 0.02f, h * 0.62f)
                        drawCircle(
                            brush = Brush.radialGradient(
                                listOf(Color(0xFF9A55F2).copy(alpha = 0.24f), Color.Transparent),
                                center = a, radius = w * 0.92f
                            ),
                            radius = w * 0.92f, center = a
                        )
                        drawCircle(
                            brush = Brush.radialGradient(
                                listOf(Color(0xFF6731A7).copy(alpha = 0.18f), Color.Transparent),
                                center = b, radius = w * 0.88f
                            ),
                            radius = w * 0.88f, center = b                        )
                        drawOval(
                            color = Color(0xFFC99EFF).copy(alpha = 0.035f),
                            topLeft = Offset(w * 0.38f, h * 0.07f),
                            size = Size(w * 0.94f, h * 0.29f)
                        )
                        val upperOrbit = Path().apply {
                            moveTo(-w * 0.13f, h * 0.24f)
                            cubicTo(w * 0.18f, h * 0.09f, w * 0.72f, h * 0.37f, w * 1.11f, h * 0.18f)
                        }
                        drawPath(upperOrbit, Color(0xFFD2A9FF).copy(alpha = 0.08f),
                            style = Stroke(width = 1.1f))
                        val lowerOrbit = Path().apply {
                            moveTo(-w * 0.12f, h * 0.77f)
                            cubicTo(w * 0.30f, h * 0.61f, w * 0.71f, h * 0.92f, w * 1.12f, h * 0.73f)
                        }
                        drawPath(lowerOrbit, Color(0xFFA77BDA).copy(alpha = 0.06f),
                            style = Stroke(width = 1f))
                        val stars = listOf(
                            Offset(w * 0.12f, h * 0.08f), Offset(w * 0.82f, h * 0.12f),
                            Offset(w * 0.91f, h * 0.29f), Offset(w * 0.17f, h * 0.43f),
                            Offset(w * 0.78f, h * 0.55f), Offset(w * 0.89f, h * 0.70f),
                            Offset(w * 0.23f, h * 0.82f), Offset(w * 0.62f, h * 0.94f),
                            Offset(w * 0.47f, h * 0.18f), Offset(w * 0.06f, h * 0.93f)
                        )
                        stars.forEachIndexed { index, point ->
                            drawCircle(
                                Color(0xFFEAD8FF).copy(alpha = if (index % 3 == 0) 0.38f else 0.18f),
                                radius = if (index % 3 == 0) 1.9f else 1.1f,
                                center = point
                            )
                        }
                    }
                    if (inPictureInPicture && scanning) {
                        ScanPictureInPicturePreview(
                            fa = fa,
                            progress = scanProgress,
                            scanning = scanning,
                            total = scanTotal
                        )
                    } else {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            // Home uses the full space above the fixed bottom navigation.
                            // Other destinations keep their normal scroll behaviour.
                            .then(
                                if (displayedTab == MainTab.HOME.key) Modifier
                                else Modifier.verticalScroll(rememberScrollState())
                            )
                            .padding(
                                horizontal = if (displayedTab == MainTab.HOME.key) 0.dp else 18.dp,
                                vertical = if (displayedTab == MainTab.HOME.key) 0.dp else 15.dp
                            ),
                        verticalArrangement = Arrangement.Top
                    ) {
                        when (displayedTab) {
                            MainTab.HOME.key -> HomeTopBar(
                                fa = fa,
                                onMenu = { showHomeMenu = true },
                                onLanguageChange = { language = if (fa) "en" else "fa" },
                                onStore = { activeTab = MainTab.STORE.key },
                                onSettings = { activeTab = MainTab.SETTINGS.key }
                            )
                            MainTab.SCAN.key -> ScanPageTopBar(
                                fa = fa,
                                onBack = { activeTab = MainTab.HOME.key },
                                onSettings = { activeTab = MainTab.SETTINGS.key }
                            )
                            else -> BrandHeader(
                                fa = fa,
                                onLanguageChange = { language = if (fa) "en" else "fa" },
                                onSettings = { activeTab = MainTab.SETTINGS.key }
                            )
                        }

                        when (displayedTab) {
                            MainTab.HOME.key -> DashboardScreen(
                                modifier = Modifier.weight(1f),
                                fa = fa,
                                threatIntelRefreshGeneration = threatIntelRefreshGeneration,
                                scanning = scanning,
                                result = scanResult,
                                batchReport = batchReport,
                                protectionEnabled = protectionEnabled,
                                onOpenScan = { activeTab = MainTab.SCAN.key },
                                onFileScan = launchFileScan,
                                onApkScan = launchApkScan,
                                onOpenTools = { activeTab = MainTab.TOOLS.key },
                                onOpenStore = { activeTab = MainTab.STORE.key },
                                onOpenSettings = { activeTab = MainTab.SETTINGS.key },
                                onOpenVault = { activeTab = MainTab.VAULT.key },
                                onOpenCleaner = { activeTab = MainTab.CLEANER.key }
                            )

                            MainTab.SCAN.key -> ScanCenterScreen(
                                fa = fa,
                                scanning = scanning,
                                result = scanResult,
                                batchReport = batchReport,
                                batchProgress = batchProgress,
                                scanProgress = scanProgress,
                                scanCurrent = scanCurrent,
                                scanTotal = scanTotal,
                                scanElapsedMs = scanElapsedMs,
                                deviceScanDeep = deviceScanDeep,
                                errorMessage = errorMessage,
                                notice = notice,
                                quarantining = quarantining,
                                onFileScan = launchFileScan,
                                onApkScan = launchApkScan,
                                onSelectBatchItem = { item ->
                                    selectedUri = item.uri
                                    scanResult = item.result
                                },
                                onQuarantine = { showQuarantineConfirmation = true },
                                onClearReport = {
                                    scanResult = null
                                    selectedUri = null
                                    batchReport = null
                                    errorMessage = null
                                    notice = null
                                }
                            )

                            MainTab.TOOLS.key -> SecurityToolsScreen(
                                fa = fa,
                                threatIntelRefreshGeneration = threatIntelRefreshGeneration,
                                result = scanResult,
                                protectionEnabled = protectionEnabled,
                                onToggleProtection = toggleProtection,
                                onOpenScan = { activeTab = MainTab.SCAN.key },
                                onOpenVault = { activeTab = if (accessGranted) MainTab.VAULT.key else MainTab.STORE.key },
                                onOpenCleaner = { activeTab = MainTab.CLEANER.key }
                            )

                            MainTab.CLEANER.key -> CleanerScreen(
                                fa = fa,
                                onBack = { activeTab = MainTab.TOOLS.key }
                            )

                            MainTab.VAULT.key -> QuarantineVaultScreen(
                                fa = fa,
                                refreshKey = vaultRefresh,
                                accessGranted = accessGranted,
                                onRequireAccess = { activeTab = MainTab.STORE.key },
                                onDelete = { id ->
                                    if (!accessGranted) {
                                        activeTab = MainTab.STORE.key
                                        false
                                    } else {
                                        val deleted = QuarantineVault.delete(context.applicationContext, id)
                                        if (deleted) vaultRefresh++
                                        deleted
                                    }
                                }
                            )

                            MainTab.STORE.key -> StoreScreen(
                                fa = fa,
                                billingState = billingUiState,
                                onPurchase = { productId -> billingManager?.launchPlan(productId) },
                                onRestore = { billingManager?.restorePurchases() },
                                onRefresh = { billingManager?.connect() }
                            )

                            else -> SettingsScreen(
                                fa = fa,
                                appInventoryConsent = appInventoryConsent,
                                onManageAppInventoryConsent = {
                                    if (appInventoryConsent) {
                                        InstalledAppInventoryConsent.setGranted(context, false)
                                        appInventoryConsent = false
                                        refreshProtectionService()
                                        notice = tr(
                                            fa,
                                            "رضایت بررسی فهرست برنامه‌ها لغو شد. اسکن‌های بعدی و پایش نصب برنامه‌ها از این فهرست استفاده نمی‌کنند.",
                                            "Installed-app inventory consent was revoked. Future scans and package-install monitoring will no longer use that inventory."
                                        )
                                    } else {
                                        pendingInventoryConsentAction = AppInventoryConsentAction.SETTINGS
                                        showAppInventoryDisclosure = true
                                    }
                                },
                                onLanguageChange = { language = if (fa) "en" else "fa" },
                                onPrivacy = { showPrivacy = true },
                                onAbout = { showAbout = true },
                                onFeature = { featureInfo = it }
                            )
                        }

                        Text(
                            tr(
                                fa,
                                "Antivirus AL AI  •  نسخه آزمایشی ${BuildConfig.VERSION_NAME}",
                                "Antivirus AL AI  •  DEVELOPMENT BUILD ${BuildConfig.VERSION_NAME}"
                            ),
                            color = TextTertiary,
                            fontSize = 10.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth().padding(bottom = 7.dp)
                        )
                    }
                    }
                }
            }
        }
    }

    featureInfo?.let { feature ->
        AlertDialog(
            onDismissRequest = { featureInfo = null },
            containerColor = SurfaceRaised,
            title = { Text(featureTitle(fa, feature), color = TextPrimary) },
            text = {
                if (feature == "support") {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            tr(
                                fa,
                                "برای پشتیبانی، گزارش اشکال یا پیشنهادهای مربوط به Antivirus AL AI از ایمیل رسمی زیر استفاده کن:",
                                "For support, bug reports, or suggestions about Antivirus AL AI, use the official email below:"
                            ),
                            color = TextSecondary
                        )
                        Text(
                            SUPPORT_EMAIL,
                            color = BrandTeal,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    val intent = Intent(Intent.ACTION_SENDTO).apply {
                                        data = Uri.parse("mailto:$SUPPORT_EMAIL")
                                        putExtra(Intent.EXTRA_SUBJECT, "Antivirus AL AI Support")
                                    }
                                    try {
                                        context.startActivity(intent)
                                    } catch (_: Exception) {
                                        Toast.makeText(
                                            context,
                                            tr(fa, "برنامه ایمیل روی دستگاه پیدا نشد؛ نشانی را یادداشت کن و دستی استفاده کن.", "No email app was found; note the address and use it manually."),
                                            Toast.LENGTH_LONG
                                        ).show()
                                    }
                                }
                                .padding(vertical = 4.dp)
                        )
                        Text(
                            tr(fa, "برای ارسال ایمیل، روی نشانی بالا بزن.", "Tap the address above to compose an email."),
                            color = TextTertiary,
                            fontSize = 12.sp
                        )
                    }
                } else {
                    Text(featureDescription(fa, feature), color = TextSecondary)
                }
            },
            confirmButton = {
                Button(
                    onClick = { featureInfo = null },
                    colors = ButtonDefaults.buttonColors(containerColor = BrandTeal)
                ) { Text(tr(fa, "بستن", "Close"), color = AppBackground) }
            }
        )
    }

    if (showAppInventoryDisclosure) {
        AlertDialog(
            onDismissRequest = {
                showAppInventoryDisclosure = false
                pendingInventoryConsentAction = null
            },
            containerColor = SurfaceRaised,
            title = {
                Text(
                    tr(fa, "اجازه بررسی فهرست برنامه‌ها", "Allow installed-app inspection"),
                    color = TextPrimary
                )
            },
            text = {
                Text(
                    tr(
                        fa,
                        "برای شناسایی APKهای برنامه‌های نصب‌شده، برنامه می‌تواند نام بسته‌ها و مسیر فایل‌های پایه و split APK قابل‌خواندن را از Android دریافت و فقط روی همین دستگاه بررسی کند. این اطلاعات برای تبلیغات یا تحلیل بازاریابی استفاده نمی‌شوند و به سرور ارسال نمی‌شوند. Android همچنان داده خصوصی برنامه‌های دیگر و پوشه‌های محدودشده را در اختیار این برنامه نمی‌گذارد. این رضایت جدا از مجوز «مدیریت همه فایل‌ها» است و هر زمان از تنظیمات برنامه قابل لغو است. با رد این گزینه، اسکن حافظه مشترک در صورت داشتن مجوز خودش ادامه می‌یابد، اما فهرست برنامه‌ها بررسی نمی‌شود.",
                        "To inspect installed APKs, the app can read package names and accessible base/split APK paths from Android and analyze them locally on this device. This information is not used for advertising or marketing analytics and is not sent to the server. Android still blocks other apps' private data and restricted folders. This consent is separate from All files access and can be revoked in app settings. If you decline, shared-storage scanning can still run when its separate permission is granted, but installed-app inventory will not be inspected."
                    ),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        InstalledAppInventoryConsent.setGranted(context, true)
                        appInventoryConsent = true
                        showAppInventoryDisclosure = false
                        when (pendingInventoryConsentAction) {
                            AppInventoryConsentAction.DEVICE_SCAN -> {
                                refreshProtectionService()
                                requestDeviceScan(pendingDeepScan)
                            }
                            AppInventoryConsentAction.PROTECTION -> performProtectionToggle(true)
                            AppInventoryConsentAction.SETTINGS, null -> {
                                refreshProtectionService()
                                notice = tr(
                                    fa,
                                    "رضایت بررسی محلی فهرست برنامه‌ها ثبت شد.",
                                    "Consent for local installed-app inspection was saved."
                                )
                            }
                        }
                        pendingInventoryConsentAction = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = BrandTeal)
                ) {
                    Text(tr(fa, "موافقم و ادامه بده", "Agree and continue"), color = AppBackground)
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    OutlinedButton(
                        onClick = {
                            val action = pendingInventoryConsentAction
                            showAppInventoryDisclosure = false
                            pendingInventoryConsentAction = null
                            when (action) {
                                AppInventoryConsentAction.DEVICE_SCAN -> {
                                    if (DeviceScanEngine.hasBroadStorageAccess(context)) {
                                        requestDeviceScan(pendingDeepScan)
                                    } else {
                                        notice = tr(
                                            fa,
                                            "بدون رضایت بررسی فهرست برنامه‌ها و بدون مجوز حافظه مشترک، اسکن خودکار دستگاه پوشش قابل‌اتکایی ندارد. می‌توانی یک فایل را جداگانه از انتخاب‌گر Android اسکن کنی.",
                                            "Without installed-app consent or shared-storage access, an automatic device scan has no useful coverage. You can still scan an individual file using Android's document picker."
                                        )
                                    }
                                }
                                AppInventoryConsentAction.PROTECTION -> {
                                    if (DeviceScanEngine.hasBroadStorageAccess(context)) {
                                        performProtectionToggle(true)
                                    } else {
                                        notice = tr(
                                            fa,
                                            "برای فعال‌سازی محافظت بدون پایش برنامه‌های نصب‌شده، ابتدا دسترسی حافظه مشترک را از تنظیمات Android فعال کن.",
                                            "To enable file-only protection without installed-app monitoring, first grant shared-storage access in Android settings."
                                        )
                                    }
                                }
                                AppInventoryConsentAction.SETTINGS, null -> Unit
                            }
                        }
                    ) {
                        Text(tr(fa, "فقط فایل‌های حافظه", "Shared storage only"), color = TextPrimary)
                    }
                    OutlinedButton(
                        onClick = {
                            showAppInventoryDisclosure = false
                            pendingInventoryConsentAction = null
                        }
                    ) {
                        Text(tr(fa, "انصراف", "Cancel"), color = TextPrimary)
                    }
                }
            }
        )
    }

    if (showStoragePermissionRationale) {
        AlertDialog(
            onDismissRequest = { showStoragePermissionRationale = false },
            containerColor = SurfaceRaised,
            title = {
                Text(
                    tr(fa, "اجازه اسکن حافظه", "Allow device scanning"),
                    color = TextPrimary
                )
            },
            text = {
                Text(
                    tr(
                        fa,
                        "برای اسکن گسترده فایل‌های حافظه مشترک، Android مسیر رسمی «مدیریت همه فایل‌ها» را دارد. رضایت جداگانه بررسی فهرست برنامه‌های نصب‌شده قبلاً ثبت شده است؛ این فهرست فقط روی دستگاه بررسی می‌شود و آپلود نمی‌شود. با رد مجوز حافظه، فقط APKهای برنامه‌هایی که Android مسیر خواندنشان را در اختیار می‌گذارد بررسی می‌شوند؛ فایل‌های حافظه مشترک در این نوبت اسکن نمی‌شوند. پوشه‌های خصوصی برنامه‌های دیگر و Android/data و Android/obb همچنان خارج از دسترس هستند.",
                        "Android provides the official All files access setting for broad shared-storage scanning. Separate consent to inspect installed-app inventory has already been recorded; this inventory is analyzed on-device and is not uploaded. If broad storage access is declined, only installed APK components whose paths Android exposes as readable are checked; shared-storage files are not scanned in that run. Other apps' private folders and Android/data and Android/obb remain excluded."
                    ),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showStoragePermissionRationale = false
                        val appSettingsIntent = Intent(
                            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:${context.packageName}")
                        )
                        try {
                            storageSettingsLauncher.launch(appSettingsIntent)
                        } catch (_: Exception) {
                            storageSettingsLauncher.launch(
                                Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
                            )
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = BrandTeal)
                ) {
                    Text(tr(fa, "رفتن به تنظیمات", "Open settings"), color = AppBackground)
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            showStoragePermissionRationale = false
                            executeDeviceScan(pendingDeepScan)
                            notice = tr(
                                fa,
                                "اسکن محدود برنامه‌های نصب‌شده شروع شد؛ حافظه مشترک بررسی نمی‌شود.",
                                "Installed-app-only scan started; shared storage is not included."
                            )
                        }
                    ) {
                        Text(tr(fa, "فقط اسکن برنامه‌ها", "Scan apps only"), color = TextPrimary)
                    }
                    OutlinedButton(onClick = { showStoragePermissionRationale = false }) {
                        Text(tr(fa, "انصراف", "Cancel"), color = TextPrimary)
                    }
                }
            }
        )
    }

    if (showPrivacy) {
        AlertDialog(
            onDismissRequest = { showPrivacy = false },
            containerColor = SurfaceRaised,
            title = { Text(tr(fa, "حریم خصوصی و داده‌ها", "Privacy and data"), color = TextPrimary) },
            text = {
                Text(
                    tr(
                        fa,
                        "اسکن دستگاه فقط پس از شروع توسط کاربر انجام می‌شود. فهرست برنامه‌های نصب‌شده فقط پس از رضایت جداگانه و قابل‌لغو از تنظیمات برنامه بررسی می‌شود؛ نام بسته‌ها و مسیر APKهای قابل‌خواندن فقط روی دستگاه پردازش می‌شوند و به سرور یا سامانه تبلیغاتی ارسال نمی‌شوند. اسکن گسترده حافظه مشترک به مجوز جداگانه «مدیریت همه فایل‌ها» در Android نیاز دارد. Android همچنان پوشه‌های خصوصی برنامه‌های دیگر و Android/data و Android/obb را مسدود می‌کند. استعلام آنلاین هش نیز فقط پس از تأیید جداگانه، اثرانگشت SHA-256 را می‌فرستد؛ محتوای فایل، نام و مسیر آن ارسال نمی‌شوند. قرنطینه ابتدا نسخه رمزنگاری‌شده را راستی‌آزمایی می‌کند و حذف فایل مبدأ عملی جداگانه و نیازمند تأیید کاربر است.",
                        "Device scans start only when requested by the user. Installed-app inventory is inspected only after separate, revocable consent in app settings; package names and readable APK paths are processed locally and are not sent to a server or advertising system. Broad shared-storage scanning requires the separate Android All files access setting. Android still blocks other apps' private folders and Android/data and Android/obb. Optional online hash reputation sends only the SHA-256 digest after separate confirmation; file contents, name and path are not sent. Quarantine verifies the encrypted copy first, and source deletion is a separate user-confirmed action."
                    ),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(onClick = { showPrivacy = false }) {
                    Text(tr(fa, "بستن", "Close"), color = AppBackground)
                }
            }
        )
    }

    if (showHomeMenu) {
        HomeNavigationDialog(
            fa = fa,
            onDismiss = { showHomeMenu = false },
            onSelect = { selected ->
                showHomeMenu = false
                activeTab = selected.key
            },
            onLanguageChange = {
                showHomeMenu = false
                language = if (fa) "en" else "fa"
            }
        )
    }

    if (showAbout) {
        AlertDialog(
            onDismissRequest = { showAbout = false },
            containerColor = SurfaceRaised,
            title = { Text("Antivirus AL AI", color = TextPrimary) },
            text = {
                Text(
                    tr(
                        fa,
                        "نسخه ${BuildConfig.VERSION_NAME} • ابزارهای امنیتی برای بررسی و نگهداری امن دستگاه.",
                        "Version ${BuildConfig.VERSION_NAME} • Security tools to inspect and help protect your device."
                    ),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(onClick = { showAbout = false }) {
                    Text(tr(fa, "بستن", "Close"), color = AppBackground)
                }
            }
        )
    }

    if (showQuarantineConfirmation) {
        AlertDialog(
            onDismissRequest = { showQuarantineConfirmation = false },
            containerColor = SurfaceRaised,
            title = { Text(tr(fa, "تأیید قرنطینه و حذف", "Confirm quarantine and removal"), color = TextPrimary) },
            text = {
                Text(
                    tr(
                        fa,
                        "ابتدا یک نسخه رمزنگاری‌شده AES-GCM ساخته و هش آن تأیید می‌شود؛ سپس برنامه فقط از Android یا ارائه‌دهنده فایل درخواست حذف فایل مبدأ را می‌کند. حذف ممکن است به‌دلیل محدودیت مجوز ناموفق باشد. این عملیات برنامه نصب‌شده را uninstall نمی‌کند و حذف امن فیزیکی روی حافظه فلش تضمین‌پذیر نیست.",
                        "Antivirus AL AI first creates and verifies an AES-GCM encrypted copy, then asks Android or the file provider to remove the source. Deletion can fail because of permission restrictions. This does not uninstall installed apps, and physical secure erasure cannot be guaranteed on flash storage."
                    ),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = performQuarantine,
                    colors = ButtonDefaults.buttonColors(containerColor = ColorDanger)
                ) {
                    Text(tr(fa, "قرنطینه و تلاش برای حذف", "Quarantine and attempt removal"), color = AppBackground)
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { showQuarantineConfirmation = false }) {
                    Text(tr(fa, "انصراف", "Cancel"), color = TextPrimary)
                }
            }
        )
    }
}

@Composable
private fun BrandHeader(
    fa: Boolean,
    onLanguageChange: () -> Unit,
    onSettings: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .background(
                        Brush.linearGradient(listOf(Color(0xFFE4C2FF), Color(0xFF8B42E8), Color(0xFF4D1B91))),
                        RoundedCornerShape(18.dp)
                    )
                    .border(1.dp, Color(0xFFE8D4FF).copy(alpha = 0.35f), RoundedCornerShape(18.dp)),
                contentAlignment = Alignment.Center
            ) {
                EnergyShieldMark(Modifier.size(35.dp))
            }
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    "Antivirus AL AI",
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.25.sp
                )
                Text(
                    tr(fa, "امنیت هوشمند • همیشه همراه شما", "Smart Security • Always With You"),
                    color = TextTertiary,
                    fontSize = 9.sp,
                    letterSpacing = 0.65.sp
                )
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
            HeaderAction(label = if (fa) "EN" else "فا", onClick = onLanguageChange)
            HeaderAction(icon = "settings", onClick = onSettings)
        }
    }
}

@Composable
private fun HeaderAction(
    label: String? = null,
    icon: String? = null,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier.size(40.dp).clickable(onClick = onClick),
        color = SurfaceBase,
        shape = RoundedCornerShape(13.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Color.White.copy(alpha = 0.04f))
    ) {
        Box(contentAlignment = Alignment.Center) {
            if (icon != null) {
                IconArt(icon, tint = BrandTeal, size = 19.dp)
            } else {
                Text(label.orEmpty(), color = BrandTeal, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun ScanPageTopBar(
    fa: Boolean,
    onBack: () -> Unit,    onSettings: () -> Unit
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 1.dp)
                .height(48.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                modifier = Modifier.size(42.dp).clickable(onClick = onBack),
                color = Color(0xFF211337),
                shape = RoundedCornerShape(14.dp),
                border = androidx.compose.foundation.BorderStroke(
                    1.dp, Color(0xFFB77AFF).copy(alpha = 0.26f)
                )
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text("‹", color = Color(0xFFD8B6FF), fontSize = 31.sp, fontWeight = FontWeight.Light)
                }
            }
            Text(
                tr(fa, "در حال اسکن...", "Scan center"),
                color = TextPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center
            )
            HomeHeaderAction(icon = "settings", onClick = onSettings)
        }
    }
}

@Composable
private fun MainNavigationBar(
    activeTab: String,
    fa: Boolean,
    onSelect: (MainTab) -> Unit
) {
    NavigationBar(
        modifier = Modifier.fillMaxWidth().height(62.dp),
        containerColor = Color(0xFF130A23).copy(alpha = 0.10f),
        contentColor = TextPrimary,
        tonalElevation = 0.dp
    ) {
        val items = listOf(
            NavItem(MainTab.HOME, "home", tr(fa, "خانه", "Home")),
            NavItem(MainTab.SCAN, "scan", tr(fa, "اسکن", "Scan")),
            NavItem(MainTab.TOOLS, "tools", tr(fa, "ابزارها", "Tools")),
            NavItem(MainTab.STORE, "store", tr(fa, "فروشگاه", "Store")),
            NavItem(MainTab.SETTINGS, "settings", tr(fa, "تنظیمات", "Settings"))
        )
        items.forEach { item ->
            NavigationBarItem(
                selected = activeTab == item.tab.key,
                onClick = { onSelect(item.tab) },
                icon = {
                    IconArt(
                        item.icon,
                        tint = if (activeTab == item.tab.key) Color(0xFFD49AFF) else Color(0xFF9875C5),
                        size = 13.dp
                    )
                },
                label = { Text(item.label, fontSize = 9.sp, maxLines = 1) },
                alwaysShowLabel = true,
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = Color(0xFFD49AFF),
                    selectedTextColor = Color(0xFFCE8FFF),
                    indicatorColor = Color(0xFF6426A2).copy(alpha = 0.48f),
                    unselectedIconColor = Color(0xFF9875C5),
                    unselectedTextColor = Color(0xFFA78BCB)
                )
            )
        }
    }
}

private data class NavItem(val tab: MainTab, val icon: String, val label: String)

@Composable
private fun DashboardScreen(
    modifier: Modifier = Modifier,
    fa: Boolean,
    threatIntelRefreshGeneration: Int,
    scanning: Boolean,
    result: ScanResult?,
    batchReport: FolderScanReport?,
    protectionEnabled: Boolean,
    onOpenScan: () -> Unit,
    onFileScan: () -> Unit,
    onApkScan: () -> Unit,
    onOpenTools: () -> Unit,
    onOpenStore: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenVault: () -> Unit,
    onOpenCleaner: () -> Unit
) {
    val context = LocalContext.current
    val threatFeedReady = remember(context, threatIntelRefreshGeneration) {
        ThreatFeedRuntime.currentFeed(context) != null
    }
    val hasEvidence = batchReport != null || result != null

    Column(
        modifier = modifier
            .fillMaxWidth()
            .fillMaxHeight()
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        // Keep the hero and every action menu together directly below the
        // guardian's hand instead of spreading them across the full screen.
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(13.dp)
        ) {
            HomeHeroPanel(
                fa = fa,
                scanning = scanning,
                threatFeedReady = threatFeedReady,
                hasEvidence = hasEvidence,
                onOpenScan = onOpenScan,
                onFileScan = onFileScan
            )

            // 7 mm below the guardian's hand (about 44 dp at Android's reference density).
            Spacer(Modifier.height(44.dp))

            HomeScanActionCard(
                title = tr(fa, "اسکن عمیق", "Deep scan"),
                subtitle = tr(fa, "بررسی گسترده‌تر حافظه و برنامه‌ها", "Scan your device deeply"),
                icon = "search",
                height = 60.dp,
                enabled = !scanning,
                onClick = onApkScan
            )

            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    DashboardShortcutCard(
                        modifier = Modifier.weight(1f).height(65.dp),
                        icon = "clean",
                        label = tr(fa, "پاک‌سازی", "Cleaner"),
                        onClick = onOpenCleaner
                    )
                    DashboardShortcutCard(
                        modifier = Modifier.weight(1f).height(65.dp),
                        icon = "shield",
                        label = tr(fa, "محافظ هوشمند", "Smart guard"),
                        onClick = onOpenTools
                    )
                    DashboardShortcutCard(
                        modifier = Modifier.weight(1f).height(65.dp),
                        icon = "lock",
                        label = tr(fa, "قرنطینه", "Quarantine"),
                        onClick = onOpenVault
                    )
                    DashboardShortcutCard(
                        modifier = Modifier.weight(1f).height(65.dp),
                        icon = "settings",
                        label = tr(fa, "تنظیمات", "Settings"),
                        onClick = onOpenSettings
                    )
                }
            }
        }

        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            HomeCoreLayersCard(
                fa = fa,
                protectionEnabled = protectionEnabled,
                threatFeedReady = threatFeedReady,
                onClick = onOpenTools
            )
            HomeVersionFooter(fa = fa)
        }
    }
}

@Composable
private fun HomeHeroPanel(
    fa: Boolean,
    scanning: Boolean,
    threatFeedReady: Boolean,
    hasEvidence: Boolean,
    onOpenScan: () -> Unit,
    onFileScan: () -> Unit
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(405.dp)
        ) {
            GuardianEarthScene(
                fa = fa,
                modifier = Modifier.fillMaxSize(),
                robotHeight = 310.dp
            )
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.horizontalGradient(
                            0f to Color.Transparent,
                            0.42f to Color(0xFF100522).copy(alpha = 0.10f),
                            1f to Color(0xFF100522).copy(alpha = 0.10f)
                        )
                    )
            )
            Column(
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .fillMaxWidth(0.49f)
                    .padding(top = 72.dp, end = 4.dp, start = 2.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    tr(fa, "نگهبان دیجیتال شما", "Your digital guardian"),
                    color = TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.ExtraBold,
                    textAlign = TextAlign.Center,
                    maxLines = 2
                )
                Text(
                    tr(
                        fa,
                        "نمایی روشن از امنیت و ابزارهای دستگاه",
                        "A clear view of your device security and tools"
                    ),
                    color = Color(0xFFC9B1E8),
                    fontSize = 10.sp,
                    lineHeight = 14.sp,
                    textAlign = TextAlign.Center
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(51.dp)
                        .background(Color(0xFF1A0A35).copy(alpha = 0.70f), RoundedCornerShape(19.dp))
                        .border(1.dp, Color(0xFF9A42F4).copy(alpha = 0.82f), RoundedCornerShape(19.dp)),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    HomeHeroProofCell(
                        icon = "lock",
                        label = "LOCAL",
                        modifier = Modifier.weight(1f),
                        onClick = onOpenScan
                    )
                    Box(Modifier.width(1.dp).height(28.dp).background(Color(0xFF9D54EB).copy(alpha = 0.65f)))
                    HomeHeroProofCell(
                        icon = "activity",
                        label = if (scanning) tr(fa, "اسکن", "SCAN") else "CLEAR",
                        modifier = Modifier.weight(1f),
                        onClick = onOpenScan
                    )
                    Box(Modifier.width(1.dp).height(28.dp).background(Color(0xFF9D54EB).copy(alpha = 0.65f)))
                    HomeHeroProofCell(
                        icon = "check",
                        label = if (hasEvidence) tr(fa, "شواهد", "EVIDENCE") else "EVIDENCE",
                        modifier = Modifier.weight(1f),
                        onClick = onOpenScan
                    )
                }
            }
            Box(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .offset(y = 44.dp)
            ) {
                HomeScanActionCard(
                    title = if (scanning) tr(fa, "در حال اسکن...", "Scanning...") else tr(fa, "اسکن سریع", "Quick scan"),
                    subtitle = tr(fa, "بررسی فایل‌های قابل‌دسترسی", "Scan accessible files"),
                    icon = "folder",
                    height = 70.dp,
                    enabled = !scanning,
                    onClick = onFileScan
                )
            }
        }
    }
}


@Composable
private fun HomeHeroProofCell(
    icon: String,
    label: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxHeight()
            .clickable(onClick = onClick)
            .padding(vertical = 5.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        IconArt(icon, tint = Color(0xFFD9B8FF), size = 9.dp)
        Text(
            label,
            color = Color(0xFFF0E6FF),
            fontSize = 7.5.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun HomeScanActionCard(
    title: String,
    subtitle: String,
    icon: String,
    height: Dp,
    enabled: Boolean,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(23.dp)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(height)
            .clip(shape)
            .background(
                Brush.horizontalGradient(
                    listOf(Color(0xFF24103D).copy(alpha = 0.80f), Color(0xFF170A2A).copy(alpha = 0.80f), Color(0xFF24103D).copy(alpha = 0.80f))
                ),
                shape
            )
            .border(1.dp, Color(0xFF9A35F1).copy(alpha = 0.95f), shape)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Box(
            modifier = Modifier.size(if (height >= 68.dp) 58.dp else 54.dp),
            contentAlignment = Alignment.Center
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val center = Offset(size.width / 2f, size.height / 2f)
                drawCircle(
                    color = Color(0xFFB44BFF).copy(alpha = 0.13f),
                    radius = size.minDimension * 0.49f
                )
                drawCircle(
                    color = Color(0xFFB85DFF).copy(alpha = 0.82f),
                    radius = size.minDimension * 0.43f,
                    style = Stroke(width = 1.8.dp.toPx())
                )
                drawCircle(
                    color = Color(0xFF7E2AD6).copy(alpha = 0.70f),
                    radius = size.minDimension * 0.34f,
                    style = Stroke(width = 0.8.dp.toPx())
                )
                drawCircle(
                    color = Color(0xFFD7A4FF).copy(alpha = 0.18f),
                    radius = size.minDimension * 0.27f,
                    style = Stroke(width = 0.6.dp.toPx())
                )
            }
            IconArt(icon, tint = Color(0xFFDCC1FF), size = 14.dp)
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(title, color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold, maxLines = 1)
            Text(
                subtitle,
                color = Color(0xFFC2AAE5),
                fontSize = 10.sp,
                lineHeight = 13.sp,
                maxLines = 2
            )
        }

        Box(
            modifier = Modifier
                .size(31.dp)
                .background(
                    Brush.linearGradient(listOf(Color(0xFF8B22EE), Color(0xFF5C0CC7))),
                    CircleShape
                )
                .border(1.dp, Color(0xFFD8B4FF).copy(alpha = 0.55f), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            IconArt("chevron", tint = Color.White, size = 9.dp)
        }
    }
}

@Composable
private fun HomeCoreLayersCard(
    fa: Boolean,
    protectionEnabled: Boolean,
    threatFeedReady: Boolean,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(20.dp)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(46.dp)
            .clip(shape)
            .background(
                Brush.horizontalGradient(
                    listOf(Color(0xFF201039).copy(alpha = 0.80f), Color(0xFF170A2B).copy(alpha = 0.80f), Color(0xFF241044).copy(alpha = 0.80f))
                ),
                shape
            )
            .border(1.dp, Color(0xFF7624C8).copy(alpha = 0.9f), shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        IconArt("shield_lightning", tint = Color(0xFFD7AEFF), size = 15.dp)
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(1.dp)
        ) {
            Text(
                tr(fa, "لایه‌های امنیتی", "Security layers"),
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.ExtraBold,
                maxLines = 1
            )
            Text(
                tr(fa, "وضعیت زنده قابلیت‌های پیاده‌سازی‌شده", "Live status of implemented capabilities"),
                color = Color(0xFFC1A8E3),
                fontSize = 8.sp,
                maxLines = 1
            )
        }
        val stateLabel = when {
            protectionEnabled && threatFeedReady -> tr(fa, "محافظت فعال", "Guard active")
            protectionEnabled -> tr(fa, "محافظت روشن", "Protection on")
            threatFeedReady -> tr(fa, "بانک آماده", "Intel ready")
            else -> tr(fa, "هسته آماده", "Core ready")
        }
        Row(
            modifier = Modifier
                .background(Color(0xFF063A27).copy(alpha = 0.12f), RoundedCornerShape(50))
                .border(1.dp, Color(0xFF24E77C).copy(alpha = 0.74f), RoundedCornerShape(50))
                .padding(horizontal = 8.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Box(
                Modifier
                    .size(7.dp)
                    .background(Color(0xFF25F57E), CircleShape)
            )
            Text(
                stateLabel,
                color = Color(0xFF35F18B),
                fontSize = 9.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun HomeTopBar(
    fa: Boolean,
    onMenu: () -> Unit,
    onLanguageChange: () -> Unit,
    onStore: () -> Unit,
    onSettings: () -> Unit
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp)
                .height(42.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onMenu),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(11.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(39.dp)
                        .background(
                            Brush.linearGradient(
                                listOf(Color(0xFFD78CFF), Color(0xFF8C32F4), Color(0xFF4F159D))
                            ),
                            RoundedCornerShape(14.dp)
                        )
                        .border(1.dp, Color(0xFFE9D4FF).copy(alpha = 0.55f), RoundedCornerShape(14.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    EnergyShieldMark(Modifier.size(31.dp))
                }
                Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        "Antivirus AL AI",
                        color = TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.1.sp,
                        maxLines = 1
                    )
                    Text(
                        tr(fa, "امنیت هوشمند • همیشه همراه شما", "Smart Security • Always With You"),
                        color = Color(0xFFC6A5EF),
                        fontSize = 9.sp,
                        maxLines = 1
                    )
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                HomeHeaderAction(label = if (fa) "EN" else "فا", onClick = onLanguageChange)
                HomeHeaderAction(icon = "store", onClick = onStore)
                HomeHeaderAction(icon = "settings", onClick = onSettings)
            }
        }
    }
}

@Composable
private fun HomeHeaderAction(
    label: String? = null,
    icon: String? = null,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(10.dp)
    Box(
        modifier = (if (label != null) Modifier.width(31.dp).height(27.dp) else Modifier.size(31.dp))
            .clip(shape)
            .background(
                if (label != null) Color(0xFF16082A) else Color.Transparent,
                shape
            )
            .border(
                1.dp,
                if (label != null) Color(0xFF7822C6) else Color.Transparent,
                shape
            )
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        if (label != null) {
            Text(label, color = Color(0xFFE0C6FF), fontSize = 10.sp, fontWeight = FontWeight.Bold)
        } else {
            IconArt(icon.orEmpty(), tint = Color(0xFFC58AFF), size = 14.dp)
        }
    }
}

@Composable
private fun HomeVersionFooter(fa: Boolean) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(15.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(Modifier.weight(1f).height(1.dp).background(Color(0xFF8F42D8).copy(alpha = 0.70f)))
            Text(
                "ANTIVIRUS AL AI",
                color = Color(0xFFB678F2),
                fontSize = 12.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 1.1.sp
            )
            Box(Modifier.weight(1f).height(1.dp).background(Color(0xFF8F42D8).copy(alpha = 0.70f)))
        }
        Text(
            tr(fa, "نسخه آزمایشی ${BuildConfig.VERSION_NAME}  •  Antivirus AL AI", "Test version ${BuildConfig.VERSION_NAME}  •  Antivirus AL AI"),
            color = TextTertiary,
            fontSize = 10.sp
        )
    }
}

@Composable
private fun HomeNavigationDialog(
    fa: Boolean,    onDismiss: () -> Unit,
    onSelect: (MainTab) -> Unit,
    onLanguageChange: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceRaised,
        title = { Text(tr(fa, "منوی اصلی", "Main menu"), color = TextPrimary, fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                HomeMenuItem("scan", tr(fa, "اسکن و گزارش‌ها", "Scan and reports")) { onSelect(MainTab.SCAN) }
                HomeMenuItem("tools", tr(fa, "ابزارهای امنیتی", "Security tools")) { onSelect(MainTab.TOOLS) }
                HomeMenuItem("store", tr(fa, "فروشگاه", "Store")) { onSelect(MainTab.STORE) }
                HomeMenuItem("lock", tr(fa, "قرنطینه", "Quarantine")) { onSelect(MainTab.VAULT) }
                HomeMenuItem("clean", tr(fa, "پاکسازی", "Cleaner")) { onSelect(MainTab.CLEANER) }
                HomeMenuItem("settings", tr(fa, "تنظیمات", "Settings")) { onSelect(MainTab.SETTINGS) }
                HomeMenuItem("globe", tr(fa, "تغییر زبان / Language", "Language / تغییر زبان"), onLanguageChange)
            }
        },
        confirmButton = {
            OutlinedButton(onClick = onDismiss) {
                Text(tr(fa, "بستن", "Close"), color = TextPrimary)
            }
        }
    )
}

@Composable
private fun HomeMenuItem(
    icon: String,
    label: String,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF2A1A40), RoundedCornerShape(13.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        IconArt(icon, tint = BrandTeal, size = 20.dp)
        Text(label, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun GuardianEarthScene(
    fa: Boolean,
    modifier: Modifier = Modifier,
    robotHeight: Dp? = null
) {
    Box(modifier = modifier) {
        Image(
            painter = BitmapPainter(
                image = ImageBitmap.imageResource(id = R.drawable.home_guardian_robot),
                filterQuality = FilterQuality.High
            ),
            contentDescription = tr(fa, "ربات نگهبان هوشمند AL AI", "AL AI guardian robot"),
            contentScale = ContentScale.Fit,
            modifier = Modifier
                .align(Alignment.BottomStart)
                .then(if (robotHeight != null) Modifier.height(robotHeight) else Modifier.fillMaxHeight())
                .fillMaxWidth(0.77f)
        )
    }
}


@Composable
private fun HeroSecurityCard(
    fa: Boolean,
    scanning: Boolean,
    report: FolderScanReport?,
    onOpenScan: () -> Unit,
    onScan: () -> Unit,
    onApk: () -> Unit
) {
    val cardShape = RoundedCornerShape(31.dp)
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, Color(0xFFCA9AFF).copy(alpha = 0.34f), cardShape),
        shape = cardShape,
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1A0D2B))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(
                        listOf(Color(0xFF3D1D64), Color(0xFF281344), Color(0xFF160C28))
                    )
                )
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(250.dp)
            ) {
                GuardianEarthScene(
                    fa = fa,
                    modifier = Modifier.matchParentSize()
                )
                Box(
                    modifier = Modifier
                        .matchParentSize()
                        .background(
                            Brush.verticalGradient(
                                0f to Color.Transparent,
                                0.68f to Color.Transparent,
                                1f to Color(0xFF160C28).copy(alpha = 0.28f)
                            )
                        )
                )


            }

            Column(
                modifier = Modifier.padding(horizontal = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Text(
                    tr(fa, "نگهبان هوشمند AL AI", "The AL AI guardian"),
                    color = TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.ExtraBold,
                    textAlign = TextAlign.Center
                )
                Text(
                    tr(
                        fa,
                        "امنیت دستگاهت را با اسکن سریع یا تحلیل عمیق فایل‌های قابل‌دسترسی بررسی کن.",
                        "Review your device with quick scans or deeper inspection of accessible files."
                    ),
                    color = Color(0xFFD0C0E4),
                    fontSize = 12.sp,
                    lineHeight = 19.sp,
                    textAlign = TextAlign.Center
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    GuardianValuePill(
                        icon = "lock",
                        label = tr(fa, "محلی", "LOCAL")
                    )
                    Spacer(Modifier.width(7.dp))
                    GuardianValuePill(
                        icon = "activity",
                        label = tr(fa, "شفاف", "CLEAR")
                    )
                    Spacer(Modifier.width(7.dp))
                    GuardianValuePill(
                        icon = "check",
                        label = tr(fa, "مبتنی بر شواهد", "EVIDENCE")
                    )
                }
            }

            HomeSafetyStatusCard(
                fa = fa,
                scanning = scanning,
                report = report,
                onOpenScan = onOpenScan
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 17.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Button(
                    onClick = onScan,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp)
                        .background(
                            Brush.horizontalGradient(
                                listOf(Color(0xFFE9D4FF), Color(0xFFC18BFF), Color(0xFF9857EA))
                            ),
                            RoundedCornerShape(18.dp)
                        ),
                    shape = RoundedCornerShape(18.dp),
                    contentPadding = PaddingValues(horizontal = 17.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Color.Transparent,
                        contentColor = Color(0xFF241036)
                    ),
                    elevation = ButtonDefaults.buttonElevation(
                        defaultElevation = 0.dp,
                        pressedElevation = 0.dp
                    )
                ) {
                    IconArt("lightning", tint = Color(0xFF49216E), size = 18.dp)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        if (scanning) tr(fa, "در حال اسکن…", "Scanning…")
                        else tr(fa, "اسکن سریع", "Quick scan"),
                        fontSize = 14.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Spacer(Modifier.width(9.dp))
                    IconArt("search", tint = Color(0xFF49216E), size = 18.dp)
                }

                OutlinedButton(
                    onClick = onApk,
                    modifier = Modifier.fillMaxWidth().height(49.dp),
                    shape = RoundedCornerShape(17.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp),
                    border = androidx.compose.foundation.BorderStroke(
                        1.dp, Color(0xFFDCC1FF).copy(alpha = 0.36f)
                    ),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = Color(0xFF170D2B).copy(alpha = 0.30f),
                        contentColor = Color(0xFFE9D9FF)
                    )
                ) {
                    IconArt("apps", tint = Color(0xFFC69BFF), size = 17.dp)
                    Spacer(Modifier.width(9.dp))
                    Text(
                        tr(fa, "اسکن عمیق", "Deep scan"),
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            Spacer(Modifier.height(2.dp))
        }
    }
}

@Composable
private fun GuardianValuePill(icon: String, label: String) {
    Row(
        modifier = Modifier
            .background(Color(0xFFD6B8FF).copy(alpha = 0.075f), RoundedCornerShape(50))
            .border(1.dp, Color(0xFFDCC6FF).copy(alpha = 0.13f), RoundedCornerShape(50))
            .padding(horizontal = 9.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        IconArt(icon, tint = Color(0xFFD3B2FF), size = 12.dp)
        Text(label, color = Color(0xFFD6C4EB), fontSize = 8.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun EnergyShieldMark(modifier: Modifier = Modifier) {
    Canvas(modifier) {
        val sx = size.width / 36f
        val sy = size.height / 40f
        val shield = Path().apply {
            moveTo(18f * sx, 2f * sy)
            lineTo(32f * sx, 7f * sy)
            lineTo(30f * sx, 23f * sy)
            cubicTo(28f * sx, 31f * sy, 22f * sx, 36f * sy, 18f * sx, 38f * sy)
            cubicTo(14f * sx, 36f * sy, 8f * sx, 31f * sy, 6f * sx, 23f * sy)
            lineTo(4f * sx, 7f * sy)
            close()
        }
        drawPath(shield, Brush.linearGradient(listOf(Color(0xFFEBD8FF), Color(0xFF9C60EF))))
        drawPath(shield, Color.White.copy(alpha = 0.75f), style = Stroke(width = 1.2f * sx))
        val check = Path().apply {
            moveTo(11f * sx, 20f * sy); lineTo(16f * sx, 25f * sy); lineTo(26f * sx, 14f * sy)
        }
        drawPath(check, Color(0xFF32134D), style = Stroke(width = 2.7f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round))
        drawLine(Color.White.copy(alpha = 0.42f), Offset(10f * sx, 8f * sy), Offset(18f * sx, 5f * sy),
            strokeWidth = 1.1f * sx, cap = StrokeCap.Round)
    }
}

@Composable
private fun FantasyGuardianIllustration(modifier: Modifier = Modifier) {
    Canvas(modifier) {
        val sx = size.width / 158f
        val sy = size.height / 174f
        fun p(x: Float, y: Float) = Offset(x * sx, y * sy)
        fun sz(w: Float, h: Float) = Size(w * sx, h * sy)
        fun rr(x: Float, y: Float, w: Float, h: Float, radius: Float, color: Color) {
            drawRoundRect(color = color, topLeft = p(x, y), size = sz(w, h),
                cornerRadius = CornerRadius(radius * sx, radius * sy))
        }
        fun gradientRect(x: Float, y: Float, w: Float, h: Float, radius: Float, colors: List<Color>) {
            drawRoundRect(
                brush = Brush.linearGradient(colors, start = p(x, y), end = p(x + w, y + h)),
                topLeft = p(x, y), size = sz(w, h),
                cornerRadius = CornerRadius(radius * sx, radius * sy)
            )
        }

        // Soft energy field and concentric orbital rings.
        val core = p(78f, 76f)
        drawCircle(
            brush = Brush.radialGradient(
                listOf(Color(0xFFE8CFFF).copy(alpha = 0.30f),
                    Color(0xFFB66CFF).copy(alpha = 0.17f),
                    Color(0xFF6D36B2).copy(alpha = 0.045f), Color.Transparent),
                center = core, radius = 91f * sx
            ), radius = 91f * sx, center = core
        )
        val orbitBack = Path().apply {
            moveTo(7f * sx, 91f * sy)
            cubicTo(18f * sx, 19f * sy, 128f * sx, 11f * sy, 151f * sx, 81f * sy)
            cubicTo(139f * sx, 150f * sy, 30f * sx, 160f * sy, 7f * sx, 91f * sy)
        }
        drawPath(orbitBack, Color(0xFFD9B7FF).copy(alpha = 0.25f), style = Stroke(width = 1.15f * sx))
        drawPath(orbitBack, Color(0xFF8D56C8).copy(alpha = 0.16f),
            style = Stroke(width = 4.2f * sx))
        drawCircle(Color(0xFFF4E8FF), radius = 2.4f * sx, center = p(18f, 65f))
        drawCircle(Color(0xFFC38AFF), radius = 2.1f * sx, center = p(137f, 42f))
        drawCircle(Color(0xFF9E6BD5), radius = 1.7f * sx, center = p(143f, 120f))

        // Rear silhouette, lower body and shoulder armour.
        rr(36f, 101f, 86f, 54f, 22f, Color(0xFF29143F))
        gradientRect(39f, 96f, 80f, 57f, 21f,
            listOf(Color(0xFF9A68CB), Color(0xFF593184), Color(0xFF321B50)))
        rr(47f, 108f, 64f, 39f, 14f, Color(0xFF26133C))
        gradientRect(49f, 106f, 60f, 39f, 13f,
            listOf(Color(0xFFDCC6FA), Color(0xFFA77BE0), Color(0xFF6A429B)))
        drawLine(Color.White.copy(alpha = 0.52f), p(59f, 111f), p(98f, 111f),
            strokeWidth = 1.3f * sx, cap = StrokeCap.Round)

        // Side energy fins and their illuminated inner edges.
        gradientRect(20f, 57f, 17f, 39f, 8f,
            listOf(Color(0xFF9A6BD1), Color(0xFF4B286E), Color(0xFF321849)))
        gradientRect(121f, 57f, 17f, 39f, 8f,
            listOf(Color(0xFF9A6BD1), Color(0xFF4B286E), Color(0xFF321849)))
        rr(25f, 64f, 5f, 24f, 3f, Color(0xFFD6B1FF).copy(alpha = 0.68f))
        rr(128f, 64f, 5f, 24f, 3f, Color(0xFFD6B1FF).copy(alpha = 0.68f))

        // Head shell: dark under-shell, metallic outer casing and glass visor.
        rr(30f, 23f, 98f, 91f, 32f, Color(0xFF321A50))
        gradientRect(33f, 18f, 92f, 88f, 31f,
            listOf(Color(0xFFFFF0FF), Color(0xFFDCC2FF), Color(0xFFAC7BEA), Color(0xFF7547B4)))
        drawRoundRect(
            brush = Brush.linearGradient(
                listOf(Color.White.copy(alpha = 0.52f), Color.Transparent, Color(0xFF633B98).copy(alpha = 0.20f)),
                start = p(43f, 22f), end = p(111f, 102f)
            ),
            topLeft = p(39f, 24f), size = sz(80f, 77f),
            cornerRadius = CornerRadius(27f * sx, 27f * sy)
        )
        rr(43f, 38f, 72f, 48f, 21f, Color(0xFF28153E))
        gradientRect(46f, 40f, 66f, 43f, 19f,
            listOf(Color(0xFF43265F), Color(0xFF160D28)))
        drawLine(Color.White.copy(alpha = 0.82f), p(53f, 26f), p(91f, 21f),
            strokeWidth = 2.4f * sx, cap = StrokeCap.Round)
        drawLine(Color(0xFFB88BEA).copy(alpha = 0.45f), p(105f, 32f), p(114f, 43f),
            strokeWidth = 1.1f * sx, cap = StrokeCap.Round)

        // Twin luminous eyes with layered bloom and glass highlights.
        listOf(66f, 94f).forEach { x ->
            drawCircle(Color(0xFFB981FF).copy(alpha = 0.22f), radius = 12f * sx, center = p(x, 61f))
            drawCircle(Color(0xFF9D63E8).copy(alpha = 0.34f), radius = 8f * sx, center = p(x, 61f))
            drawRoundRect(
                brush = Brush.verticalGradient(listOf(Color(0xFFF4DFFF), Color(0xFFB97BFF), Color(0xFF8751D1)),
                    startY = 51f * sy, endY = 72f * sy),
                topLeft = p(x - 4f, 53f), size = sz(8f, 16f),
                cornerRadius = CornerRadius(4f * sx, 4f * sy)
            )
            drawCircle(Color.White.copy(alpha = 0.90f), radius = 1.5f * sx, center = p(x - 1.5f, 56f))
        }

        // Shield is built from a shadow, bevel, face and a glass-like highlight.
        val shield = Path().apply {
            moveTo(79f * sx, 91f * sy)
            lineTo(126f * sx, 105f * sy)
            lineTo(120f * sx, 137f * sy)
            cubicTo(116f * sx, 153f * sy, 94f * sx, 164f * sy, 79f * sx, 170f * sy)
            cubicTo(64f * sx, 164f * sy, 42f * sx, 153f * sy, 38f * sx, 137f * sy)
            lineTo(32f * sx, 105f * sy)
            close()
        }
        val shieldShadow = Path().apply {
            addPath(shield)
            translate(Offset(2.2f * sx, 3.5f * sy))
        }
        drawPath(shieldShadow, Color(0xFF160B27).copy(alpha = 0.78f))
        drawPath(shield, Color(0xFF4B2774))
        drawPath(shield, Brush.linearGradient(
            listOf(Color(0xFFFFEFFF), Color(0xFFE0C5FF), Color(0xFFB47CFF), Color(0xFF713BBE)),
            start = p(43f, 94f), end = p(116f, 166f)
        ))
        drawPath(shield, Color.White.copy(alpha = 0.82f), style = Stroke(width = 1.55f * sx))
        val innerShield = Path().apply {
            moveTo(79f * sx, 97f * sy)
            lineTo(119f * sx, 109f * sy)
            lineTo(114f * sx, 136f * sy)
            cubicTo(110f * sx, 149f * sy, 91f * sx, 159f * sy, 79f * sx, 164f * sy)
            cubicTo(67f * sx, 159f * sy, 48f * sx, 149f * sy, 44f * sx, 136f * sy)
            lineTo(39f * sx, 109f * sy)
            close()
        }
        drawPath(innerShield, Color(0xFF9E65E8).copy(alpha = 0.20f), style = Stroke(width = 1f * sx))
        val facet = Path().apply {
            moveTo(79f * sx, 97f * sy)
            lineTo(119f * sx, 109f * sy)
            lineTo(79f * sx, 123f * sy)
            lineTo(39f * sx, 109f * sy)
            close()
        }
        drawPath(facet, Color.White.copy(alpha = 0.15f))
        drawLine(Color.White.copy(alpha = 0.48f), p(48f, 108f), p(78f, 99f),
            strokeWidth = 1.5f * sx, cap = StrokeCap.Round)
        val check = Path().apply {
            moveTo(59f * sx, 128f * sy)
            lineTo(73f * sx, 141f * sy)
            lineTo(101f * sx, 112f * sy)
        }
        drawPath(check, Color(0xFF7B45C2).copy(alpha = 0.65f),
            style = Stroke(width = 6f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round))
        drawPath(check, Color.White,
            style = Stroke(width = 3.4f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round))

        // Floating crystal spark and small energy particles.
        val sparkle = Path().apply {
            moveTo(143f * sx, 87f * sy)
            lineTo(147f * sx, 97f * sy)
            lineTo(157f * sx, 101f * sy)
            lineTo(147f * sx, 105f * sy)
            lineTo(143f * sx, 115f * sy)
            lineTo(139f * sx, 105f * sy)
            lineTo(129f * sx, 101f * sy)
            lineTo(139f * sx, 97f * sy)
            close()
        }
        drawPath(sparkle, Brush.linearGradient(listOf(Color.White, Color(0xFFC99BFF))))
        drawCircle(Color.White.copy(alpha = 0.86f), radius = 1.7f * sx, center = p(25f, 112f))
        drawCircle(Color(0xFFD6B5FF), radius = 1.3f * sx, center = p(132f, 27f))
    }
}

@Composable
private fun StatusCard(
    modifier: Modifier,
    icon: String,
    title: String,
    value: String,
    detail: String,
    tint: Color
) {
    val shape = RoundedCornerShape(23.dp)
    Card(
        modifier = modifier.border(
            androidx.compose.foundation.BorderStroke(1.dp, tint.copy(alpha = 0.24f)),
            shape
        ),
        shape = shape,
        colors = CardDefaults.cardColors(containerColor = Color(0xFF171027))
    ) {
        Box(
            Modifier
                .fillMaxWidth()
                .background(
                    Brush.linearGradient(
                        listOf(tint.copy(alpha = 0.13f), Color(0xFF211532), Color(0xFF171027))
                    )
                )
                .padding(horizontal = 14.dp, vertical = 15.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        Modifier
                            .size(38.dp)
                            .background(tint.copy(alpha = 0.14f), RoundedCornerShape(13.dp))
                            .border(1.dp, tint.copy(alpha = 0.20f), RoundedCornerShape(13.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        IconArt(icon, tint = tint, size = 20.dp)
                    }
                    Box(
                        Modifier
                            .size(8.dp)
                            .background(tint, CircleShape)
                    )
                }
                Text(
                    title,
                    color = TextSecondary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    value,
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.ExtraBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    detail,
                    color = TextTertiary,
                    fontSize = 10.sp,
                    maxLines = 2,
                    lineHeight = 14.sp
                )
            }
        }
    }
}

@Composable
private fun SectionTitle(
    title: String,
    detail: String,
    action: String? = null,
    onAction: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Bottom
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(3.dp), modifier = Modifier.weight(1f)) {
            Text(title, color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Text(detail, color = TextSecondary, fontSize = 11.sp)
        }
        if (action != null && onAction != null) {
            Text(
                action,
                modifier = Modifier.clickable(onClick = onAction).padding(start = 8.dp, top = 6.dp, bottom = 4.dp),
                color = BrandTeal,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@Composable
private fun EyebrowLabel(text: String) {
    Text(
        text,
        color = BrandTeal,
        fontSize = 10.sp,
        letterSpacing = 0.75.sp,
        fontWeight = FontWeight.Bold
    )
}

@Composable
private fun StatusBadge(text: String, tint: Color) {
    Surface(color = tint.copy(alpha = 0.11f), shape = RoundedCornerShape(50)) {
        Text(
            text,
            color = tint,
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp)
        )
    }
}

@Composable
private fun RecentScanCard(
    fa: Boolean,
    result: ScanResult,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        shape = RoundedCornerShape(19.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Row(
            modifier = Modifier.padding(15.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                Modifier.size(42.dp).background(BrandBlue.copy(alpha = 0.12f), RoundedCornerShape(13.dp)),
                contentAlignment = Alignment.Center
            ) {
                IconArt("scan_clock", tint = BrandBlue, size = 21.dp)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(tr(fa, "آخرین گزارش اسکن", "Latest scan report"), color = TextSecondary, fontSize = 10.sp)
                Text(result.displayName, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(verdictTitle(result.verdict, fa), color = verdictColor(result.verdict), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            }
            IconArt("chevron", tint = TextTertiary, size = 17.dp)
        }
    }
}

@Composable
private fun QuickActionCard(
    modifier: Modifier,
    icon: String,
    title: String,    caption: String,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(20.dp)
    Card(
        modifier = modifier.border(1.dp, BrandTeal.copy(alpha = 0.15f), shape).clickable(onClick = onClick),
        shape = shape, colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Row(
            modifier = Modifier.background(Brush.linearGradient(
                listOf(Color(0xFF332052).copy(alpha = 0.72f), SurfaceBase)
            )).padding(13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(Modifier.size(41.dp).background(
                Brush.linearGradient(listOf(Color(0xFFB985FF).copy(alpha = 0.24f), BrandBlue.copy(alpha = 0.12f))),
                RoundedCornerShape(13.dp)
            ), contentAlignment = Alignment.Center) {
                IconArt(icon, tint = BrandTeal, size = 21.dp)
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                Text(caption, color = TextSecondary, fontSize = 10.sp, maxLines = 1)
            }
        }
    }
}

@Composable
private fun MiniFeatureCard(
    modifier: Modifier,
    icon: String,
    title: String,
    subtitle: String,
    status: String,
    tint: Color
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            IconArt(icon, tint = tint, size = 22.dp)
            Text(title, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            Text(subtitle, color = TextSecondary, fontSize = 10.sp, maxLines = 2)
            StatusBadge(status, tint)
        }
    }
}

@Composable
private fun StorePromoCard(fa: Boolean, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        shape = RoundedCornerShape(21.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceSoft)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Brush.horizontalGradient(listOf(Color(0xFF48236F), Color(0xFF241442))))
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(13.dp)
        ) {
            Box(
                Modifier.size(45.dp).background(BrandTeal.copy(alpha = 0.12f), RoundedCornerShape(14.dp)),
                contentAlignment = Alignment.Center
            ) {
                IconArt("store", tint = BrandTeal, size = 23.dp)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(tr(fa, "طرح‌های اشتراک و فروشگاه", "Plans & membership"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(tr(fa, "امکانات FREE، PLUS و FAMILY را ببین", "Explore FREE, PLUS and FAMILY"), color = TextSecondary, fontSize = 10.sp)
            }
            IconArt("chevron", tint = BrandTeal, size = 18.dp)
        }
    }
}

@Composable
private fun DashboardShortcutCard(
    modifier: Modifier = Modifier,
    icon: String,
    label: String,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = modifier
            .clip(shape)
            .clickable(onClick = onClick)
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF35165B).copy(alpha = 0.80f), Color(0xFF1B102F).copy(alpha = 0.80f), Color(0xFF170C2B).copy(alpha = 0.80f))
                ),
                shape
            )
            .border(1.dp, Color(0xFF922BEA).copy(alpha = 0.90f), shape)
            .padding(horizontal = 2.dp, vertical = 5.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        IconArt(icon, tint = Color(0xFFE0C2FF), size = 14.dp)
        Text(
            label,
            color = Color(0xFFF0E5FF),
            fontSize = 9.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun HomeSafetyStatusCard(
    fa: Boolean,
    scanning: Boolean,
    report: FolderScanReport?,
    onOpenScan: () -> Unit
) {
    val context = LocalContext.current
    val threatFeedReady = ThreatFeedRuntime.currentFeed(context) != null
    val hasMissingThreatFeed = report != null && !threatFeedReady
    // Reserve red for an exact known-malware reputation match.
    // Permission/metadata heuristics and PUA are review signals, not proof of infection.
    // Use aggregate counters, not the bounded 60-item preview, for dashboard status.
    val hasConfirmedMalware = (report?.knownMalwareCount ?: 0) > 0
    val hasReviewFindings = (report?.suspiciousCount ?: 0) > 0
    val hasUnknown = (report?.unclassifiedCount ?: 0) > 0
    // Unsupported formats and uncertain verdicts require review; neither is a clean verdict.
    val hasIncompleteResults = hasUnknown ||
        report?.failures?.isNotEmpty() == true ||
        report?.truncated == true ||
        (report?.skippedFiles ?: 0) > 0 ||
        hasMissingThreatFeed
    val accent = when {
        hasConfirmedMalware -> ColorDanger
        scanning || report == null || hasReviewFindings || hasIncompleteResults -> ColorWarning
        else -> ColorSuccess
    }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpenScan)
            .border(1.dp, accent.copy(alpha = 0.25f), RoundedCornerShape(23.dp)),
        shape = RoundedCornerShape(23.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF211337))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.horizontalGradient(
                        listOf(accent.copy(alpha = 0.12f), Color(0xFF211337), Color(0xFF1A102C))
                    )
                )
                .padding(horizontal = 17.dp, vertical = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(13.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(76.dp)
                    .background(accent.copy(alpha = 0.13f), CircleShape)
                    .border(1.5.dp, accent.copy(alpha = 0.55f), CircleShape),
                contentAlignment = Alignment.Center
            ) {
                // Keep the full shield/biohazard mark inside a larger, uncropped status medallion.
                if (hasConfirmedMalware) {
                    IconArt("biohazard", tint = accent, size = 28.dp)
                } else {
                    HighQualityShieldIcon(tint = accent, size = 56.dp)
                }
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    when {
                        scanning -> tr(fa, "اسکن دستگاه در حال اجراست", "Device scan is running")
                        report == null -> tr(fa, "هنوز اسکن دستگاه انجام نشده", "No device scan yet")
                        hasConfirmedMalware -> tr(fa, "بدافزار شناخته‌شده پیدا شد", "Known malware detected")
                        hasReviewFindings -> tr(fa, "موارد مشکوک برای بررسی وجود دارد", "Items need security review")
                        hasMissingThreatFeed -> tr(fa, "بانک تهدید معتبر در دسترس نیست؛ پاک بودن تأیید نشده", "Threat feed unavailable; clean status is not verified")
                        hasIncompleteResults -> tr(fa, "بعضی فایل‌ها نتیجه قطعی ندارند یا کامل اسکن نشدند", "Some files have no definitive verdict or were not fully scanned")
                        else -> tr(fa, "در محدوده اسکن‌شده مورد مشکوکی پیدا نشد", "No suspicious item found in the scanned scope")
                    },
                    color = accent,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Text(
                    when {
                        scanning -> tr(fa, "برای مشاهده جزئیات به مرکز اسکن برو", "Open the scan center for live details")
                        report == null -> tr(fa, "برای بررسی فایل‌های قابل‌دسترسی اسکن را شروع کن", "Start a scan to inspect accessible files")
                        else -> tr(
                            fa,
                            "فهرست‌شده ${report.discoveredFiles} • تحلیل‌شده ${report.scannedCount} • تهدید/مشکوک واقعی ${report.suspiciousCount}",
                            "${report.discoveredFiles} listed • ${report.scannedCount} analyzed • ${report.suspiciousCount} actual threat/review findings"
                        )
                    },
                    color = TextSecondary,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
            }
            IconArt("chevron", tint = accent, size = 18.dp)
        }
    }
}

@Composable
private fun NeonProgressRing(progress: Float, modifier: Modifier = Modifier) {
    val bounded = progress.coerceIn(0f, 1f)
    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = size.minDimension * 0.085f
            val inset = stroke / 2f
            val arcSize = androidx.compose.ui.geometry.Size(
                size.width - stroke,
                size.height - stroke
            )
            drawArc(
                color = Color(0xFF7136B5).copy(alpha = 0.48f),
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            drawArc(
                brush = Brush.sweepGradient(
                    listOf(Color(0xFFE8C9FF), Color(0xFFB66CFF), Color(0xFF8B39F5), Color(0xFFE8C9FF))
                ),
                startAngle = -90f,
                sweepAngle = 360f * bounded,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            drawCircle(
                color = Color(0xFFC99AFF).copy(alpha = 0.08f),
                radius = size.minDimension * 0.30f
            )
        }
        EnergyShieldMark(Modifier.size(35.dp))
    }
}

@Composable
private fun ScanCenterScreen(
    fa: Boolean,
    scanning: Boolean,
    result: ScanResult?,
    batchReport: FolderScanReport?,
    batchProgress: String?,
    scanProgress: Float,
    scanCurrent: Int,
    scanTotal: Int,
    scanElapsedMs: Long,
    deviceScanDeep: Boolean,
    errorMessage: String?,
    notice: String?,
    quarantining: Boolean,
    onFileScan: () -> Unit,
    onApkScan: () -> Unit,
    onSelectBatchItem: (FolderScanItem) -> Unit,
    onQuarantine: () -> Unit,
    onClearReport: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(15.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            EyebrowLabel(tr(fa, "تحلیل محلی", "ON-DEVICE ANALYSIS"))
            Text(tr(fa, "مرکز اسکن", "Scan center"), color = TextPrimary, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Text(
                tr(fa, "بدون انتخاب پوشه؛ اسکن سریع برای نقاط پرخطر است و اسکن عمیق تمام محدوده قابل‌دسترسی را بررسی می‌کند.", "No folder picker. Quick scan focuses on priority locations; Deep scan inspects the full accessible scope."),
                color = TextSecondary,
                fontSize = 12.sp
            )
        }

        ScanModeCard(
            icon = "file",
            title = tr(fa, "اسکن سریع", "Quick scan"),
            description = tr(fa, "اسکن سریع روی APKهای قابل‌خواندن و مسیرهای پرخطر مثل Download، Downloads، Bluetooth و Android/media تمرکز می‌کند. برای پوشش گسترده‌تر حافظه، اسکن عمیق را اجرا کن.", "Quick scan focuses on readable APKs and higher-risk locations such as Download, Downloads, Bluetooth and Android/media. Run Deep scan for broader accessible-storage coverage."),
            tag = tr(fa, "قابل استفاده", "AVAILABLE"),
            enabled = !scanning,
            onClick = onFileScan
        )
        ScanModeCard(
            icon = "apk",
            title = tr(fa, "اسکن عمیق", "Deep scan"),
            description = tr(fa, "حافظه اشتراکیِ قابل‌دسترسی، فایل‌های پنهانِ قابل‌خواندن و APKهای نصب‌شده بررسی می‌شوند؛ سقف اسکن ۱۰۰٬۰۰۰ فایل و ۲۵ گیگابایت داده است. هر فایل حداکثر ۲۰۰ مگابایت است.", "Checks accessible shared storage, readable hidden files and installed-app APK archives, up to 100,000 files and 25 GB total. Each file is limited to 200 MB."),
            tag = tr(fa, "قابل استفاده", "AVAILABLE"),
            enabled = !scanning,
            onClick = onApkScan
        )
        InfoBanner(
            title = tr(fa, "محدودیت واقعی Android", "Android access boundary"),
            body = tr(
                fa,
                "برای اسکن خودکار باید اجازه «مدیریت همه فایل‌ها» را در تنظیمات فعال کنی. حتی با این اجازه، Android داده خصوصی برنامه‌های دیگر و پوشه‌های Android/data و Android/obb را در اختیار این برنامه نمی‌گذارد.",
                "Automatic scanning requires All files access in Android settings. Even then, Android blocks other apps' private data and the Android/data and Android/obb directories."
            ),
            warning = true
        )

        if (scanning) {
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceBase),
                shape = RoundedCornerShape(18.dp)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                        IconArt("scan", tint = BrandTeal, size = 19.dp)
                        Text(tr(fa, "در حال اسکن حافظه دستگاه…", "Scanning device storage…"), color = TextPrimary, fontWeight = FontWeight.SemiBold)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(18.dp)
                    ) {
                        NeonProgressRing(progress = scanProgress, modifier = Modifier.size(116.dp))
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                            Text(
                                tr(fa, "تحلیل زنده فایل‌ها", "LIVE FILE ANALYSIS"),
                                color = BrandTeal,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 0.7.sp
                            )
                            Text(
                                "${(scanProgress * 100).toInt()}٪",
                                color = TextPrimary,
                                fontSize = 29.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                            Text(
                                tr(fa, "فایل‌ها و APKهای قابل‌دسترسی بدون نصب یا اجرا بررسی می‌شوند.", "Accessible files and APKs are inspected without installation or execution."),
                                color = TextSecondary,
                                fontSize = 10.sp,
                                lineHeight = 15.sp,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    LiveScanMetric(
                        modifier = Modifier.fillMaxWidth(),
                        label = tr(fa, "زمان سپری‌شده", "Elapsed time"),
                        value = formatScanDuration(scanElapsedMs)
                    )
                }
            }
        }

        errorMessage?.let {
            InfoBanner(tr(fa, "اسکن انجام نشد", "Scan failed"), it, warning = true)
        }
        notice?.let {
            InfoBanner(tr(fa, "وضعیت قرنطینه", "Quarantine status"), it, warning = false)
        }

        batchReport?.let { report ->
            BatchScanSummaryCard(
                report = report,
                fa = fa,
                deep = deviceScanDeep,
                onSelect = onSelectBatchItem
            )
        }

        result?.let {
            ScanResultCard(
                result = it,
                fa = fa,
                quarantining = quarantining,
                onQuarantine = onQuarantine,
                onClear = onClearReport
            )
        }

        if (result == null && batchReport == null && errorMessage == null) {
            InfoBanner(
                title = tr(fa, "پیش از شروع", "Before you start"),
                body = tr(
                    fa,
                    "فقط فایل‌های متعلق به خودت یا فایل‌هایی را که اجازه بررسی‌شان را داری انتخاب کن. موتور فعلی هنوز بانک امضای بدافزار تولیدی ندارد.",
                    "Select only files you own or are authorized to inspect. The current engine does not yet contain a production malware-signature database."
                ),
                warning = false
            )
        }
    }
}

@Composable
private fun CompactScanProgressRing(
    progress: Float,
    scanning: Boolean,
    hasInventory: Boolean,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "compact-scan-ring")
    val rotation by transition.animateFloat(
        initialValue = -90f,
        targetValue = 270f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1250, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "compact-scan-ring-rotation"
    )
    val bounded = progress.coerceIn(0f, 1f)
    Box(
        modifier = modifier
            .background(Color(0xFF241238).copy(alpha = 0.94f), CircleShape)
            .border(1.dp, Color(0xFFB77AFF).copy(alpha = 0.28f), CircleShape),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize().padding(4.dp)) {
            val stroke = size.minDimension * 0.105f
            val inset = stroke / 2f
            val arcSize = Size(size.width - stroke, size.height - stroke)
            drawArc(
                color = Color(0xFF6D4A8B).copy(alpha = 0.72f),
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            if (scanning && !hasInventory) {
                drawArc(
                    brush = Brush.sweepGradient(
                        listOf(Color.Transparent, Color(0xFFE7CBFF), Color(0xFF9B55F4))
                    ),
                    startAngle = rotation,
                    sweepAngle = 112f,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
            } else {
                drawArc(
                    brush = Brush.sweepGradient(
                        listOf(Color(0xFFE8C9FF), Color(0xFFB66CFF), Color(0xFF8B39F5), Color(0xFFE8C9FF))
                    ),
                    startAngle = -90f,
                    sweepAngle = 360f * bounded,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
            }
        }
        Text(
            text = if (scanning && !hasInventory) "…" else "${(bounded * 100f).toInt()}٪",
            color = Color(0xFFF3E8FF),
            fontSize = 11.sp,
            fontWeight = FontWeight.ExtraBold
        )
    }
}

@Composable
private fun ScanPictureInPicturePreview(
    fa: Boolean,
    progress: Float,
    scanning: Boolean,
    total: Int
) {
    val transition = rememberInfiniteTransition(label = "scan-pip-beam")
    val beamPosition by transition.animateFloat(
        initialValue = if (scanning) -0.08f else 0.5f,
        targetValue = if (scanning) 1.08f else 0.5f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1550, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "scan-pip-beam-position"
    )
    val percent = (progress.coerceIn(0f, 1f) * 100f).toInt()
    Box(
        modifier = Modifier.fillMaxSize().clip(RoundedCornerShape(19.dp))
            .background(Brush.horizontalGradient(
                listOf(Color(0xFF170D2A), Color(0xFF2B1745), Color(0xFF120B20))
            ))
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(Color(0xFFB777FF).copy(alpha = 0.30f), Color.Transparent),
                    center = Offset(w * 0.82f, h * 0.48f), radius = h * 0.92f
                ),
                radius = h * 0.92f, center = Offset(w * 0.82f, h * 0.48f)
            )
            drawRoundRect(
                color = Color(0xFFE7C9FF).copy(alpha = 0.08f),
                topLeft = Offset(w * 0.04f, h * 0.10f),
                size = Size(w * 0.92f, h * 0.80f),
                cornerRadius = CornerRadius(18.dp.toPx())
            )
        }
        Box(
            modifier = Modifier.align(Alignment.CenterEnd)
                .fillMaxHeight().width(116.dp)
                .clip(RoundedCornerShape(14.dp))
        ) {
            GuardianEarthScene(
                fa = fa,
                modifier = Modifier.fillMaxSize()
            )
        }
        if (scanning) {
            Canvas(Modifier.fillMaxSize()) {
                val beamY = size.height * beamPosition
                val beamHalfHeight = 13.dp.toPx()
                val imageZoneLeft = size.width * 0.58f
                drawRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            Color.Transparent,
                            Color(0xFFC99AFF).copy(alpha = 0.08f),
                            Color(0xFFF0DFFF).copy(alpha = 0.62f),
                            Color(0xFFB66CFF).copy(alpha = 0.18f),
                            Color.Transparent
                        ),
                        startY = beamY - beamHalfHeight, endY = beamY + beamHalfHeight
                    ),
                    topLeft = Offset(imageZoneLeft, beamY - beamHalfHeight),
                    size = Size(size.width - imageZoneLeft, beamHalfHeight * 2f)
                )
                drawLine(
                    color = Color(0xFFEBD7FF).copy(alpha = 0.74f),
                    start = Offset(imageZoneLeft, beamY), end = Offset(size.width, beamY),
                    strokeWidth = 1.2.dp.toPx()
                )
            }
        }
        Row(
            modifier = Modifier.align(Alignment.CenterStart)
                .fillMaxWidth(0.70f)
                .padding(start = 11.dp, end = 5.dp, top = 9.dp, bottom = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            CompactScanProgressRing(
                progress = progress,
                scanning = scanning,
                hasInventory = total > 0,
                modifier = Modifier.size(58.dp)
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    Box(Modifier.size(7.dp).background(if (scanning) BrandTeal else ColorSuccess, CircleShape))
                    Text(
                        tr(fa, if (scanning) "اسکن زنده" else "اسکن تکمیل شد", if (scanning) "LIVE SCAN" else "SCAN COMPLETE"),
                        color = if (scanning) BrandTeal else ColorSuccess,
                        fontSize = 9.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 0.5.sp
                    )
                }
                Text(
                    tr(fa, if (scanning) "ربات در حال بررسی است" else "بررسی به پایان رسید",
                        if (scanning) "Guardian is scanning" else "Scan is complete"),
                    color = TextPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold,
                    maxLines = 2, overflow = TextOverflow.Ellipsis
                )
                Text(
                    tr(
                        fa,
                        if (scanning && total <= 0) "در حال شمارش فایل‌ها…" else if (scanning) "پیشرفت اسکن: $percent٪" else "گزارش آماده است",
                        if (scanning && total <= 0) "Counting files…" else if (scanning) "Scan progress: $percent%" else "Report ready"
                    ),
                    color = TextSecondary, fontSize = 8.sp,
                    maxLines = 2, overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun LiveScanMetric(modifier: Modifier = Modifier, label: String, value: String) {
    Column(
        modifier = modifier
            .background(Color(0xFF160D27), RoundedCornerShape(13.dp))            .border(1.dp, Color(0xFFB77AFF).copy(alpha = 0.16f), RoundedCornerShape(13.dp))
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(label, color = TextTertiary, fontSize = 9.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(value, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
    }
}

private fun formatScanDuration(durationMs: Long): String {
    val totalSeconds = (durationMs / 1000L).coerceAtLeast(0L)
    val hours = totalSeconds / 3600L
    val minutes = (totalSeconds % 3600L) / 60L
    val seconds = totalSeconds % 60L
    return if (hours > 0L) {
        "%02d:%02d:%02d".format(hours, minutes, seconds)
    } else {
        "%02d:%02d".format(minutes, seconds)
    }
}

@Composable
private fun BatchScanSummaryCard(
    report: FolderScanReport,
    fa: Boolean,
    deep: Boolean,
    onSelect: (FolderScanItem) -> Unit
) {
    var showAllResults by remember { mutableStateOf(false) }
    val importantItems = report.items.filter { item ->
        item.result.verdict in setOf(ScanVerdict.KNOWN_MALWARE, ScanVerdict.POTENTIALLY_UNWANTED, ScanVerdict.SUSPICIOUS)
    }
    val visibleItems = importantItems.take(if (showAllResults) 60 else 8)
    val incompleteCoverage = !report.fullScanCoverage ||
        report.skippedFiles > 0 ||
        report.unaccountedFiles > 0 ||
        report.unclassifiedCount > 0 ||
        report.failures.isNotEmpty()
    Card(shape = RoundedCornerShape(21.dp), colors = CardDefaults.cardColors(containerColor = SurfaceBase)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Text(if (deep) tr(fa, "نتیجه اسکن عمیق", "Deep scan results") else tr(fa, "نتیجه اسکن سریع", "Quick scan results"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp)
            if (!deep) {
                Text(
                    tr(
                        fa,
                        "این مرحله عمداً روی برنامه‌های نصب‌شده و پوشه‌های پرخطر تمرکز می‌کند؛ فایل‌های سایر پوشه‌ها در اسکن سریع بررسی نشده‌اند. برای پوشش گستردهٔ حافظه، اسکن عمیق را اجرا کن.",
                        "This quick pass intentionally focuses on installed apps and priority folders. Files in other folders are not covered by Quick scan; use Deep scan for broader storage coverage."
                    ),
                    color = ColorWarning,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricMini(Modifier.weight(1f), tr(fa, "فایل/جزء فهرست‌شده", "Files/components found"), report.discoveredFiles.toString())
                MetricMini(Modifier.weight(1f), tr(fa, "فایل تحلیل‌شده", "Files analyzed"), report.scannedCount.toString())
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricMini(Modifier.weight(1f), tr(fa, "تهدید/مشکوک واقعی", "Threat/review findings"), report.suspiciousCount.toString())
                MetricMini(Modifier.weight(1f), tr(fa, "بدافزار شناخته‌شده", "Known malware"), report.knownMalwareCount.toString())
            }
            Text(
                tr(
                    fa,
                    "ابتدا ${report.discoveredFiles} فایل/جزء قابل بررسی در محدوده اسکن فهرست شد؛ ${report.scannedCount} فایل واقعاً تحلیل شد، ${report.skippedFiles} مورد تحلیل نشد و ${report.suspiciousCount} مورد تهدید/مشکوک بر پایه شواهد ثبت شد.",
                    "The scan first inventoried ${report.discoveredFiles} targets in its accessible scope; ${report.scannedCount} files were actually analyzed, ${report.skippedFiles} were not analyzed, and ${report.suspiciousCount} evidence-based threat/review findings were recorded."
                ),
                color = TextSecondary,
                fontSize = 11.sp
            )
            Text(
                tr(
                    fa,
                    "عدد تحلیل‌شده شمارش واقعی فایل‌های پردازش‌شده در محدودهٔ همین اسکن است؛ سقف نمایش جزئیات، سقف اسکن نیست.",
                    "Analyzed files is the actual processed count for this scan scope; the on-screen details limit is not a scan limit."
                ),
                color = TextSecondary,
                fontSize = 10.sp,
                lineHeight = 15.sp
            )
            val coverageLine = if (deep) {
                tr(
                    fa,
                    "پوشش محدوده: ${report.completionPercent}% • تحلیل فایل: ${report.scanCoveragePercent}% • تهدید/مشکوک: ${report.suspiciousCount} • طبقه‌بندی‌نشده: ${report.unclassifiedCount}",
                    "Scope coverage: ${report.completionPercent}% • file analysis: ${report.scanCoveragePercent}% • threat/review: ${report.suspiciousCount} • unclassified: ${report.unclassifiedCount}"
                )
            } else {
                tr(
                    fa,
                    "پوشش محدوده سریع: ${report.completionPercent}% • تحلیل فایل: ${report.scanCoveragePercent}% • تهدید/مشکوک: ${report.suspiciousCount}",
                    "Quick-scope coverage: ${report.completionPercent}% • file analysis: ${report.scanCoveragePercent}% • threat/review: ${report.suspiciousCount}"
                )
            }
            Text(
                coverageLine,
                color = if (incompleteCoverage) ColorWarning else ColorSuccess,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold
            )
            if (!report.fullScanCoverage) {
                Text(
                    tr(
                        fa,
                        "پیمایش تمام محدوده قابل‌دسترسی کامل نشد؛ ممکن است مسیرهایی به‌علت محدودیت Android یا سقف ایمنی فهرست نشده باشند. این نتیجه ۱۰۰٪ کامل نیست.",
                        "The accessible scope was not fully enumerated. Android restrictions or a traversal safety limit may have left paths unlisted; this is not a 100% complete scan."
                    ),
                    color = ColorWarning,
                    fontSize = 10.sp
                )
            } else if (report.skippedFiles > 0) {
                Text(
                    tr(
                        fa,
                        "${report.skippedFiles} فایل پیدا شد اما تحلیل نشد؛ آن‌ها در شمارش نهایی لحاظ شده‌اند و دلیل هر مورد در جزئیات گزارش آمده است.",
                        "${report.skippedFiles} discovered file(s) were not analyzed; they are included in the final count and their reasons appear in the report details."
                    ),
                    color = ColorWarning,
                    fontSize = 10.sp
                )
            }
            if (report.suspiciousCount > 0 || report.knownMalwareCount > 0) {
                Text(
                    tr(
                        fa,
                        "نتیجه این نوبت: ${report.knownMalwareCount} بدافزار شناخته‌شده • ${report.suspiciousCount} مورد تهدید یا مشکوک • ${report.skippedFiles} فایل تحلیل‌نشده",
                        "This run: ${report.knownMalwareCount} known malware • ${report.suspiciousCount} threat/review findings • ${report.skippedFiles} not analyzed"
                    ),
                    color = if (report.knownMalwareCount > 0) ColorDanger else ColorWarning,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            if (report.suspiciousCount == 0) {
                val coverageMessage = if (incompleteCoverage) {
                    if (deep) {
                        tr(
                            fa,
                            "در فایل‌های قابل‌تحلیل تهدید مهمی با شاخص‌های موجود تطبیق پیدا نکرد؛ ${report.unclassifiedCount} فایل نتیجه قطعی نگرفت و ${report.skippedFiles} فایل تحلیل نشد. این نتیجه پاک‌بودن همه فایل‌ها را ثابت نمی‌کند.",
                            "No priority threat matched the available indicators; ${report.unclassifiedCount} files were not conclusively classified and ${report.skippedFiles} were not analyzed. This does not prove all files are clean."
                        )
                    } else {
                        tr(
                            fa,
                            "در محدوده اسکن سریع تهدید شناخته‌شده‌ای پیدا نشد؛ اما نتیجه بعضی موارد قطعی نبود یا بخشی از محدوده در دسترس نبود. این نتیجه پاک‌بودن کل گوشی را ثابت نمی‌کند.",
                            "No known threat was found in the quick-scan scope, but some items could not be conclusively classified or parts of the scope were unavailable. This does not prove the whole phone is clean."
                        )
                    }
                } else {
                    tr(
                        fa,
                        "در پوشش بررسی‌شده، تهدید مهمی با شاخص‌های موجود تطبیق پیدا نکرد. این نتیجه تضمین پاک‌بودن همه فایل‌ها نیست.",
                        "No priority threat matched the available indicators in the scanned coverage. This does not guarantee every file is clean."
                    )
                }
                Text(
                    coverageMessage,
                    color = if (incompleteCoverage) ColorWarning else ColorSuccess,
                    fontSize = 12.sp
                )
            }
            visibleItems.forEach { item ->
                Row(modifier = Modifier.fillMaxWidth().clickable { onSelect(item) }.padding(vertical = 7.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconArt("file", tint = verdictColor(item.result.verdict), size = 19.dp)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(item.result.displayName, color = TextPrimary, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(verdictTitle(item.result.verdict, fa), color = verdictColor(item.result.verdict), fontSize = 10.sp)
                    }
                    StatusBadge(verdictBadge(item.result.verdict, fa), verdictColor(item.result.verdict))
                }
            }
            val secondaryCount = report.items.size - importantItems.size +
                maxOf(report.skippedFiles, report.failures.size)
            if (secondaryCount > 0) {
                val detailsLabel = when {
                    showAllResults -> tr(fa, "بستن جزئیات تکمیلی", "Hide additional details")
                    !deep -> tr(fa, "نمایش جزئیات تکمیلی اسکن سریع", "Show quick-scan details")
                    else -> tr(
                        fa,
                        "نمایش فایل‌ها و موارد بررسی‌نشده ($secondaryCount)",
                        "Show files and not-analyzed items ($secondaryCount)"
                    )
                }
                Text(
                    text = detailsLabel,
                    modifier = Modifier.fillMaxWidth().clickable { showAllResults = !showAllResults }.padding(vertical = 9.dp),
                    color = BrandTeal,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            if (showAllResults) {
                report.items.filter { item -> item !in importantItems }.take(60).forEach { item ->
                    Row(modifier = Modifier.fillMaxWidth().clickable { onSelect(item) }.padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                        IconArt("file", tint = verdictColor(item.result.verdict), size = 17.dp)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(item.result.displayName, color = TextSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(verdictTitle(item.result.verdict, fa), color = verdictColor(item.result.verdict), fontSize = 9.sp)
                        }
                        StatusBadge(verdictBadge(item.result.verdict, fa), verdictColor(item.result.verdict))
                    }
                }
                if (report.failures.isNotEmpty()) {
                    Text(
                        tr(
                            fa,
                            "موارد ردشده: ${report.skippedFiles} • جزئیات خطاهای ثبت‌شده: ${report.failures.size}",
                            "Skipped items: ${report.skippedFiles} • recorded issue details: ${report.failures.size}"
                        ),
                        color = ColorWarning,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (deep || showAllResults) {
                        report.failures.take(30).forEach { failure ->
                            Text(failure.name + ": " + failure.reason, color = TextSecondary, fontSize = 10.sp)
                        }
                    } else {
                        Text(
                            tr(
                                fa,
                                "جزئیات فنی در گزارش ذخیره شده‌اند؛ اسکن سریع فقط خلاصه موارد را نشان می‌دهد تا فایل‌های خارج از محدوده به‌اشتباه تهدید تلقی نشوند.",
                                "Technical details are saved in the report. Quick scan shows a concise summary so out-of-scope files are not mistaken for threats."
                            ),
                            color = TextSecondary,
                            fontSize = 10.sp
                        )
                    }
                }
            }
            if (report.truncated) {
                Text(
                    tr(
                        fa,
                        "محدودیت پیمایش اعمال شد؛ ممکن است مسیرهایی در این محدوده هنوز فهرست نشده باشند.",
                        "A traversal limit was reached; some paths in this scope may not have been listed."
                    ),
                    color = ColorWarning,
                    fontSize = 10.sp
                )
            }
        }
    }
}
@Composable
private fun ScanModeCard(
    icon: String,
    title: String,
    description: String,
    tag: String,
    enabled: Boolean,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (enabled) Modifier.clickable(onClick = onClick) else Modifier),
        shape = RoundedCornerShape(19.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (enabled) SurfaceBase else SurfaceBase.copy(alpha = 0.65f)
        )
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(13.dp),
            verticalAlignment = Alignment.Top
        ) {
            Box(
                modifier = Modifier
                    .size(45.dp)
                    .background(
                        if (enabled) BrandTeal.copy(alpha = 0.11f) else TextTertiary.copy(alpha = 0.10f),
                        RoundedCornerShape(14.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                IconArt(icon, tint = if (enabled) BrandTeal else TextTertiary, size = 22.dp)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                Text(title, color = if (enabled) TextPrimary else TextSecondary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text(description, color = TextSecondary, fontSize = 11.sp, lineHeight = 17.sp)
                StatusBadge(tag, if (enabled) BrandTeal else ColorWarning)
            }
            if (enabled) IconArt("chevron", tint = TextTertiary, size = 17.dp)
        }
    }
}

@Composable
private fun ScanResultCard(
    result: ScanResult,
    fa: Boolean,
    quarantining: Boolean,
    onQuarantine: () -> Unit,
    onClear: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Column(Modifier.padding(17.dp), verticalArrangement = Arrangement.spacedBy(13.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(tr(fa, "گزارش تحلیل", "Analysis report"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                StatusBadge(verdictBadge(result.verdict, fa), verdictColor(result.verdict))
            }
            Text(
                result.displayName,
                color = TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(verdictTitle(result.verdict, fa), color = verdictColor(result.verdict), fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text(verdictDescription(result.verdict, fa), color = TextSecondary, fontSize = 11.sp, lineHeight = 17.sp)
            }

            Row(horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                MetricMini(
                    modifier = Modifier.weight(1f),
                    label = tr(fa, "حجم فایل", "File size"),
                    value = formatBytes(result.sizeBytes)
                )
                MetricMini(
                    modifier = Modifier.weight(1f),
                    label = tr(fa, "زمان تحلیل", "Analysis time"),
                    value = "${result.durationMillis} ms"
                )
            }

            DetailPanel(title = "SHA-256", value = result.sha256)

            if (result.mlModelState != com.antivirusalai.engine.MlModelState.NOT_APPLICABLE) {
                val modelReady = result.mlModelState == com.antivirusalai.engine.MlModelState.READY
                val modelError = result.mlModelState == com.antivirusalai.engine.MlModelState.ERROR
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = when {
                            modelReady -> BrandTeal.copy(alpha = 0.09f)
                            modelError -> ColorWarning.copy(alpha = 0.09f)
                            else -> SurfaceRaised
                        }
                    ),
                    shape = RoundedCornerShape(15.dp)
                ) {
                    Column(
                        Modifier.padding(13.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            tr(fa, "وضعیت مدل هوش مصنوعی روی دستگاه", "On-device AI model status"),
                            color = TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                        when (result.mlModelState) {
                            com.antivirusalai.engine.MlModelState.READY -> {
                                Text(
                                    tr(
                                        fa,
                                        "مدل ارزیابی‌شده فعال است • امتیاز ریسک: ${result.mlRiskScore ?: "—"}/100",
                                        "Validated model active • Risk score: ${result.mlRiskScore ?: "—"}/100"
                                    ),
                                    color = BrandTeal,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.sp
                                )
                                result.mlModelVersion?.let {
                                    Text(
                                        tr(fa, "نسخه مدل: $it", "Model version: $it"),
                                        color = TextSecondary,
                                        fontSize = 10.sp
                                    )
                                }
                                Text(
                                    tr(
                                        fa,
                                        "امتیاز مدل یک شاخص کمکی برای بازبینی است و به‌تنهایی اثبات بدافزار نیست.",
                                        "The model score is a review aid and is not proof of malware."
                                    ),
                                    color = TextSecondary,
                                    fontSize = 10.sp,
                                    lineHeight = 15.sp
                                )
                            }
                            com.antivirusalai.engine.MlModelState.NOT_CONFIGURED -> {
                                Text(
                                    tr(
                                        fa,
                                        "مدل آموزش‌دیده و ارزیابی‌شده نصب نشده است.",
                                        "No trained and evaluated model is installed."
                                    ),
                                    color = ColorWarning,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.sp
                                )
                                Text(
                                    tr(
                                        fa,
                                        "استخراج ویژگی‌ها انجام می‌شود، اما یادگیری ماشین در رأی این اسکن دخالت ندارد.",
                                        "Feature extraction is available, but machine learning does not contribute to this scan verdict."
                                    ),
                                    color = TextSecondary,
                                    fontSize = 10.sp,
                                    lineHeight = 15.sp
                                )
                            }
                            com.antivirusalai.engine.MlModelState.ERROR -> {
                                Text(
                                    tr(
                                        fa,
                                        "مدل هوش مصنوعی قابل‌اعتماد نبود و اجرا نشد.",
                                        "The AI model failed validation and was not used."
                                    ),
                                    color = ColorWarning,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.sp
                                )
                            }
                            com.antivirusalai.engine.MlModelState.NOT_APPLICABLE -> Unit
                        }
                    }
                }
            }

            result.apkMetadata?.let { apk ->
                Card(colors = CardDefaults.cardColors(containerColor = SurfaceRaised), shape = RoundedCornerShape(15.dp)) {
                    Column(Modifier.padding(13.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                        Text(tr(fa, "اطلاعات APK", "APK details"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        DetailLine(tr(fa, "شناسه بسته", "Package name"), apk.packageName)
                        DetailLine("Target SDK", apk.targetSdk.toString())
                        DetailLine(tr(fa, "مجوزهای درخواستی", "Requested permissions"), apk.requestedPermissions.size.toString())
                        DetailLine(tr(fa, "اجزای export شده", "Exported components"), apk.exportedComponentCount.toString())
                        apk.signingCertificateSha256?.let { DetailLine("Signer SHA-256", it) }
                    }
                }
            }

            Text(tr(fa, "شواهد بررسی", "Review evidence"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            result.evidence.forEach { item ->
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                    Box(
                        Modifier.padding(top = 5.dp).size(7.dp).background(
                            when (item.severity) {
                                EvidenceSeverity.HIGH -> ColorWarning
                                EvidenceSeverity.MEDIUM -> BrandBlue
                                EvidenceSeverity.LOW -> BrandTeal
                                EvidenceSeverity.INFO -> TextTertiary
                            },
                            CircleShape
                        )
                    )
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(item.title, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text(item.detail, color = TextSecondary, fontSize = 10.sp, lineHeight = 15.sp)
                    }
                }
            }

            if (result.verdict in setOf(
                    ScanVerdict.KNOWN_MALWARE,
                    ScanVerdict.POTENTIALLY_UNWANTED,
                    ScanVerdict.SUSPICIOUS
                )
            ) {
                Button(
                    onClick = onQuarantine,
                    enabled = !quarantining,
                    modifier = Modifier.fillMaxWidth().height(49.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = BrandTeal, contentColor = AppBackground)
                ) {
                    Text(
                        if (quarantining) tr(fa, "در حال قرنطینه…", "Quarantining…")
                        else tr(fa, "قرنطینه و درخواست حذف فایل", "Quarantine and request source removal"),
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    tr(
                        fa,
                        "پس از تأیید تو، نسخه رمزنگاری‌شده ابتدا ذخیره و هش آن بررسی می‌شود؛ سپس حذف فایل اصلی از Android درخواست می‌شود. ممکن است ارائه‌دهنده فایل حذف را رد کند.",
                        "After confirmation, an encrypted copy is stored and hash-verified before Android is asked to remove the original. The provider may refuse deletion."
                    ),
                    color = TextTertiary,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
            } else {
                Text(
                    tr(
                        fa,
                        "برای این نتیجه، عملیات حذف از قرنطینه فعال نیست. فایل‌های ناشناخته، پشتیبانی‌نشده و نشانگر آزمایشی بی‌خطر به‌صورت خودکار حذف نمی‌شوند.",
                        "Source-removal quarantine is disabled for this result. Unknown, unsupported and harmless test-marker files are never automatically removed."
                    ),
                    color = ColorWarning,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
            }
            OutlinedButton(onClick = onClear, modifier = Modifier.fillMaxWidth()) {
                Text(tr(fa, "پاک کردن گزارش از صفحه", "Clear report from screen"))
            }
        }
    }
}

@Composable
private fun MetricMini(modifier: Modifier, label: String, value: String) {
    Surface(modifier = modifier, color = SurfaceRaised, shape = RoundedCornerShape(13.dp)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(label, color = TextTertiary, fontSize = 10.sp)
            Text(value, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        }
    }
}

@Composable
private fun DetailPanel(title: String, value: String) {
    Surface(color = SurfaceRaised, shape = RoundedCornerShape(13.dp)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(title, color = TextTertiary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            Text(value, color = TextSecondary, fontSize = 10.sp, lineHeight = 15.sp)
        }
    }
}

@Composable
private fun DetailLine(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, color = TextTertiary, fontSize = 10.sp)
        Text(value, color = TextPrimary, fontSize = 11.sp)
    }
}

@Composable
private fun SecurityToolsScreen(
    fa: Boolean,
    threatIntelRefreshGeneration: Int,
    result: ScanResult?,
    protectionEnabled: Boolean,
    onToggleProtection: (Boolean) -> Unit,
    onOpenScan: () -> Unit,
    onOpenVault: () -> Unit,
    onOpenCleaner: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var currentFeed by remember { mutableStateOf(ThreatFeedRuntime.currentFeed(context)) }
    var currentFeedStatus by remember { mutableStateOf(ThreatFeedRuntime.status(context)) }
    var currentContentRules by remember { mutableStateOf(ContentRuleBundleRuntime.current(context)) }
    var currentContentRuleState by remember { mutableStateOf(ContentRuleBundleRuntime.state(context)) }
    var backgroundFeedError by remember {
        mutableStateOf(context.getSharedPreferences("threat-feed-status", Context.MODE_PRIVATE).getString("feed_error", null))
    }
    var backgroundRulesError by remember {
        mutableStateOf(context.getSharedPreferences("threat-feed-status", Context.MODE_PRIVATE).getString("content_rules_error", null))
    }
    var refreshingFeed by remember { mutableStateOf(false) }
    var feedMessage by remember { mutableStateOf<String?>(null) }
    var feedMessageSuccess by remember { mutableStateOf(false) }
    LaunchedEffect(threatIntelRefreshGeneration) {
        val snapshot = withContext(Dispatchers.IO) {
            val feed = runCatching { ThreatFeedRuntime.currentFeed(context) }.getOrNull()
            val feedStatus = runCatching { ThreatFeedRuntime.status(context) }
                .getOrElse { com.antivirusalai.intel.ThreatFeedStatus(ThreatFeedFreshness.UNAVAILABLE, "STATUS_READ_FAILED") }
            val rules = runCatching { ContentRuleBundleRuntime.current(context) }.getOrNull()
            val rulesState = runCatching { ContentRuleBundleRuntime.state(context) }
                .getOrDefault(ContentRuleBundleState.INVALID)
            val preferences = context.getSharedPreferences("threat-feed-status", Context.MODE_PRIVATE)
            val errors = Pair(
                preferences.getString("feed_error", null),
                preferences.getString("content_rules_error", null)
            )
            Triple(Pair(feed, feedStatus), Pair(rules, rulesState), errors)
        }
        currentFeed = snapshot.first.first
        currentFeedStatus = snapshot.first.second
        currentContentRules = snapshot.second.first
        currentContentRuleState = snapshot.second.second
        backgroundFeedError = snapshot.third.first
        backgroundRulesError = snapshot.third.second
    }
    val fileMonitoringAvailable = DeviceScanEngine.hasBroadStorageAccess(context)
    val legacyStoragePermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        feedMessage = if (granted) {
            tr(fa, "دسترسی خواندن حافظه فعال شد؛ اکنون می‌توانی محافظت فایل‌ها را روشن کنی.", "Shared-storage read access is now granted; you can enable file protection.")
        } else {
            tr(fa, "مجوز خواندن حافظه داده نشد؛ پایش فایل‌ها در دسترس نیست.", "Storage read permission was denied; file monitoring is unavailable.")
        }
        feedMessageSuccess = granted
    }
    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()    ) { granted ->
        if (granted) onToggleProtection(true)
        else {
            feedMessage = tr(fa, "برای نمایش هشدارهای محافظت، مجوز اعلان لازم است.", "Notification permission is required for visible protection alerts.")
            feedMessageSuccess = false
        }
    }
    val enableProtection = {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            onToggleProtection(true)
        }
    }
    val nowEpochSeconds = System.currentTimeMillis() / 1000L
    val activeHashCount = currentFeed?.indicators?.values
        ?.count { it.expiresAtEpochSeconds > nowEpochSeconds } ?: 0
    val networkIocCount = currentFeed?.networkIndicators?.size ?: 0
    val feedIsCurrent = currentFeed != null &&
        currentFeedStatus.freshness == ThreatFeedFreshness.UP_TO_DATE &&
        activeHashCount > 0
    val contentRulesAreCurrent = currentContentRules != null &&
        currentContentRuleState == ContentRuleBundleState.CURRENT
    val threatIntelReady = feedIsCurrent && currentFeed?.truncated != true
    val feedSourceSummary = currentFeed?.sourceCounts
        ?.toSortedMap()
        ?.entries
        ?.joinToString(", ") { it.key + ":" + it.value }
        .orEmpty()
    val feedIssuedLabel = currentFeed?.issuedAtEpochSeconds
        ?.takeIf { it > 0L }
        ?.let {
            android.text.format.DateFormat.format(
                "yyyy-MM-dd HH:mm",
                java.util.Date(it * 1000L)
            ).toString()
        }
        .orEmpty()
    val feedStatusSummary = when {
        currentFeed?.truncated == true -> tr(fa, "فید ناقص است", "Feed is incomplete")
        currentFeedStatus.freshness == ThreatFeedFreshness.STALE -> tr(fa, "فید هش منقضی شده", "Hash feed is stale")
        currentFeed != null && activeHashCount == 0 -> tr(fa, "هیچ هش فایل فعالی وجود ندارد", "No active file-hash indicators")
        feedIsCurrent -> tr(
            fa,
            "فید آنلاین معتبر · $activeHashCount هش فعال · نسخه ${currentFeed?.version} · منابع: $feedSourceSummary · انتشار: $feedIssuedLabel",
            "Live signed hash feed · $activeHashCount active hashes · v${currentFeed?.version} · sources: $feedSourceSummary · issued: $feedIssuedLabel"
        )
        else -> tr(fa, "فید هش معتبر در دسترس نیست", "No valid hash feed is available")
    }
    val contentRulesSnapshot = currentContentRules
    val contentRuleStatusSummary = when {
        currentContentRuleState == ContentRuleBundleState.CURRENT && contentRulesSnapshot != null ->
            tr(fa, "${contentRulesSnapshot.rules.size} قاعده محتوایی · نسخه ${contentRulesSnapshot.version}", "${contentRulesSnapshot.rules.size} content rules · v${contentRulesSnapshot.version}")
        currentContentRuleState == ContentRuleBundleState.CURRENT ->
            tr(fa, "وضعیت فعلی گزارش شد اما بسته قابل خواندن نیست", "Bundle reports current but could not be loaded")
        currentContentRuleState == ContentRuleBundleState.MISSING ->
            if (backgroundRulesError?.contains("published yet", ignoreCase = true) == true) {
                tr(fa, "بستهٔ قواعد آفلاین هنوز منتشر نشده است", "Signed offline content rules have not been published yet")
            } else {
                tr(fa, "قواعد امضاشده روی دستگاه نصب نیست", "Signed content rules are not installed on this device")
            }
        currentContentRuleState == ContentRuleBundleState.EXPIRED ->
            tr(fa, "قواعد امضاشده منقضی است", "Signed content rules have expired")
        else -> tr(fa, "قواعد امضاشده نامعتبر است", "Signed content rules are invalid")
    }
    val backgroundUpdateErrors = listOfNotNull(
        backgroundFeedError?.takeIf { it.isNotBlank() }?.let {
            tr(fa, "خطای دریافت فید هش: ${it.take(140)}", "Hash-feed refresh error: ${it.take(140)}")
        },
        backgroundRulesError?.takeIf { it.isNotBlank() && currentContentRuleState != ContentRuleBundleState.MISSING }?.let {
            tr(fa, "خطای دریافت قواعد: ${it.take(140)}", "Content-rule refresh error: ${it.take(140)}")
        }
    ).joinToString(" · ")

    Column(verticalArrangement = Arrangement.spacedBy(17.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            EyebrowLabel(tr(fa, "محافظت دستگاه", "DEVICE PROTECTION"))
            Text(tr(fa, "جعبه‌ابزار امنیتی", "Security toolkit"), color = TextPrimary, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Text(tr(fa, "ابزارهای اصلی در یک‌جا", "Your essential security tools"), color = TextSecondary, fontSize = 12.sp)
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(23.dp),
            colors = CardDefaults.cardColors(containerColor = SurfaceRaised)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    HighQualityShieldIcon(
                        tint = if (protectionEnabled) ColorSuccess else ColorWarning,
                        size = 50.dp
                    )
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(tr(fa, "محافظت بلادرنگ", "Real-time protection"), color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Text(
                            if (protectionEnabled) tr(fa, "سرویس محافظت روشن است", "Protection service is running") else tr(fa, "پایش فایل‌ها و برنامه‌های تازه نصب‌شده", "Monitor new files and newly installed apps"),
                            color = if (protectionEnabled) ColorSuccess else TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                    StatusBadge(
                        text = if (protectionEnabled) tr(fa, "فعال", "ON") else tr(fa, "خاموش", "OFF"),
                        tint = if (protectionEnabled) ColorSuccess else ColorWarning
                    )
                }
                Text(
                    tr(fa, "هنگام فعال بودن، فایل‌های تازه در پوشه‌های قابل‌دسترسی و برنامه‌های تازه نصب‌شده بررسی می‌شوند. Android دسترسی به داده‌های خصوصی برنامه‌های دیگر و پایش کامل شبکه را به این سرویس نمی‌دهد.", "When enabled, newly written files in accessible folders and newly installed apps are checked. Android does not expose other apps' private data or a system-wide network inspection API to this service."),
                    color = TextSecondary,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
                if (!fileMonitoringAvailable) {
                    Text(
                        tr(fa, "برای پایش فایل‌های حافظه، مجوز مدیریت همه فایل‌ها را از تنظیمات Android فعال کن. پایش نصب برنامه‌ها مستقل از این مجوز است.", "To monitor shared-storage files, grant All files access in Android settings. App-install monitoring works independently."),
                        color = ColorWarning,
                        fontSize = 10.sp,
                        lineHeight = 15.sp
                    )
                    OutlinedButton(
                        onClick = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                val settingsIntent = Intent(
                                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                                    Uri.parse("package:${context.packageName}")
                                )
                                runCatching { context.startActivity(settingsIntent) }.onFailure {
                                    feedMessage = tr(fa, "تنظیمات دسترسی فایل باز نشد؛ از تنظیمات برنامه در Android وارد بخش دسترسی ویژه شو.", "Could not open all-files settings; open the app's Special app access page in Android settings.")
                                    feedMessageSuccess = false
                                }
                            } else {
                                legacyStoragePermissionLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(tr(fa, "تنظیم دسترسی فایل‌ها", "Set file access")) }
                }
                Button(
                    onClick = { if (protectionEnabled) onToggleProtection(false) else enableProtection() },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (protectionEnabled) ColorDanger.copy(alpha = 0.88f) else BrandBlue
                    )
                ) {
                    Text(
                        if (protectionEnabled) tr(fa, "توقف محافظت", "Stop protection")
                        else tr(fa, "فعال‌سازی محافظت", "Enable protection")
                    )
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(23.dp),
            colors = CardDefaults.cardColors(containerColor = SurfaceRaised)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(17.dp),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    Modifier.size(56.dp).background(Color(0xFF8B42E8).copy(alpha = 0.18f), RoundedCornerShape(17.dp)),
                    contentAlignment = Alignment.Center
                ) { IconArt("scan_clock", tint = Color(0xFFD9B8FF), size = 29.dp) }
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(tr(fa, "شروع اسکن", "Start a scan"), color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                    Text(tr(fa, "اسکن سریع، عمیق و بررسی فایل انتخابی", "Quick, deep and selected-file scans"), color = TextSecondary, fontSize = 11.sp)
                }
                IconArt("chevron", tint = BrandTeal, size = 19.dp)
            }
        }

        Card(shape = RoundedCornerShape(20.dp), colors = CardDefaults.cardColors(containerColor = SurfaceBase)) {
            Column(Modifier.fillMaxWidth().padding(15.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                    IconArt("database", tint = if (threatIntelReady) ColorSuccess else ColorWarning, size = 24.dp)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(tr(fa, "بانک اطلاعات تهدید", "Threat intelligence database"), color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(
                            feedStatusSummary,
                            color = TextSecondary,
                            fontSize = 10.sp
                        )
                        Text(
                            contentRuleStatusSummary,
                            color = if (contentRulesAreCurrent) TextSecondary else ColorWarning,
                            fontSize = 10.sp
                        )
                        if (backgroundUpdateErrors.isNotBlank()) {
                            Text(
                                backgroundUpdateErrors,
                                color = ColorWarning,
                                fontSize = 10.sp,
                                lineHeight = 14.sp
                            )
                        }
                    }
                }
                Text(
                    tr(fa, "به‌روزرسانی فقط پس از تأیید امضای دیجیتال و اعتبار بانک پذیرفته می‌شود؛ هیچ فایل یا محتوای شخصی برای دریافت بانک ارسال نمی‌شود.", "Updates are accepted only after digital-signature and freshness checks. No personal file or file content is uploaded to retrieve the feed."),
                    color = TextTertiary,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
                Button(
                    enabled = !refreshingFeed,
                    onClick = {
                        scope.launch {
                            refreshingFeed = true
                            feedMessage = null
                            feedMessageSuccess = false
                            try {
                                val feedAttempt = try {
                                    Result.success(ThreatFeedRuntime.refresh(context))
                                } catch (cancelled: CancellationException) {
                                    throw cancelled
                                } catch (error: Exception) {
                                    Result.failure(error)
                                }
                                val rulesAttempt = try {
                                    Result.success(ContentRuleBundleRuntime.refresh(context))
                                } catch (cancelled: CancellationException) {
                                    throw cancelled
                                } catch (error: Exception) {
                                    Result.failure(error)
                                }

                                currentFeed = ThreatFeedRuntime.currentFeed(context)
                                currentFeedStatus = ThreatFeedRuntime.status(context)
                                currentContentRules = ContentRuleBundleRuntime.current(context)
                                currentContentRuleState = ContentRuleBundleRuntime.state(context)
                                backgroundFeedError = feedAttempt.exceptionOrNull()?.message?.take(240)
                                backgroundRulesError = rulesAttempt.exceptionOrNull()?.message?.take(240)
                                context.getSharedPreferences("threat-feed-status", Context.MODE_PRIVATE).edit()
                                    .putString("feed_error", backgroundFeedError)
                                    .putString("content_rules_error", backgroundRulesError)
                                    .putLong("last_attempted_at", System.currentTimeMillis())
                                    .apply()

                                val failedUpdates = listOfNotNull(
                                    feedAttempt.exceptionOrNull()?.message,
                                    rulesAttempt.exceptionOrNull()?.message
                                )
                                when {
                                    feedAttempt.isSuccess && rulesAttempt.isSuccess -> {
                                        feedMessage = tr(fa, "فید هش و قواعد محتوایی هر دو تأیید و به‌روزرسانی شدند.", "Both the hash feed and content rules were verified and updated.")
                                        feedMessageSuccess = true
                                    }
                                    feedAttempt.isSuccess || rulesAttempt.isSuccess -> {
                                        feedMessage = tr(fa, "به‌روزرسانی ناقص بود؛ وضعیت هر دو بانک جداگانه نمایش داده شده است.", "Update was partial; the status of both intelligence stores is shown separately.")
                                        feedMessageSuccess = false
                                    }
                                    else -> {
                                        feedMessage = failedUpdates.joinToString(" · ").take(240)
                                            .ifBlank { tr(fa, "به‌روزرسانی بانک‌ها انجام نشد.", "Threat intelligence update failed.") }
                                        feedMessageSuccess = false
                                    }
                                }
                            } finally {
                                refreshingFeed = false
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (refreshingFeed) tr(fa, "در حال دریافت و بررسی…", "Downloading and verifying…") else tr(fa, "به‌روزرسانی بانک تهدید و قواعد", "Update threat feed and rules"))
                }
                feedMessage?.let {
                    Text(it, color = if (feedMessageSuccess) ColorSuccess else ColorWarning, fontSize = 10.sp, lineHeight = 15.sp)
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(11.dp)) {
            ToolActionTile(
                modifier = Modifier.weight(1f),
                icon = "lock",
                title = tr(fa, "قرنطینه", "Quarantine"),
                subtitle = tr(fa, "مدیریت موارد ذخیره‌شده", "Manage stored items"),
                onClick = onOpenVault
            )
            ToolActionTile(
                modifier = Modifier.weight(1f),
                icon = "shield",
                title = tr(fa, "گزارش اخیر", "Latest report"),
                subtitle = tr(fa, "مشاهده نتیجه اسکن", "Review scan result"),
                onClick = onOpenScan
            )
        }

        ToolActionTile(
            modifier = Modifier.fillMaxWidth(),
            icon = "clean",
            title = tr(fa, "پاک‌سازی حافظه", "Storage Cleaner"),
            subtitle = tr(fa, "اسکن حافظه و پاکسازی کنترل‌شده فایل‌ها", "Inspect storage and clean selected files safely"),
            onClick = onOpenCleaner
        )

        if (result != null) {
            RecentScanCard(fa = fa, result = result, onClick = onOpenScan)
        } else {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = SurfaceBase)
            ) {
                Row(Modifier.padding(15.dp), horizontalArrangement = Arrangement.spacedBy(11.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconArt("search", tint = BrandTeal, size = 21.dp)
                    Text(tr(fa, "هنوز گزارشی ثبت نشده است. برای شروع، اسکن را اجرا کن.", "No scan report yet. Start a scan to create one."), color = TextSecondary, fontSize = 11.sp)
                }
            }
        }
    }
}

@Composable
private fun ToolActionTile(
    modifier: Modifier = Modifier,
    icon: String,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(19.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Column(
            Modifier.fillMaxWidth().padding(15.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(
                Modifier.size(42.dp).background(BrandTeal.copy(alpha = 0.12f), RoundedCornerShape(13.dp)),
                contentAlignment = Alignment.Center
            ) { IconArt(icon, tint = BrandTeal, size = 22.dp) }
            Text(title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
            Text(subtitle, color = TextSecondary, fontSize = 10.sp, lineHeight = 14.sp)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                IconArt("chevron", tint = TextTertiary, size = 15.dp)
            }
        }
    }
}

@Composable
private fun QuarantineVaultScreen(
    fa: Boolean,
    refreshKey: Int,
    accessGranted: Boolean,
    onRequireAccess: () -> Unit,
    onDelete: (String) -> Boolean
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val entries = remember(refreshKey) { QuarantineVault.list(context.applicationContext) }
    var pendingDelete by remember { mutableStateOf<VaultEntry?>(null) }
    var pendingRestore by remember { mutableStateOf<VaultEntry?>(null) }
    var restoreInProgress by remember { mutableStateOf(false) }
    var expandedEntryId by remember { mutableStateOf<String?>(null) }

    val restoreLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destination ->
        val entry = pendingRestore
        pendingRestore = null
        if (destination != null && entry != null && !restoreInProgress) {
            restoreInProgress = true
            scope.launch {
                try {
                    QuarantineVault.restoreTo(context.applicationContext, entry.id, destination)
                    Toast.makeText(
                        context,
                        tr(fa, "فایل «${entry.originalName}» پس از بررسی صحت بازیابی شد.", "Restored ${entry.originalName} after integrity verification."),
                        Toast.LENGTH_LONG
                    ).show()
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    Toast.makeText(
                        context,
                        error.message ?: tr(fa, "بازیابی فایل انجام نشد.", "File restoration failed."),
                        Toast.LENGTH_LONG
                    ).show()
                } finally {
                    restoreInProgress = false
                }
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(15.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            EyebrowLabel(tr(fa, "فضای ایمن", "SECURE STORAGE"))
            Text(tr(fa, "قرنطینه", "Quarantine"), color = TextPrimary, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Text(
                tr(fa, "نسخه‌های رمزنگاری‌شده را بررسی، بازیابی یا حذف کنید.", "Review, restore, or delete encrypted quarantine copies."),
                color = TextSecondary,
                fontSize = 11.sp
            )
        }

        Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = SurfaceBase)) {
            Row(
                Modifier.fillMaxWidth().padding(15.dp),
                horizontalArrangement = Arrangement.spacedBy(11.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconArt("shield_location", tint = BrandTeal, size = 23.dp)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(tr(fa, "حفاظت از نسخه‌های قرنطینه", "Quarantine protection"), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    Text(
                        tr(fa, "بازیابی فقط پس از بررسی اصالت رمزنگاری‌شده انجام می‌شود؛ حذف نیازمند تأیید شماست.", "Restore verifies encrypted integrity; deletion requires your confirmation."),
                        color = TextSecondary,
                        fontSize = 10.sp
                    )
                }
            }
        }

        if (entries.isEmpty()) {
            Card(shape = RoundedCornerShape(18.dp), colors = CardDefaults.cardColors(containerColor = SurfaceBase)) {
                Column(
                    Modifier.fillMaxWidth().padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    IconArt("status_shield", tint = ColorSuccess, size = 34.dp)
                    Text(tr(fa, "قرنطینه خالی است", "Quarantine is empty"), color = TextPrimary, fontWeight = FontWeight.Bold)
                    Text(
                        tr(fa, "در صورت قرنطینه یک فایل، اطلاعات آن اینجا نمایش داده می‌شود.", "Quarantined items will appear here."),
                        color = TextSecondary,
                        fontSize = 11.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else {
            entries.forEach { entry ->
                Card(shape = RoundedCornerShape(17.dp), colors = CardDefaults.cardColors(containerColor = SurfaceBase)) {
                    Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                            IconArt("folder", tint = BrandTeal, size = 19.dp)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(tr(fa, "شناسه ", "Item ") + entry.id.take(8), color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                Text(entry.originalName, color = TextPrimary, fontSize = 11.sp, maxLines = 1)
                        Text(formatBytes(entry.sizeBytes), color = TextSecondary, fontSize = 10.sp)
                            }
                            StatusBadge(tr(fa, "قرنطینه", "QUARANTINED"), ColorSuccess)
                        }
                        if (expandedEntryId == entry.id) {
                            Text("ID  " + entry.id, color = TextTertiary, fontSize = 9.sp)
                            Text("SHA-256  " + entry.sha256, color = TextTertiary, fontSize = 9.sp)
                            entry.mimeType?.let { Text("MIME  $it", color = TextTertiary, fontSize = 9.sp) }
                            Text(
                                tr(fa, "مقصد بازیابی را خودتان انتخاب می‌کنید. فایل اصلی فقط در صورتی حذف شده که Android آن را تأیید کرده باشد.", "Choose the restore destination. The original was removed only if Android confirmed its deletion."),
                                color = TextSecondary,
                                fontSize = 10.sp
                            )
                        } else {
                            Text("SHA-256  " + entry.sha256.take(20) + "…", color = TextTertiary, fontSize = 9.sp)
                        }
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedButton(
                                onClick = { expandedEntryId = if (expandedEntryId == entry.id) null else entry.id },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(tr(fa, "جزئیات", "Details"), color = TextPrimary, fontSize = 10.sp)
                            }
                            OutlinedButton(
                                onClick = {
                                    if (accessGranted) {
                                        pendingRestore = entry
                                        restoreLauncher.launch(entry.originalName)
                                    } else {
                                        onRequireAccess()
                                    }
                                },
                                enabled = !restoreInProgress,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(tr(fa, "بازیابی", "Restore"), color = BrandTeal, fontSize = 10.sp)
                            }
                            OutlinedButton(
                                onClick = {
                                    if (accessGranted) pendingDelete = entry else onRequireAccess()
                                },
                                enabled = !restoreInProgress
                            ) {
                                Text(tr(fa, "حذف", "Delete"), color = ColorDanger, fontSize = 10.sp)
                            }
                        }
                    }
                }
            }
        }
    }

    pendingDelete?.let { entry ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            containerColor = SurfaceRaised,
            title = { Text(tr(fa, "حذف نسخه قرنطینه؟", "Delete quarantined copy?"), color = TextPrimary) },
            text = {
                Text(
                    tr(fa, "نسخه رمزنگاری‌شده «${entry.originalName}» برای همیشه از قرنطینه حذف می‌شود؛ این کار فایل اصلی را بازیابی یا تغییر نمی‌دهد.", "This permanently deletes the encrypted copy of ${entry.originalName}; it does not restore or change the original file."),
                    color = TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val deleted = onDelete(entry.id)
                        pendingDelete = null
                        Toast.makeText(
                            context,
                            tr(
                                fa,
                                if (deleted) "نسخه قرنطینه حذف شد." else "حذف نسخه قرنطینه انجام نشد.",
                                if (deleted) "Quarantined copy deleted." else "Could not delete the quarantined copy."
                            ),
                            Toast.LENGTH_LONG
                        ).show()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = ColorDanger)
                ) {
                    Text(tr(fa, "حذف دائمی", "Delete permanently"), color = AppBackground)
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { pendingDelete = null }) {
                    Text(tr(fa, "انصراف", "Cancel"), color = TextPrimary)
                }
            }
        )
    }
}

@Composable
private fun StoreScreen(
    fa: Boolean,
    billingState: BazaarBillingUiState,
    onPurchase: (String) -> Unit,
    onRestore: () -> Unit,
    onRefresh: () -> Unit
) {
    val monthly = billingState.offers.firstOrNull { it.productId == BuildConfig.ALAI_MONTHLY_PRODUCT_ID }
    val quarterly = billingState.offers.firstOrNull { it.productId == BuildConfig.ALAI_QUARTERLY_PRODUCT_ID }
    val annual = billingState.offers.firstOrNull { it.productId == BuildConfig.ALAI_ANNUAL_PRODUCT_ID }
    val expiryText = billingState.expiresAtEpochMillis?.let {
        java.text.DateFormat.getDateInstance().format(java.util.Date(it))
    }
    val exactTrialAvailable = billingState.checkoutReady && hasConfirmedTwelveDayTrial(
        billingState.trialEligibilityChecked,
        billingState.trialEligible,
        billingState.trialPeriodDays
    )
    var countdownNowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(billingState.isTrial, billingState.expiresAtEpochMillis) {
        while (billingState.isTrial && billingState.expiresAtEpochMillis != null) {
            countdownNowMs = System.currentTimeMillis()
            delay(60_000L)
        }
    }
    val remainingTrialText = if (billingState.isTrial) {
        billingState.expiresAtEpochMillis?.let { expiry ->
            val totalHours = ((expiry - countdownNowMs).coerceAtLeast(0L) + 3_599_999L) / 3_600_000L
            val days = totalHours / 24L
            val hours = totalHours % 24L
            if (fa) "$days روز و $hours ساعت" else "$days days and $hours hours"
        }
    } else null

    Column(verticalArrangement = Arrangement.spacedBy(15.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            EyebrowLabel(tr(fa, "اشتراک و دورهٔ آزمایشی ۱۲روزه", "SUBSCRIPTION & 12-DAY TRIAL"))
            Text(tr(fa, "فروشگاه", "Store"), color = TextPrimary, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Text(
                tr(
                    fa,
                    "یکی از سه طرح را انتخاب کن. اگر کافه‌بازار برای حساب تو دورهٔ ۱۲روزه را تأیید کند، همان پیشنهاد در صفحهٔ امن بازار نمایش داده می‌شود؛ در غیر این صورت می‌توانی خرید عادی را با قیمت و شرایطی که بازار نشان می‌دهد انجام بدهی.",
                    "Choose one of the three plans. If Cafe Bazaar confirms the 12-day trial for your account, it will appear in Bazaar's secure checkout; otherwise, you can continue with the regular purchase at the price and terms shown there."
                ),
                color = TextSecondary, fontSize = 12.sp, lineHeight = 18.sp
            )
        }

        InfoBanner(
            title = when {
                billingState.entitled && billingState.isTrial -> tr(fa, "دوره آزمایشی ۱۲ روزه فعال است", "12-day trial is active")
                billingState.entitled -> tr(fa, "اشتراک تأییدشده فعال است", "Verified subscription is active")
                exactTrialAvailable -> tr(fa, "۱۲ روز استفاده رایگان برای این حساب در دسترس است", "12 free days are available for this account")
                billingState.trialEligible && billingState.trialPeriodDays > 0 && billingState.trialPeriodDays != 12 ->                    tr(fa, "مدت آزمایشی بازار با ۱۲ روز مطابقت ندارد", "Bazaar trial duration does not match 12 days")
                billingState.trialEligibilityChecked && !billingState.trialEligible ->
                    tr(fa, "دورهٔ آزمایشی ۱۲روزه برای این حساب در دسترس نیست", "The 12-day trial is unavailable for this account")
                !billingState.trialEligibilityChecked && billingState.checkoutReady ->
                    tr(fa, "خرید آماده است؛ پیشنهاد آزمایشی هنوز تأیید نشده", "Checkout is ready; trial offer is not yet confirmed")
                !billingState.trialEligibilityChecked ->
                    tr(fa, "در انتظار بررسی پیشنهاد آزمایشی", "Waiting for trial-offer check")
                billingState.checkoutReady -> tr(fa, "سه طرح اشتراک آماده‌اند", "Three subscription plans are available")
                else -> tr(fa, "فعال‌سازی خرید در حال تکمیل است", "Checkout setup is being completed")
            },
            body = when {
                billingState.entitled && billingState.isTrial -> tr(
                    fa,
                    "دورهٔ آزمایشی ۱۲روزه شما " + (remainingTrialText ?: "در حال پایان است") + " دیگر باقی مانده و در " + (expiryText ?: "زمان اعلام‌شده توسط بازار") + " پایان می‌یابد.",
                    "Your verified 12-day trial has " + (remainingTrialText ?: "no time") + " remaining and ends on " + (expiryText ?: "the date confirmed by Bazaar") + "."
                )
                billingState.entitled -> tr(
                    fa,
                    "دسترسی شما تا " + (expiryText ?: "تاریخ تأییدشده توسط بازار") + " معتبر است و از سرور کافه‌بازار تأیید شده است.",
                    "Your access is verified by Cafe Bazaar until " + (expiryText ?: "the date confirmed by Bazaar") + "."
                )
                exactTrialAvailable -> tr(
                    fa,
                    "با انتخاب این پلن، بازار ۱۲ روز آزمایشی را فعال می‌کند. پیش از تأیید نهایی، تاریخ پایان دوره، مبلغ و زمان اولین پرداخت در صفحهٔ امن بازار نمایش داده می‌شود؛ پس از دوره، همان اشتراک طبق شرایطی که تأیید کرده‌ای تمدید می‌شود.",
                    "Selecting a plan starts the 12-day trial when eligible. Bazaar shows the trial end date, price and first charge date before confirmation; the selected subscription then renews under the terms you accept."
                )
                billingState.trialEligible && billingState.trialPeriodDays > 0 -> tr(
                    fa,
                    "کافه‌بازار برای این حساب " + billingState.trialPeriodDays + " روز گزارش کرده است، نه ۱۲ روز. پیشنهاد ۱۲روزه نمایش داده نمی‌شود؛ خرید عادی با مبلغ و شرایط اعلام‌شده در بازار قابل انتخاب است.",
                    "Cafe Bazaar reports " + billingState.trialPeriodDays + " trial days for this account, not 12. The 12-day offer is not presented; regular purchase remains available at Bazaar's displayed price and terms."
                )
                !billingState.trialEligibilityChecked && billingState.checkoutReady -> tr(
                    fa,
                    "کافه‌بازار هنوز واجدشرایط‌بودن این حساب برای دورهٔ رایگان را تأیید نکرده است. خرید عادی همچنان امکان‌پذیر است و مبلغ، زمان پرداخت و تمدید پیش از تأیید در صفحهٔ بازار نمایش داده می‌شود.",
                    "Cafe Bazaar has not yet confirmed this account's free-trial eligibility. Regular purchase remains available, and Bazaar shows the price, payment date and renewal terms before confirmation."
                )
                !billingState.trialEligibilityChecked -> tr(
                    fa,
                    "وضعیت پیشنهاد آزمایشی هنوز مشخص نیست. وقتی اتصال خرید آماده شود، شرایط و مبلغ نهایی در صفحهٔ امن بازار نمایش داده می‌شود.",
                    "The trial-offer status is not yet known. Once checkout is configured, Bazaar's secure checkout will show the applicable terms and price."
                )
                billingState.checkoutReady -> tr(
                    fa,
                    "برای این حساب دورهٔ آزمایشی ۱۲روزه در دسترس نیست یا قبلاً استفاده شده است. قیمت و زمان شروع پرداخت پیش از تأیید در کافه‌بازار نمایش داده می‌شود.",
                    "The 12-day trial is unavailable or has already been used for this account. Bazaar shows the price and payment start date before confirmation."
                )
                else -> tr(
                    fa,
                    "اتصال خرید و اعتبارسنجی کافه‌بازار هنوز آماده نیست. تا تأیید واقعی خرید یا اشتراک از سرور، دسترسی PLUS فعال نمی‌شود.",
                    "Cafe Bazaar checkout and verification are not ready. PLUS access stays locked until a real purchase or subscription is verified by the server."
                )
            },
            warning = !billingState.entitled && !billingState.checkoutReady
        )

        BazaarPlanCard(
            fa = fa,
            name = tr(fa, "PLUS ماهانه", "PLUS MONTHLY"),
            duration = tr(fa, "یک ماه", "1 month"),
            offer = monthly,
            planReady = billingState.checkoutReady && "monthly" in billingState.activeBasePlans,
            entitled = billingState.entitled,
            loading = billingState.loading,
            trialAvailable = exactTrialAvailable,
            onClick = { onPurchase(BuildConfig.ALAI_MONTHLY_PRODUCT_ID) }
        )
        BazaarPlanCard(
            fa = fa,
            name = tr(fa, "PLUS سه‌ماهه", "PLUS 3 MONTHS"),
            duration = tr(fa, "سه ماه", "3 months"),
            offer = quarterly,
            planReady = billingState.checkoutReady && "quarterly" in billingState.activeBasePlans,
            entitled = billingState.entitled,
            loading = billingState.loading,
            trialAvailable = exactTrialAvailable,
            onClick = { onPurchase(BuildConfig.ALAI_QUARTERLY_PRODUCT_ID) }
        )
        BazaarPlanCard(
            fa = fa,
            name = tr(fa, "PLUS سالانه", "PLUS ANNUAL"),
            duration = tr(fa, "یک سال", "1 year"),
            offer = annual,
            planReady = billingState.checkoutReady && "annual" in billingState.activeBasePlans,
            entitled = billingState.entitled,
            loading = billingState.loading,
            trialAvailable = exactTrialAvailable,
            onClick = { onPurchase(BuildConfig.ALAI_ANNUAL_PRODUCT_ID) }
        )

        InfoBanner(
            title = tr(fa, "تمدید و لغو شفاف", "Clear renewal and cancellation"),
            body = tr(
                fa,
                "اگر پیشنهاد رایگان ۱۲ روزه برای حساب شما فعال باشد، پس از انتخاب طرح، بازار زمان پایان دوره، مبلغ و زمان اولین پرداخت را پیش از تأیید نشان می‌دهد. مدیریت یا لغو اشتراک از حساب کافه‌بازار انجام می‌شود.",
                "When the 12-day offer is available, Bazaar shows the trial end date, price and first charge date before confirmation. Manage or cancel the subscription from your Cafe Bazaar account."
            ),
            warning = false
        )

        billingState.message?.let {
            InfoBanner(
                title = tr(fa, "وضعیت فروشگاه", "Store status"),
                body = it,
                warning = !billingState.entitled
            )
        }

        OutlinedButton(
            onClick = onRefresh,
            modifier = Modifier.fillMaxWidth(),
            enabled = !billingState.loading
        ) {
            Text(tr(fa, "بازبینی اتصال و وضعیت اشتراک", "Refresh checkout and subscription"))
        }

        OutlinedButton(
            onClick = onRestore,
            modifier = Modifier.fillMaxWidth(),
            enabled = billingState.connected && !billingState.loading
        ) {
            Text(tr(fa, "بازیابی خریدها", "Restore purchases"))
        }
    }
}

@Composable
private fun BazaarPlanCard(
    fa: Boolean,
    name: String,
    duration: String,
    offer: BazaarPlanOffer?,
    planReady: Boolean,
    entitled: Boolean,
    loading: Boolean,
    trialAvailable: Boolean,
    onClick: () -> Unit
) {
    val available = canStartBazaarPlan(
        planReady = planReady,
        hasOffer = offer != null,
        alreadyEntitled = entitled,
        loading = loading
    )
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase),
        shape = RoundedCornerShape(21.dp)
    ) {
        Column(Modifier.padding(17.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(name, color = TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.ExtraBold)
                    Text(duration, color = TextSecondary, fontSize = 11.sp)
                }
                StatusBadge(
                    if (trialAvailable) tr(fa, "۱۲ روز رایگان", "12 DAYS FREE")
                    else tr(fa, "خرید عادی", "REGULAR PURCHASE"),
                    if (trialAvailable) ColorSuccess else ColorWarning
                )
            }
            Text(
                offer?.formattedPrice ?: tr(fa, "قیمت پس از اتصال بازار", "Price unavailable until Bazaar is connected"),
                color = TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold
            )
            if (!offer?.title.isNullOrBlank()) {
                Text(offer!!.title.take(100), color = TextSecondary, fontSize = 10.sp, lineHeight = 15.sp)
            }
            Button(
                onClick = onClick,
                enabled = available && !entitled && !loading,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = BrandBlue),
                shape = RoundedCornerShape(13.dp)
            ) {
                Text(
                    when {
                        entitled -> tr(fa, "اشتراک فعال است", "Membership active")
                        loading -> tr(fa, "در حال بررسی…", "Verifying…")
                        trialAvailable && available -> tr(fa, "شروع طرح انتخابی با ۱۲ روز رایگان", "Start selected plan with 12 days free")
                        available -> tr(fa, "ادامه خرید با شرایط بازار", "Continue with Bazaar purchase terms")
                        else -> tr(fa, "این طرح در بازار فعال نیست", "This plan is not active in Bazaar")
                    }
                )
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    fa: Boolean,
    appInventoryConsent: Boolean,
    onManageAppInventoryConsent: () -> Unit,
    onLanguageChange: () -> Unit,
    onPrivacy: () -> Unit,
    onAbout: () -> Unit,
    onFeature: (String) -> Unit
) {
    val context = LocalContext.current
    val openPrivacyPolicy: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(PRIVACY_POLICY_URL)))
        }.onFailure {
            Toast.makeText(
                context,
                tr(fa, "صفحهٔ سیاست حریم خصوصی باز نشد.", "Could not open the privacy policy page."),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            EyebrowLabel(tr(fa, "شخصی‌سازی", "PREFERENCES"))
            Text(tr(fa, "تنظیمات", "Settings"), color = TextPrimary, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Text(tr(fa, "کنترل تجربه و اطلاعات برنامه", "Control your app experience and information"), color = TextSecondary, fontSize = 12.sp)
        }
        SettingsRow(
            icon = "globe",
            title = tr(fa, "زبان برنامه", "App language"),
            description = tr(fa, "فارسی / English", "Persian / English"),
            action = if (fa) "EN" else "فا",
            onClick = onLanguageChange
        )
        SettingsRow(
            icon = "lock",
            title = tr(fa, "حریم خصوصی و داده‌ها", "Privacy and data"),
            description = tr(fa, "نحوه استفاده از فایل‌ها و داده‌ها", "How files and data are handled"),
            onClick = onPrivacy
        )
        SettingsRow(
            icon = "shield",
            title = tr(fa, "سیاست حفظ حریم خصوصی", "Privacy policy"),
            description = tr(fa, "مشاهدهٔ سیاست عمومی فارسی و انگلیسی", "Read the public Persian and English policy"),
            action = tr(fa, "بازکردن", "OPEN"),
            onClick = openPrivacyPolicy
        )
        SettingsRow(
            icon = "shield",
            title = tr(fa, "بررسی فهرست برنامه‌های نصب‌شده", "Installed-app inventory inspection"),
            description = if (appInventoryConsent) {
                tr(fa, "رضایت داده شده؛ بررسی محلی فعال است", "Consent granted; local inspection enabled")
            } else {
                tr(fa, "رضایت داده نشده؛ فهرست برنامه‌ها بررسی نمی‌شود", "No consent; installed-app inventory is not inspected")
            },
            action = if (appInventoryConsent) tr(fa, "لغو", "Revoke") else tr(fa, "اجازه", "Allow"),
            onClick = onManageAppInventoryConsent
        )
        SettingsRow(
            icon = "info",
            title = tr(fa, "درباره برنامه", "About"),
            description = tr(fa, "نسخه و وضعیت قابلیت‌ها", "Version and feature status"),
            onClick = onAbout
        )
        SettingsRow(
            icon = "shield",
            title = tr(fa, "امنیت و مجوزها", "Security and permissions"),
            description = tr(fa, "تنظیمات دسترسی و امنیت دستگاه", "Security and device access settings"),
            onClick = { onFeature("permissions") }
        )
        SettingsRow(
            icon = "support",
            title = tr(fa, "پشتیبانی", "Support"),
            description = SUPPORT_EMAIL,
            onClick = { onFeature("support") }
        )
    }
}

@Composable
private fun SettingsRow(
    icon: String,
    title: String,
    description: String,
    action: String? = null,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        shape = RoundedCornerShape(17.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceBase)
    ) {
        Row(
            modifier = Modifier.padding(15.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier.size(41.dp).background(BrandTeal.copy(alpha = 0.10f), RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center
            ) {
                IconArt(icon, tint = BrandTeal, size = 20.dp)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Text(description, color = TextSecondary, fontSize = 10.sp)
            }
            if (action != null) {
                Text(action, color = BrandTeal, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            } else {
                IconArt("chevron", tint = TextTertiary, size = 16.dp)
            }
        }
    }
}

@Composable
private fun InfoBanner(title: String, body: String, warning: Boolean) {
    val tint = if (warning) ColorWarning else BrandBlue
    Card(
        shape = RoundedCornerShape(17.dp),
        colors = CardDefaults.cardColors(containerColor = tint.copy(alpha = 0.075f))
    ) {
        Row(
            modifier = Modifier.padding(15.dp),
            horizontalArrangement = Arrangement.spacedBy(11.dp),
            verticalAlignment = Alignment.Top
        ) {
            IconArt(if (warning) "alert" else "info", tint = tint, size = 19.dp)
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(title, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                Text(body, color = TextSecondary, fontSize = 10.sp, lineHeight = 15.sp)
            }
        }
    }
}

@Composable
private fun HighQualityShieldIcon(tint: Color, size: Dp) {
    Canvas(Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val shield = Path().apply {
            moveTo(w * 0.5f, h * 0.045f)
            cubicTo(w * 0.67f, h * 0.13f, w * 0.83f, h * 0.19f, w * 0.94f, h * 0.22f)
            lineTo(w * 0.895f, h * 0.57f)
            cubicTo(w * 0.86f, h * 0.78f, w * 0.70f, h * 0.92f, w * 0.5f, h * 0.965f)
            cubicTo(w * 0.30f, h * 0.92f, w * 0.14f, h * 0.78f, w * 0.105f, h * 0.57f)
            lineTo(w * 0.06f, h * 0.22f)
            cubicTo(w * 0.17f, h * 0.19f, w * 0.33f, h * 0.13f, w * 0.5f, h * 0.045f)
            close()
        }
        // Vector glow + gradient fill + crisp outline: no 32px atlas upscaling.
        drawPath(
            shield,
            tint.copy(alpha = 0.14f),
            style = Stroke(width = w * 0.18f, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
        drawPath(
            shield,
            Brush.linearGradient(
                colors = listOf(tint.copy(alpha = 0.98f), tint.copy(alpha = 0.62f)),
                start = Offset(w * 0.2f, h * 0.05f),
                end = Offset(w * 0.8f, h)
            )
        )
        drawPath(
            shield,
            Color.White.copy(alpha = 0.82f),
            style = Stroke(width = w * 0.035f, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
        val highlight = Path().apply {
            moveTo(w * 0.22f, h * 0.27f)
            cubicTo(w * 0.34f, h * 0.23f, w * 0.41f, h * 0.19f, w * 0.5f, h * 0.145f)
        }
        drawPath(
            highlight,
            Color.White.copy(alpha = 0.28f),
            style = Stroke(width = w * 0.035f, cap = StrokeCap.Round)
        )
        drawLine(
            Color.White,
            Offset(w * 0.29f, h * 0.51f),
            Offset(w * 0.44f, h * 0.65f),
            strokeWidth = w * 0.09f,
            cap = StrokeCap.Round
        )
        drawLine(
            Color.White,
            Offset(w * 0.44f, h * 0.65f),
            Offset(w * 0.73f, h * 0.35f),
            strokeWidth = w * 0.09f,
            cap = StrokeCap.Round
        )
    }
}
@Composable
private fun AssetArt(index: Int, size: Dp) {
    val atlas = ImageBitmap.imageResource(R.drawable.security_artwork_sheet)
    Canvas(Modifier.size(size)) {
        val cell = 32
        val safeIndex = index.coerceIn(0, 15)
        drawImage(
            image = atlas,
            srcOffset = IntOffset((safeIndex % 4) * cell, (safeIndex / 4) * cell),
            srcSize = IntSize(cell, cell),
            dstSize = IntSize(this.size.width.toInt().coerceAtLeast(1), this.size.height.toInt().coerceAtLeast(1)),
            filterQuality = FilterQuality.High
        )
    }
}

@Composable
private fun IconArt(
    name: String,
    tint: Color,
    size: Dp
) {
    // The current 16-tile artwork atlas is readable but undersized throughout the UI.
    // Render every IconArt asset and fallback glyph at 2x its former dimensions.
    val displaySize = size * 2f
    if (name == "shield" || name == "shield_check" || name == "status_shield") {
        HighQualityShieldIcon(tint = tint, size = displaySize)
        return
    }
    Canvas(Modifier.size(displaySize)) {
        val sx = this.size.width / 24f
        val sy = this.size.height / 24f
        val sw = maxOf(1.45f, this.size.minDimension * 0.075f)
        fun point(x: Float, y: Float) = Offset(x * sx, y * sy)
        fun line(x1: Float, y1: Float, x2: Float, y2: Float) {
            drawLine(tint, point(x1, y1), point(x2, y2), strokeWidth = sw, cap = StrokeCap.Round)
        }
        fun path(block: Path.() -> Unit) {
            val p = Path().apply(block)
            drawPath(p, tint, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
        fun circle(x: Float, y: Float, r: Float) {
            drawCircle(tint, radius = r * sx, center = point(x, y), style = Stroke(width = sw))
        }
        when (name) {
            "biohazard", "malware" -> {
                // Generic microbial threat mark: vector body, core and radial spikes.
                circle(12f, 12f, 5.8f)
                circle(12f, 12f, 1.8f)
                line(12f, 1.8f, 12f, 5.5f); line(12f, 18.5f, 12f, 22.2f)
                line(1.8f, 12f, 5.5f, 12f); line(18.5f, 12f, 22.2f, 12f)
                line(4.3f, 4.3f, 7f, 7f); line(17f, 17f, 19.7f, 19.7f)
                line(19.7f, 4.3f, 17f, 7f); line(7f, 17f, 4.3f, 19.7f)
                circle(12f, 7.3f, 0.75f); circle(7.7f, 14.5f, 0.75f); circle(16.3f, 14.5f, 0.75f)
            }
            "robot" -> {
                line(12f, 2f, 12f, 4.5f)
                circle(12f, 2f, 1f)
                path {
                    moveTo(5f * sx, 6f * sy)
                    lineTo(19f * sx, 6f * sy)
                    quadraticTo(21f * sx, 6f * sy, 21f * sx, 8f * sy)
                    lineTo(21f * sx, 17f * sy)
                    quadraticTo(21f * sx, 19f * sy, 19f * sx, 19f * sy)
                    lineTo(5f * sx, 19f * sy)
                    quadraticTo(3f * sx, 19f * sy, 3f * sx, 17f * sy)
                    lineTo(3f * sx, 8f * sy)
                    quadraticTo(3f * sx, 6f * sy, 5f * sx, 6f * sy)
                }
                circle(8f, 11f, 1.1f); circle(16f, 11f, 1.1f)
                line(8f, 15f, 16f, 15f)
            }
            "scan_clock" -> {
                line(4f, 8f, 4f, 4f); line(4f, 4f, 8f, 4f)
                line(16f, 4f, 20f, 4f); line(20f, 4f, 20f, 8f)
                line(4f, 16f, 4f, 20f); line(4f, 20f, 8f, 20f)
                line(16f, 20f, 20f, 20f); line(20f, 20f, 20f, 16f)
                circle(12f, 12f, 5.2f)
                line(12f, 8.5f, 12f, 12f); line(12f, 12f, 15f, 13.5f)
            }
            "shield_location" -> {
                path {
                    moveTo(12f * sx, 2f * sy)
                    cubicTo(15f * sx, 3.8f * sy, 18f * sx, 4.6f * sy, 21f * sx, 5.2f * sy)
                    lineTo(20f * sx, 13f * sy)
                    cubicTo(19f * sx, 17.5f * sy, 16f * sx, 20.5f * sy, 12f * sx, 22f * sy)
                    cubicTo(8f * sx, 20.5f * sy, 5f * sx, 17.5f * sy, 4f * sx, 13f * sy)
                    lineTo(3f * sx, 5.2f * sy)
                    close()
                }
                circle(12f, 10f, 2.1f)
                path {
                    moveTo(8f * sx, 12f * sy)
                    lineTo(12f * sx, 17f * sy)
                    lineTo(16f * sx, 12f * sy)
                }
            }
            "shield_lightning" -> {
                path {
                    moveTo(12f * sx, 2f * sy)
                    cubicTo(15f * sx, 3.8f * sy, 18f * sx, 4.6f * sy, 21f * sx, 5.2f * sy)
                    lineTo(20f * sx, 13f * sy)
                    cubicTo(19f * sx, 17.5f * sy, 16f * sx, 20.5f * sy, 12f * sx, 22f * sy)
                    cubicTo(8f * sx, 20.5f * sy, 5f * sx, 17.5f * sy, 4f * sx, 13f * sy)
                    lineTo(3f * sx, 5.2f * sy)
                    close()
                }
                path {
                    moveTo(13.5f * sx, 6f * sy)
                    lineTo(9f * sx, 13f * sy)
                    lineTo(12f * sx, 13f * sy)
                    lineTo(10.5f * sx, 18f * sy)
                    lineTo(16f * sx, 10.5f * sy)
                    lineTo(13f * sx, 10.5f * sy)
                    close()
                }
            }
            "apps" -> {
                // Four crisp app tiles; drawn as vectors rather than a 32px atlas.
                path {
                    moveTo(4f * sx, 4f * sy); lineTo(10f * sx, 4f * sy)
                    lineTo(10f * sx, 10f * sy); lineTo(4f * sx, 10f * sy); close()
                    moveTo(14f * sx, 4f * sy); lineTo(20f * sx, 4f * sy)
                    lineTo(20f * sx, 10f * sy); lineTo(14f * sx, 10f * sy); close()
                    moveTo(4f * sx, 14f * sy); lineTo(10f * sx, 14f * sy)
                    lineTo(10f * sx, 20f * sy); lineTo(4f * sx, 20f * sy); close()
                    moveTo(14f * sx, 14f * sy); lineTo(20f * sx, 14f * sy)
                    lineTo(20f * sx, 20f * sy); lineTo(14f * sx, 20f * sy); close()
                }
            }
            "crown" -> {
                path {
                    moveTo(3f * sx, 7f * sy)
                    lineTo(7f * sx, 11f * sy)
                    lineTo(10f * sx, 4f * sy)
                    lineTo(13f * sx, 11f * sy)
                    lineTo(18f * sx, 5f * sy)
                    lineTo(21f * sx, 7f * sy)
                    lineTo(19f * sx, 18f * sy)
                    lineTo(5f * sx, 18f * sy)
                    close()
                }
                line(6f, 21f, 18f, 21f)
            }
            "clean" -> {
                // Broom and sparkle mark: immediately recognizable as storage cleanup.
                line(16.5f, 2.5f, 9f, 15f)
                path {
                    moveTo(4f * sx, 14.5f * sy)
                    lineTo(11f * sx, 18f * sy)
                    lineTo(8f * sx, 22f * sy)
                    lineTo(2f * sx, 18f * sy)
                    close()
                }
                line(4f, 18f, 3f, 21f)
                line(6f, 19f, 5.5f, 22f)
                line(19f, 4f, 19f, 7f)
                line(17.5f, 5.5f, 20.5f, 5.5f)
                line(3f, 4f, 3f, 6f)
                line(2f, 5f, 4f, 5f)
            }
            "folder" -> {
                path {
                    moveTo(2.5f * sx, 6f * sy)
                    lineTo(9f * sx, 6f * sy)
                    lineTo(11f * sx, 8.5f * sy)
                    lineTo(21.5f * sx, 8.5f * sy)
                    lineTo(20f * sx, 19.5f * sy)
                    lineTo(4f * sx, 19.5f * sy)
                    close()
                }
            }
            "lightning" -> {
                path {
                    moveTo(13.5f * sx, 2.5f * sy)
                    lineTo(6.5f * sx, 13f * sy)
                    lineTo(11.5f * sx, 13f * sy)
                    lineTo(10f * sx, 21.5f * sy)
                    lineTo(18f * sx, 10f * sy)
                    lineTo(13f * sx, 10f * sy)
                    close()
                }
            }
            "pause" -> {
                path {
                    moveTo(6f * sx, 4f * sy); lineTo(10f * sx, 4f * sy)
                    lineTo(10f * sx, 20f * sy); lineTo(6f * sx, 20f * sy); close()
                    moveTo(14f * sx, 4f * sy); lineTo(18f * sx, 4f * sy)
                    lineTo(18f * sx, 20f * sy); lineTo(14f * sx, 20f * sy); close()
                }
            }
            "search" -> {
                circle(10f, 10f, 6.5f)
                line(15f, 15f, 21f, 21f)
            }
            "shield" -> {
                path {
                    moveTo(12f * sx, 2.2f * sy)
                    lineTo(20.2f * sx, 5.4f * sy)
                    lineTo(19.4f * sx, 13.5f * sy)
                    quadraticTo(18.7f * sx, 19f * sy, 12f * sx, 22f * sy)
                    quadraticTo(5.3f * sx, 19f * sy, 4.6f * sx, 13.5f * sy)
                    lineTo(3.8f * sx, 5.4f * sy)
                    close()
                }
                line(8.2f, 12.3f, 10.8f, 14.8f)
                line(10.8f, 14.8f, 16.2f, 9.2f)
            }
            "home" -> {
                path {                    moveTo(3f * sx, 10.5f * sy)
                    lineTo(12f * sx, 3f * sy)
                    lineTo(21f * sx, 10.5f * sy)
                    lineTo(19f * sx, 10.5f * sy)
                    lineTo(19f * sx, 21f * sy)
                    lineTo(5f * sx, 21f * sy)
                    lineTo(5f * sx, 10.5f * sy)
                    close()
                }
                line(9.5f, 21f, 9.5f, 14f)
                line(9.5f, 14f, 14.5f, 14f)
                line(14.5f, 14f, 14.5f, 21f)
            }
            "scan" -> {
                line(4f, 9f, 4f, 4f); line(4f, 4f, 9f, 4f)
                line(15f, 4f, 20f, 4f); line(20f, 4f, 20f, 9f)
                line(20f, 15f, 20f, 20f); line(20f, 20f, 15f, 20f)
                line(9f, 20f, 4f, 20f); line(4f, 20f, 4f, 15f)
                line(7f, 12f, 17f, 12f)
            }
            "tools" -> {
                circle(12f, 12f, 2.3f)
                circle(12f, 4.5f, 2f); circle(12f, 19.5f, 2f)
                circle(4.5f, 12f, 2f); circle(19.5f, 12f, 2f)
                line(12f, 7f, 12f, 9f); line(12f, 15f, 12f, 17f)
                line(7f, 12f, 9f, 12f); line(15f, 12f, 17f, 12f)
            }
            "store" -> {
                // Crisp shopping-bag glyph: a clear store/checkout symbol at launcher-scale UI sizes.
                path {
                    moveTo(5f * sx, 8f * sy)
                    lineTo(19f * sx, 8f * sy)
                    lineTo(20.5f * sx, 21f * sy)
                    lineTo(3.5f * sx, 21f * sy)
                    close()
                }
                path {
                    moveTo(8f * sx, 9f * sy)
                    lineTo(8f * sx, 6.5f * sy)
                    cubicTo(8f * sx, 1.8f * sy, 16f * sx, 1.8f * sy, 16f * sx, 6.5f * sy)
                    lineTo(16f * sx, 9f * sy)
                }
                line(8f, 13f, 16f, 13f)
                line(12f, 11.5f, 12f, 17f)
            }
            "settings" -> {
                circle(12f, 12f, 7.5f)
                circle(12f, 12f, 2.7f)
                line(12f, 1.8f, 12f, 4.2f); line(12f, 19.8f, 12f, 22.2f)
                line(1.8f, 12f, 4.2f, 12f); line(19.8f, 12f, 22.2f, 12f)
                line(4.8f, 4.8f, 6.5f, 6.5f); line(17.5f, 17.5f, 19.2f, 19.2f)
                line(17.5f, 6.5f, 19.2f, 4.8f); line(4.8f, 19.2f, 6.5f, 17.5f)
            }
            "file" -> {
                path {
                    moveTo(6f * sx, 2.8f * sy)
                    lineTo(14.5f * sx, 2.8f * sy)
                    lineTo(19f * sx, 7.3f * sy)
                    lineTo(19f * sx, 21f * sy)
                    lineTo(6f * sx, 21f * sy)
                    close()
                    moveTo(14.5f * sx, 3f * sy)
                    lineTo(14.5f * sx, 7.5f * sy)
                    lineTo(19f * sx, 7.5f * sy)
                }
                line(9f, 12f, 16f, 12f); line(9f, 16f, 16f, 16f)
            }
            "apk", "device" -> {
                path {
                    moveTo(7f * sx, 2.5f * sy)
                    lineTo(17f * sx, 2.5f * sy)
                    quadraticTo(19f * sx, 2.5f * sy, 19f * sx, 4.5f * sy)
                    lineTo(19f * sx, 19.5f * sy)
                    quadraticTo(19f * sx, 21.5f * sy, 17f * sx, 21.5f * sy)
                    lineTo(7f * sx, 21.5f * sy)
                    quadraticTo(5f * sx, 21.5f * sy, 5f * sx, 19.5f * sy)
                    lineTo(5f * sx, 4.5f * sy)
                    quadraticTo(5f * sx, 2.5f * sy, 7f * sx, 2.5f * sy)
                    close()
                }
                line(9f, 6f, 15f, 6f)
                circle(12f, 18.5f, 0.7f)
            }
            "database" -> {
                path {
                    moveTo(4f * sx, 6f * sy)
                    quadraticTo(4f * sx, 2.5f * sy, 12f * sx, 2.5f * sy)
                    quadraticTo(20f * sx, 2.5f * sy, 20f * sx, 6f * sy)
                    lineTo(20f * sx, 18f * sy)
                    quadraticTo(20f * sx, 21.5f * sy, 12f * sx, 21.5f * sy)
                    quadraticTo(4f * sx, 21.5f * sy, 4f * sx, 18f * sy)
                    close()
                }
                path {
                    moveTo(4f * sx, 6f * sy)
                    quadraticTo(4f * sx, 9.5f * sy, 12f * sx, 9.5f * sy)
                    quadraticTo(20f * sx, 9.5f * sy, 20f * sx, 6f * sy)
                }
                path {
                    moveTo(4f * sx, 12f * sy)
                    quadraticTo(4f * sx, 15.5f * sy, 12f * sx, 15.5f * sy)
                    quadraticTo(20f * sx, 15.5f * sy, 20f * sx, 12f * sy)
                }
            }
            "clock" -> {
                circle(12f, 12f, 9f)
                line(12f, 6.5f, 12f, 12f)
                line(12f, 12f, 16f, 14f)
            }
            "lock" -> {
                path {
                    moveTo(5f * sx, 10f * sy)
                    lineTo(19f * sx, 10f * sy)
                    lineTo(19f * sx, 21f * sy)
                    lineTo(5f * sx, 21f * sy)
                    close()
                }
                path {
                    moveTo(8f * sx, 10f * sy)
                    lineTo(8f * sx, 7f * sy)
                    quadraticTo(8f * sx, 3f * sy, 12f * sx, 3f * sy)
                    quadraticTo(16f * sx, 3f * sy, 16f * sx, 7f * sy)
                    lineTo(16f * sx, 10f * sy)
                }
                line(12f, 14f, 12f, 17f)
            }
            "activity" -> {
                path {
                    moveTo(2f * sx, 12f * sy)
                    lineTo(6.5f * sx, 12f * sy)
                    lineTo(9f * sx, 5f * sy)
                    lineTo(13.5f * sx, 19f * sy)
                    lineTo(16.5f * sx, 12f * sy)
                    lineTo(22f * sx, 12f * sy)
                }
            }
            "brain" -> {
                circle(12f, 12f, 2.2f)
                circle(6f, 7f, 2.1f); circle(18f, 7f, 2.1f)
                circle(6f, 17f, 2.1f); circle(18f, 17f, 2.1f)
                line(7.7f, 8.4f, 10.3f, 10.3f); line(16.3f, 8.4f, 13.7f, 10.3f)
                line(7.7f, 15.6f, 10.3f, 13.7f); line(16.3f, 15.6f, 13.7f, 13.7f)
            }
            "link" -> {
                path {
                    moveTo(10f * sx, 14f * sy)
                    lineTo(8f * sx, 16f * sy)
                    quadraticTo(5f * sx, 19f * sy, 2.8f * sx, 16.8f * sy)
                    quadraticTo(0.6f * sx, 14.6f * sy, 3.5f * sx, 11.7f * sy)
                    lineTo(7f * sx, 8.2f * sy)
                    quadraticTo(10f * sx, 5.2f * sy, 13f * sx, 8.2f * sy)
                }
                path {
                    moveTo(14f * sx, 10f * sy)
                    lineTo(16f * sx, 8f * sy)
                    quadraticTo(19f * sx, 5f * sy, 21.2f * sx, 7.2f * sy)
                    quadraticTo(23.4f * sx, 9.4f * sy, 20.5f * sx, 12.3f * sy)
                    lineTo(17f * sx, 15.8f * sy)
                    quadraticTo(14f * sx, 18.8f * sy, 11f * sx, 15.8f * sy)
                }
                line(8.5f, 15.5f, 15.5f, 8.5f)
            }
            "globe" -> {
                circle(12f, 12f, 9f)
                path {
                    moveTo(12f * sx, 3f * sy)
                    quadraticTo(5f * sx, 12f * sy, 12f * sx, 21f * sy)
                    quadraticTo(19f * sx, 12f * sy, 12f * sx, 3f * sy)
                }
                line(3.5f, 9f, 20.5f, 9f); line(3.5f, 15f, 20.5f, 15f)
            }
            "info" -> {
                circle(12f, 12f, 9f)
                line(12f, 10.8f, 12f, 16.5f)
                drawCircle(tint, radius = sw * 0.75f, center = point(12f, 7.3f))
            }
            "alert" -> {
                path {
                    moveTo(12f * sx, 3f * sy)
                    lineTo(22f * sx, 20f * sy)
                    lineTo(2f * sx, 20f * sy)
                    close()
                }
                line(12f, 9f, 12f, 14f)
                drawCircle(tint, radius = sw * 0.7f, center = point(12f, 17f))
            }
            "spark" -> {
                path {
                    moveTo(12f * sx, 2f * sy)
                    quadraticTo(14f * sx, 9f * sy, 22f * sx, 12f * sy)
                    quadraticTo(14f * sx, 14f * sy, 12f * sx, 22f * sy)
                    quadraticTo(10f * sx, 14f * sy, 2f * sx, 12f * sy)
                    quadraticTo(10f * sx, 9f * sy, 12f * sx, 2f * sy)
                    close()
                }
            }
            "check" -> {
                path {
                    moveTo(4f * sx, 12.5f * sy)
                    lineTo(9.5f * sx, 18f * sy)
                    lineTo(20f * sx, 6f * sy)
                }
            }
            "arrow", "chevron" -> {
                if (name == "arrow") {
                    line(3f, 12f, 20f, 12f)
                    line(14f, 6f, 20f, 12f)
                    line(14f, 18f, 20f, 12f)
                } else {
                    line(8f, 4f, 16f, 12f)
                    line(16f, 12f, 8f, 20f)
                }
            }
            "support" -> {
                circle(12f, 12f, 8.5f)
                path {
                    moveTo(7.5f * sx, 12f * sy)
                    quadraticTo(7.5f * sx, 7f * sy, 12f * sx, 7f * sy)
                    quadraticTo(16.5f * sx, 7f * sy, 16.5f * sx, 12f * sy)
                    lineTo(16.5f * sx, 15f * sy)
                    lineTo(14f * sx, 15f * sy)
                    lineTo(14f * sx, 12f * sy)
                }
            }
        }
    }
}

private fun verdictBadge(verdict: ScanVerdict, fa: Boolean): String = when (verdict) {
    ScanVerdict.KNOWN_MALWARE -> tr(fa, "بدافزار شناخته‌شده", "KNOWN MALWARE")
    ScanVerdict.POTENTIALLY_UNWANTED -> tr(fa, "برنامه ناخواسته", "POTENTIALLY UNWANTED")
    ScanVerdict.TEST_MARKER_MATCH -> tr(fa, "آزمایشی", "TEST")
    ScanVerdict.SUSPICIOUS -> tr(fa, "نیازمند بررسی", "REVIEW")
    ScanVerdict.NO_KNOWN_INDICATOR -> tr(fa, "بدون تطبیق", "NO MATCH")
    ScanVerdict.UNKNOWN_APK -> tr(fa, "نامشخص", "UNKNOWN")
    ScanVerdict.UNSUPPORTED_FILE -> tr(fa, "پشتیبانی‌نشده", "UNSUPPORTED")
    ScanVerdict.INCOMPLETE_THREAT_INTELLIGENCE -> tr(fa, "بانک تهدید تازه در دسترس نیست", "INTEL UNAVAILABLE")
}

private fun verdictTitle(verdict: ScanVerdict, fa: Boolean): String = when (verdict) {
    ScanVerdict.KNOWN_MALWARE -> tr(fa, "هش با بانک تهدید معتبر تطبیق دارد", "Known malware hash match")
    ScanVerdict.POTENTIALLY_UNWANTED -> tr(fa, "فایل احتمالاً ناخواسته است", "Potentially unwanted file")
    ScanVerdict.TEST_MARKER_MATCH -> tr(fa, "نشانگر آزمایشی بی‌خطر شناسایی شد", "Benign test marker matched")
    ScanVerdict.SUSPICIOUS -> tr(fa, "نیازمند بررسی بیشتر", "Needs further review")
    ScanVerdict.NO_KNOWN_INDICATOR -> tr(fa, "نشانگر شناخته‌شده‌ای پیدا نشد", "No known indicator found")
    ScanVerdict.UNKNOWN_APK -> tr(fa, "نتیجه نامشخص", "Unknown result")
    ScanVerdict.UNSUPPORTED_FILE -> tr(fa, "این نوع فایل پشتیبانی نمی‌شود", "File type not covered")
    ScanVerdict.INCOMPLETE_THREAT_INTELLIGENCE -> tr(fa, "بانک تهدید معتبر و تازه در دسترس نیست؛ این فایل پاک اعلام نمی‌شود.", "A current authenticated threat feed is unavailable; this file is not declared clean.")
}

private fun verdictDescription(verdict: ScanVerdict, fa: Boolean): String = when (verdict) {
    ScanVerdict.KNOWN_MALWARE -> tr(fa, "هش دقیق فایل در feed امضاشده و تأییدشده تطبیق دارد. این نتیجه بر پایه اعتبار هش است، نه تحلیل رفتاری.", "The exact file hash matched the authenticated signed feed. This is a hash-reputation result, not behavioral analysis.")
    ScanVerdict.POTENTIALLY_UNWANTED -> tr(fa, "هش فایل در دسته PUA بانک تهدید تطبیق دارد؛ پیش از اقدام، ناشر و کاربرد فایل را بررسی کن.", "The file hash matched a PUA entry in the threat feed; review its publisher and purpose before acting.")
    ScanVerdict.TEST_MARKER_MATCH -> tr(fa, "این فقط فایل آزمایشی بی‌خطر پروژه است؛ بدافزار نیست.", "This is the harmless project test fixture, not malware.")
    ScanVerdict.SUSPICIOUS -> tr(fa, "چند نشانه ایستا دیده شده است. این نتیجه اثبات بدافزار بودن نیست.", "Static indicators were found. This is not proof of malware.")
    ScanVerdict.NO_KNOWN_INDICATOR -> tr(fa, "هیچ نشانگر موجود در نسخه فعلی با فایل تطبیق نکرد. این نتیجه تضمین پاک بودن نیست.", "No indicator in this MVP matched. This does not guarantee that the file is safe.")
    ScanVerdict.UNKNOWN_APK -> tr(fa, "اطلاعات APK قابل خواندن نبود؛ از اعلام پاک بودن خودداری می‌کنیم.", "APK metadata could not be read; the file is not declared clean.")
    ScanVerdict.UNSUPPORTED_FILE -> tr(fa, "موتور فعلی تحلیل محتوایی این قالب را انجام نمی‌دهد؛ نتیجه ناشناخته است.", "The current engine does not perform content-aware analysis for this format; treat it as unknown.")
    ScanVerdict.INCOMPLETE_THREAT_INTELLIGENCE -> tr(fa, "خوراک امضاشده منقضی شده یا در دسترس نیست. نبود تطبیق هش در این وضعیت قابل اتکا نیست و فایل پاک محسوب نمی‌شود.", "The signed feed is expired or unavailable. A hash no-match cannot be trusted in this state, so the file is not declared clean.")
}

private fun verdictColor(verdict: ScanVerdict): Color = when (verdict) {
    ScanVerdict.KNOWN_MALWARE -> ColorDanger
    ScanVerdict.POTENTIALLY_UNWANTED -> ColorWarning
    ScanVerdict.TEST_MARKER_MATCH -> BrandBlue
    ScanVerdict.SUSPICIOUS -> ColorWarning
    ScanVerdict.NO_KNOWN_INDICATOR -> TextTertiary
    ScanVerdict.UNKNOWN_APK -> ColorWarning
    ScanVerdict.UNSUPPORTED_FILE -> TextTertiary
    ScanVerdict.INCOMPLETE_THREAT_INTELLIGENCE -> ColorWarning
}

private fun featureTitle(fa: Boolean, feature: String): String = when (feature) {
    "quarantine" -> tr(fa, "قرنطینه رمزنگاری‌شده", "Encrypted quarantine")
    "vulnerability" -> tr(fa, "تحلیل آسیب‌پذیری APK", "APK vulnerability intelligence")
    "phishing" -> tr(fa, "محافظ فیشینگ و لینک", "Phishing & link shield")
    "network" -> tr(fa, "محافظ شبکه", "Network guard")
    "brain" -> tr(fa, "مغز امنیتی AL AI", "AL AI security brain")
    "selfdefense" -> tr(fa, "دفاع از خود برنامه", "Self-defense engine")
    "permissions" -> tr(fa, "امنیت و مجوزها", "Security and permissions")
    else -> tr(fa, "پشتیبانی", "Support")
}

private fun featureDescription(fa: Boolean, feature: String): String = when (feature) {
    "quarantine" -> tr(fa, "نسخه AES-GCM در فضای خصوصی برنامه نگهداری می‌شود. فهرست، نام فایل، اندازه و SHA-256 نمایش داده می‌شود؛ جزئیات، بازیابی پس از احراز اصالت و حذف نسخه رمزنگاری‌شده با تأیید شما در دسترس است. فایل مبدأ فقط در مسیر قرنطینه‌سازی صریح و پس از تأیید نسخه ذخیره‌شده حذف می‌شود.", "AES-GCM encrypted copies are stored in private app storage. The vault lists the original filename, size and SHA-256, and supports details, integrity-verified restore and user-confirmed deletion. The source file is removed only by the explicit quarantine-and-remove operation after its encrypted copy is verified.")
    "vulnerability" -> tr(fa, "این ماژول هنوز نتیجه آسیب‌پذیری واقعی تولید نمی‌کند. مرحله بعدی شامل شناسایی SDKها و کتابخانه‌ها و تطبیق آن‌ها با منابع CVE معتبر است.", "This module does not yet produce vulnerability findings. Next steps include SDK and library inventory mapped to trusted CVE sources.")
    "phishing" -> tr(fa, "بررسی URL با فهرست اعتبار و تحلیل دامنه هنوز متصل نشده است. هیچ لینک یا پیامی در پس‌زمینه خوانده نمی‌شود.", "URL reputation and domain analysis are not connected yet. No links or messages are read in the background.")
    "network" -> tr(fa, "محافظ شبکه هنوز فعال نیست. پیاده‌سازی آن به طراحی شفاف DNS/VPN محلی و بررسی سیاست‌های Android و Google Play نیاز دارد.", "Network protection is not active. Implementation requires transparent local DNS/VPN design and Android/Google Play policy review.")
    "brain" -> tr(fa, "موتور استنتاج ML به اسکن APK متصل است، اما فایل مدل آموزش‌دیده و ارزیابی‌شده هنوز در برنامه نصب نشده و وضعیت آن NOT_CONFIGURED است. موتور بومی محتوا و آزمون داخلی فعال‌اند؛ بانک امضا و قواعد تولیدی فقط پس از انتشار خوراک‌های امضاشده و پذیرش موفق دستگاه فعال می‌شوند. تحلیل رفتاری sandbox اجرا نمی‌شود.", "The ML inference path is integrated into APK scanning, but no trained and independently evaluated model artifact is packaged, so its state remains NOT_CONFIGURED. The native content engine and its self-test are present; production hash signatures and content rules become active only after signed feeds are published and successfully accepted by the app. Dynamic sandbox analysis is not active.")
    "selfdefense" -> tr(fa, "برنامه از تنظیمات پایه مانند غیرفعال‌بودن cleartext و backup استفاده می‌کند. پایش یکپارچگی زمان اجرا و دفاع در برابر دست‌کاری هنوز نیازمند توسعه و آزمون است.", "The app uses baseline controls such as disabled cleartext traffic and backup. Runtime integrity and anti-tamper monitoring still require implementation and testing.")
    "permissions" -> tr(fa, "اسکن سریع مسیرهای رایج حافظه را بررسی می‌کند. اسکن عمیق با اجازه مدیریت همه فایل‌ها، حافظه اشتراکی و APK برنامه‌های نصب‌شده را بررسی می‌کند؛ داده خصوصی برنامه‌های دیگر، Android/data و Android/obb قابل‌دسترسی نیستند.", "Quick scan checks common storage locations. Deep scan uses user-approved All files access to inspect shared storage and installed-app APKs; other apps’ private data, Android/data and Android/obb remain inaccessible.")
    else -> tr(fa, "ایمیل پشتیبانی رسمی: $SUPPORT_EMAIL", "Official support email: $SUPPORT_EMAIL")
}

private fun tr(fa: Boolean, persian: String, english: String): String =
    if (fa) persian else english

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f KB".format(kb)
    return "%.2f MB".format(kb / 1024.0)
}