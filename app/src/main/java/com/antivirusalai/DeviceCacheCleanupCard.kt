package com.antivirusalai

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.font.FontWeight

/**
 * Uses Android's user-approved, system-managed cache-clearing flow.
 * It never attempts to delete another app's private data directly.
 */
@Composable
fun DeviceCacheCleanupCard(fa: Boolean) {
    val context = LocalContext.current
    var status by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var freeBytesBefore by remember { mutableLongStateOf(-1L) }

    fun availableBytes(): Long = try {
        StatFs(Environment.getDataDirectory().absolutePath).availableBytes
    } catch (_: Exception) {
        -1L
    }

    val clearCacheLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        busy = false
        if (result.resultCode == Activity.RESULT_OK) {
            val after = availableBytes()
            val freed = if (freeBytesBefore >= 0L && after >= freeBytesBefore) after - freeBytesBefore else -1L
            status = if (freed >= 0L) {
                val mb = freed / (1024L * 1024L)
                if (fa) "اندروید پاکسازی را تأیید کرد؛ افزایش فضای آزاد اندازه‌گیری‌شده: $mb مگابایت."
                else "Android confirmed cache cleanup; measured increase in free space: $mb MB."
            } else {
                if (fa) "اندروید پاکسازی کش را تأیید کرد. مقدار فضای آزاد قابل اندازه‌گیری نبود."
                else "Android confirmed cache cleanup. Freed space could not be measured."
            }
        } else {
            status = if (fa) "پاکسازی توسط کاربر لغو شد یا اندروید آن را کامل نکرد." else "Cleanup was cancelled or Android did not complete it."
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()) {
            freeBytesBefore = availableBytes()
            busy = true
            clearCacheLauncher.launch(Intent(StorageManager.ACTION_CLEAR_APP_CACHE))
        } else {
            status = if (fa) "دسترسی مدیریت همه فایل‌ها فعال نشد؛ هیچ کشی پاک نشده است." else "All-files access was not enabled; no cache was cleared."
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF101D2D))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                if (fa) "پاکسازی کش برنامه‌های دستگاه" else "Device app-cache cleanup",
                color = Color(0xFFF3F7FC),
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                if (fa) "با اجازه تو، درخواست رسمی پاکسازی کش را به Android می‌فرستیم. ابتدا باید دسترسی «مدیریت همه فایل‌ها» را در تنظیمات فعال کنی؛ سپس خود Android تأیید نهایی پاکسازی را نمایش می‌دهد."
                else "With your approval, the app requests Android's official cache-clearing flow. First enable “Allow access to manage all files” in Settings; Android then presents the final cache-cleanup confirmation.",
                color = Color(0xFF9FB1C5),
                fontSize = 11.sp,
                lineHeight = 17.sp
            )
            Button(
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R,
                onClick = {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
                        status = if (fa) "این مسیر رسمی از Android 11 به بعد در دسترس است." else "This official flow is available on Android 11 and later."
                    } else if (Environment.isExternalStorageManager()) {
                        freeBytesBefore = availableBytes()
                        busy = true
                        clearCacheLauncher.launch(Intent(StorageManager.ACTION_CLEAR_APP_CACHE))
                    } else {
                        permissionLauncher.launch(
                            Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                                data = Uri.parse("package:${context.packageName}")
                            }
                        )
                    }
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = Color(0xFFBD8CFF),
                    contentColor = Color(0xFF160D25)
                )
            ) {
                Text(
                    if (busy) {
                        if (fa) "در انتظار پاسخ Android…" else "Waiting for Android…"
                    } else {
                        if (fa) "درخواست دسترسی و پاکسازی کش" else "Grant access & clear app caches"
                    },
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                if (fa) "محدوده واقعی: فقط کش‌هایی که Android از مسیر سیستمی اجازه پاکسازی‌شان را بدهد. داده برنامه‌ها، حساب‌ها، عکس‌ها و فایل‌های شخصی حذف نمی‌شوند. پاکسازی پارتیشن کش سیستم یا کش خصوصی داخلی تک‌تک برنامه‌ها در اختیار اپ معمولی نیست."
                else "Actual scope: only caches Android permits through its system flow. App data, accounts, photos and personal files are not deleted. A regular app cannot wipe the system cache partition or directly clear every app's private internal cache.",
                color = Color(0xFFFFC36E),
                fontSize = 10.sp,
                lineHeight = 15.sp
            )
            if (status.isNotBlank()) {
                Text(status, color = Color(0xFF79DDB2), fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
    }
}
