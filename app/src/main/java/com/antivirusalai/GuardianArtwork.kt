package com.antivirusalai

import android.graphics.BitmapFactory
import android.util.Base64
import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext

/**
 * Displays the refreshed AL AI guardian artwork bundled with the app.
 * Small text segments are joined and decoded once, then reused by Compose.
 */
@Composable
internal fun GuardianRobotArtwork(
    modifier: Modifier = Modifier,
    fa: Boolean = false
) {
    val context = LocalContext.current
    val painter = remember(context) {
        val assetParts = listOf(
            "guardian_robot_00.part",
            "guardian_robot_01.part",
            "guardian_robot_02.part",
            "guardian_robot_03.part",
            "guardian_robot_04a.part",
            "guardian_robot_04b.part",
            "guardian_robot_05.part"
        )
        val encoded = assetParts.joinToString(separator = "") { assetName ->
            context.assets.open(assetName)
                .bufferedReader(Charsets.US_ASCII)
                .use { it.readText().trim() }
        }
        val bytes = Base64.decode(encoded, Base64.DEFAULT)
        val bitmap = requireNotNull(BitmapFactory.decodeByteArray(bytes, 0, bytes.size)) {
            "The bundled AL AI guardian artwork could not be decoded."
        }
        BitmapPainter(bitmap.asImageBitmap())
    }

    Image(
        painter = painter,
        contentDescription = if (fa) "ربات نگهبان هوشمند AL AI" else "ANTIVIRUS AL AI guardian robot",
        modifier = modifier,
        contentScale = ContentScale.Fit
    )
}
