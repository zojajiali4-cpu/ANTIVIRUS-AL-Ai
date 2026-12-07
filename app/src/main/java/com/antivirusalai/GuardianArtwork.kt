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
 * Displays the current AL AI guardian artwork from the app's bundled asset.
 * The Base64 wrapper keeps the generated WebP lossless as a text-only Git file;
 * it is decoded once and then reused as a Compose bitmap painter.
 */
@Composable
internal fun GuardianRobotArtwork(
    modifier: Modifier = Modifier,
    fa: Boolean = false
) {
    val context = LocalContext.current
    val painter = remember(context) {
        val encoded = context.assets.open("guardian_robot.webp.base64")
            .bufferedReader(Charsets.US_ASCII)
            .use { it.readText().trim() }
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
