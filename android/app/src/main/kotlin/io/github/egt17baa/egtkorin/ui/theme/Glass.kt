// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.theme

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.dp
import dev.chrisbanes.haze.HazeInput
import dev.chrisbanes.haze.HazeState
import dev.chrisbanes.haze.blur.HazeBlurStyle
import dev.chrisbanes.haze.blur.hazeBlur

/** The state Haze samples the backdrop through; set by [AuroraTheme]. */
val LocalHazeState = staticCompositionLocalOf<HazeState?> { null }

/** Blur is only drawn on Android 12 (API 31) and later, where `RenderEffect` exists. */
val blurSupported: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

private val GLASS_EDGE = Color.White.copy(alpha = 0.14f)

/**
 * Frosted glass: with Haze blur on API 31+, translucency only below. Must be used under
 * [AuroraTheme] (without it the blur is skipped and the veil alone is drawn).
 */
@Composable
fun Modifier.glass(
    level: GlassLevel,
    shape: Shape = RoundedCornerShape(24.dp),
    colors: AuroraColors = LocalAuroraColors.current,
): Modifier {
    val hazeState = LocalHazeState.current
    val blurred = blurSupported && hazeState != null
    val base = clip(shape)
    val input = remember(hazeState) { hazeState?.let { HazeInput.Sources(it) } }
    val style = remember(level) { HazeBlurStyle { blurRadius(level.blurRadius) } }
    val withBlur =
        if (blurred && input != null) {
            base.hazeBlur(input, style)
        } else {
            base
        }
    val alpha = if (blurred) level.tintAlpha else level.fallbackAlpha
    return withBlur
        .background(colors.glassTint.copy(alpha = alpha), shape)
        .border(1.dp, GLASS_EDGE, shape)
}
