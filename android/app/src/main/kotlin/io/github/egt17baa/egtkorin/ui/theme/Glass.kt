// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.foundation.BorderStroke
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

private val GLASS_EDGE = BorderStroke(1.dp, Color.White.copy(alpha = 0.14f))

/**
 * Frosted glass: Haze blur under a translucent veil. Must be used under [AuroraTheme] (without it the blur is skipped
 * and the stronger veil alone is drawn).
 */
@Composable
fun Modifier.glass(
    level: GlassLevel,
    shape: Shape = RoundedCornerShape(24.dp),
    colors: AuroraColors = LocalAuroraColors.current,
    edge: BorderStroke = GLASS_EDGE,
): Modifier {
    val hazeState = LocalHazeState.current
    val blurred = hazeState != null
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
        .border(edge, shape)
}
