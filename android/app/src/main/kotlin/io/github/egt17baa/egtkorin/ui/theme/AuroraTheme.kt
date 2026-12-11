// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import dev.chrisbanes.haze.hazeSource
import dev.chrisbanes.haze.rememberHazeState

val LocalAuroraColors = staticCompositionLocalOf { AuroraColors() }

/** Sizes are in sp so they follow the system font size. */
private val AuroraTypography =
    Typography(
        headlineMedium = TextStyle(fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.SemiBold),
        titleMedium = TextStyle(fontSize = 18.sp, lineHeight = 24.sp, fontWeight = FontWeight.SemiBold),
        bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
        bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
        labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.Medium),
        labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium),
    )

/** The Aurora theme: night-blue base, tinted radial blobs and glass surfaces (spec section 7). */
@Composable
fun AuroraTheme(
    colors: AuroraColors = AuroraColors(),
    content: @Composable BoxScope.() -> Unit,
) {
    val hazeState = rememberHazeState()
    val scheme =
        if (colors.backdrop == Backdrop.Light) {
            lightColorScheme(primary = colors.accent, background = colors.base, onBackground = colors.onBase)
        } else {
            darkColorScheme(primary = colors.accent, background = colors.base, onBackground = colors.onBase)
        }
    CompositionLocalProvider(LocalAuroraColors provides colors, LocalHazeState provides hazeState) {
        MaterialTheme(colorScheme = scheme, typography = AuroraTypography) {
            Box(Modifier.fillMaxSize()) {
                // The backdrop is the Haze source; glass surfaces are siblings above it, never inside it.
                Box(Modifier.fillMaxSize().hazeSource(hazeState).auroraBackground(colors))
                content()
            }
        }
    }
}

/** Base colour plus two or three soft radial blobs tinted with the seed. */
private fun Modifier.auroraBackground(colors: AuroraColors): Modifier =
    drawBehind {
        drawRect(colors.base)
        val w = size.width
        val h = size.height
        val centres = listOf(Offset(w * 0.15f, h * 0.10f), Offset(w * 0.95f, h * 0.45f), Offset(w * 0.30f, h * 0.95f))
        val radii = listOf(w * 1.0f, w * 0.9f, w * 1.1f)
        colors.blobs.forEachIndexed { i, blob ->
            drawRect(Brush.radialGradient(listOf(blob, Color.Transparent), center = centres[i], radius = radii[i]))
        }
    }
