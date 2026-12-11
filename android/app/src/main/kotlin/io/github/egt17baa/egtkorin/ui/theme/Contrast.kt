// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.ui.graphics.Color
import kotlin.math.pow

/** Minimum WCAG 2.x contrast ratio for normal text (level AA). */
const val MIN_TEXT_CONTRAST = 4.5

private fun linearize(channel: Float): Double {
    val c = channel.toDouble()
    return if (c <= 0.03928) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
}

/** WCAG 2.x relative luminance of the sRGB colour [color] (alpha is ignored). */
fun relativeLuminance(color: Color): Double =
    0.2126 * linearize(color.red) + 0.7152 * linearize(color.green) + 0.0722 * linearize(color.blue)

/** WCAG 2.x contrast ratio between two colours, from 1.0 to 21.0. */
fun contrastRatio(
    a: Color,
    b: Color,
): Double {
    val la = relativeLuminance(a)
    val lb = relativeLuminance(b)
    return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
}

/**
 * Text colour for [background]: [preferred] if it reaches 4.5:1, otherwise whichever of white and black
 * contrasts more. One of the two always reaches 4.5:1 (the worst case is about 4.58:1).
 */
fun contentColorFor(
    background: Color,
    preferred: Color,
): Color =
    when {
        contrastRatio(preferred, background) >= MIN_TEXT_CONTRAST -> preferred
        contrastRatio(Color.White, background) >= contrastRatio(Color.Black, background) -> Color.White
        else -> Color.Black
    }
