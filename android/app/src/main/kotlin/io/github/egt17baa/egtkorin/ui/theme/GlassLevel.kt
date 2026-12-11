// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Strength of the frosted glass, from almost transparent to clearly marked. */
enum class GlassLevel(
    val tintAlpha: Float,
    val blurRadius: Dp,
) {
    Subtle(0.06f, 12.dp),
    Medium(0.12f, 20.dp),
    Strong(0.20f, 32.dp),
    ;

    /** Without blur the veil is a bit stronger so the surface still reads as glass. */
    val fallbackAlpha: Float get() = tintAlpha + FALLBACK_BOOST

    private companion object {
        const val FALLBACK_BOOST = 0.08f
    }
}
