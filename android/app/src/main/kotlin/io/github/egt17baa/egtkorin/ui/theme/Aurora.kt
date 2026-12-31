// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver

enum class Backdrop { Aurora, Light, Amoled }

/** Default accent: an original violet. The full colour picker arrives with Plan 6. */
val DefaultSeed = Color(0xFF8B6CFF)

/**
 * Colours derived from the accent [seed] and the [backdrop]. The text colours go through
 * [contentColorFor] against [base] (and [onGlass] against glass over the blobs), so they hold 4.5:1 for the default
 * seed. Text drawn straight over the blobs and the selected-tab fill is only verified for the default seed: the
 * Plan 6 seed picker must check those too (see docs/superpowers/plans/2026-12-04-pendientes-plan-3.md).
 */
data class AuroraColors(
    val seed: Color = DefaultSeed,
    val backdrop: Backdrop = Backdrop.Aurora,
) {
    val base: Color =
        when (backdrop) {
            Backdrop.Aurora -> Color(0xFF070B1A)
            Backdrop.Light -> Color(0xFFF4F5FB)
            Backdrop.Amoled -> Color(0xFF000000)
        }

    /** Primary text over [base]. */
    val onBase: Color = contentColorFor(base, if (backdrop == Backdrop.Light) Color(0xFF141830) else Color(0xFFEEF0FF))

    /** Secondary text over [base]; still at least 4.5:1. */
    val onBaseMuted: Color = contentColorFor(base, onBase.copy(alpha = 0.72f).compositeOver(base))

    /** Accent used for the shield glow and the active tab, adjusted so it is readable over [base]. */
    val accent: Color = contentColorFor(base, seed)

    /**
     * The edge and the icon of an app that may be watching somebody, never a text: the same whatever the accent, and at
     * least 3:1 against any glass.
     */
    val watch: Color = if (backdrop == Backdrop.Light) Color(0xFF8A5A00) else Color(0xFFFFB454)

    /** Soft radial blobs of the background: the seed with different hue-neutral strengths. */
    val blobs: List<Color> =
        listOf(
            seed.copy(alpha = if (backdrop == Backdrop.Light) 0.28f else 0.45f),
            seed.copy(alpha = if (backdrop == Backdrop.Light) 0.18f else 0.30f),
            Color(0xFF2EC4B6).copy(alpha = if (backdrop == Backdrop.Light) 0.14f else 0.22f),
        )

    /** Fill of glass surfaces (white veil on dark backdrops, dark veil on light). */
    val glassTint: Color = if (backdrop == Backdrop.Light) Color(0xFFFFFFFF) else Color(0xFFB8C2FF)

    /**
     * Text over a glass surface at [level]. The surface lets the background blobs show through, so the
     * check runs against the worst blob (the one closest to the text colour) as well as the plain base.
     */
    fun onGlass(level: GlassLevel): Color {
        val veil = glassTint.copy(alpha = level.fallbackAlpha)
        val grounds = listOf(base) + blobs.map { it.compositeOver(base) }
        val worst = grounds.map { veil.compositeOver(it) }.minBy { contrastRatio(onBase, it) }
        return contentColorFor(worst, onBase)
    }
}
