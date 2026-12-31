// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import io.github.egt17baa.egtkorin.ui.buttonLabelColor
import io.github.egt17baa.egtkorin.ui.theme.AuroraColors
import io.github.egt17baa.egtkorin.ui.theme.Backdrop
import io.github.egt17baa.egtkorin.ui.theme.MIN_TEXT_CONTRAST
import io.github.egt17baa.egtkorin.ui.theme.contrastRatio
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The app screens' text (`onGlass` of each level they use) holds 4.5:1 over the glass on every ground and backdrop.
 */
class AppsContrastTest {
    @Test
    fun app_screen_text_reaches_4_5_to_1_on_its_glass() {
        for (backdrop in Backdrop.entries) {
            val colors = AuroraColors(backdrop = backdrop)
            for (level in APPS_GLASS_LEVELS) {
                val text = colors.onGlass(level)
                val veil = colors.glassTint.copy(alpha = level.fallbackAlpha)
                val grounds = listOf(colors.base) + colors.blobs.map { it.compositeOver(colors.base) }
                for (ground in grounds) {
                    val ratio = contrastRatio(text, veil.compositeOver(ground))
                    assertTrue("$backdrop $level: $ratio", ratio >= MIN_TEXT_CONTRAST)
                }
            }
        }
    }

    @Test
    fun disabled_button_label_is_the_enabled_colour_at_material_disabled_alpha() {
        for (backdrop in Backdrop.entries) {
            for (level in APPS_GLASS_LEVELS) {
                val text = AuroraColors(backdrop = backdrop).onGlass(level)
                assertEquals("enabled: unchanged", text, buttonLabelColor(text, enabled = true))
                assertEquals(text.copy(alpha = 0.38f), buttonLabelColor(text, enabled = false))
            }
        }
    }

    /** The edge of a card and its icon: 3:1 is what something that is not text needs. */
    @Test
    fun watch_colour_reaches_3_to_1_on_every_backdrop_and_glass() {
        for (backdrop in Backdrop.entries) {
            val colors = AuroraColors(backdrop = backdrop)
            val grounds = listOf(colors.base) + colors.blobs.map { it.compositeOver(colors.base) }
            // The veil drawn over a blur is the weaker one.
            val veils = APPS_GLASS_LEVELS.flatMap { listOf(it.fallbackAlpha, it.tintAlpha) }
            val glasses = veils.flatMap { alpha -> grounds.map { colors.glassTint.copy(alpha).compositeOver(it) } }
            for (glass in glasses) {
                val ratio = contrastRatio(colors.watch, glass)
                assertTrue("$backdrop: $ratio", ratio >= 3.0)
            }
        }
    }

    @Test
    fun watch_colour_does_not_follow_the_accent() {
        for (backdrop in Backdrop.entries) {
            val watch = AuroraColors(backdrop = backdrop).watch
            assertEquals(if (backdrop == Backdrop.Light) Color(0xFF8A5A00) else Color(0xFFFFB454), watch)
            assertEquals(watch, AuroraColors(seed = Color(0xFF00FF00), backdrop = backdrop).watch)
        }
    }
}
