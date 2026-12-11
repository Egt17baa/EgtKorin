// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.ui.graphics.compositeOver
import io.github.egt17baa.egtkorin.ui.theme.AuroraColors
import io.github.egt17baa.egtkorin.ui.theme.Backdrop
import io.github.egt17baa.egtkorin.ui.theme.MIN_TEXT_CONTRAST
import io.github.egt17baa.egtkorin.ui.theme.contrastRatio
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The file screens' text (`onGlass` of each level they use) holds 4.5:1 over the glass on every ground and backdrop.
 */
class FilesContrastTest {
    @Test
    fun file_screen_text_reaches_4_5_to_1_on_its_glass() {
        for (backdrop in Backdrop.entries) {
            val colors = AuroraColors(backdrop = backdrop)
            for (level in FILES_GLASS_LEVELS) {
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
}
