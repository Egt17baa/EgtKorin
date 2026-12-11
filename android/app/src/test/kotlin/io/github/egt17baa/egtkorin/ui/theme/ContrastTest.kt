// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.theme

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ContrastTest {
    private val backgrounds =
        listOf(Color(0xFF070B1A), Color(0xFFF6F7FB), Color(0xFF000000))

    @Test
    fun `white on the aurora base is far above 15 to 1`() {
        assertTrue(contrastRatio(Color.White, Color(0xFF070B1A)) > 15.0)
    }

    @Test
    fun `black on white is 21 to 1 and white on white is 1 to 1`() {
        assertEquals(21.0, contrastRatio(Color.Black, Color.White), 1e-9)
        assertEquals(1.0, contrastRatio(Color.White, Color.White), 1e-9)
    }

    @Test
    fun `a preferred colour that already passes is returned unchanged`() {
        val preferred = Color(0xFFE8EAF6)
        assertEquals(preferred, contentColorFor(Color(0xFF070B1A), preferred))
    }

    @Test
    fun `a failing preferred colour falls back to white or black`() {
        val dark = Color(0xFF070B1A)
        assertEquals(Color.White, contentColorFor(dark, Color(0xFF101830)))
        assertEquals(Color.Black, contentColorFor(Color(0xFFF6F7FB), Color(0xFFEEEEFF)))
    }

    @Test
    fun `every colour of a 4096 grid reaches 4_5 to 1 on every backdrop`() {
        val steps = (0 until 16).map { it * 17 }
        val grid = steps.flatMap { r -> steps.flatMap { g -> steps.map { b -> Color(r, g, b) } } }
        assertEquals(4096, grid.size)
        for (background in backgrounds) {
            for (preferred in grid) {
                val ratio = contrastRatio(contentColorFor(background, preferred), background)
                assertTrue("$preferred on $background gives $ratio", ratio >= 4.5)
            }
        }
    }

    @Test
    fun `the default seed gives readable primary text over the base colour of every backdrop`() {
        for (backdrop in Backdrop.entries) {
            val colors = AuroraColors(seed = Color(0xFF7C5CFF), backdrop = backdrop)
            assertTrue(contrastRatio(colors.onBase, colors.base) >= 4.5)
        }
    }
}
