// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import android.content.Context
import android.provider.Settings.Global
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.theme.AuroraColors
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import io.github.egt17baa.egtkorin.ui.theme.Backdrop
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/** What the shield's drawing says by itself. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h2000dp-mdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ShieldGlyphTest {
    @get:Rule
    val rule = createComposeRule()

    private var apps by mutableStateOf(PROTECTING)

    private fun state(shown: AppsModuleState) =
        HomeState(
            engine = EngineStatus.Ready("1"),
            listsInstalledAtUnix = NOW / 1000,
            listsLoadedAtUnix = NOW / 1000,
            listsIncomplete = emptySet(),
            nowMs = NOW,
            checking = false,
            filter = FilterState.Active(emptySet()),
            privateDnsBypass = StrictPrivateDns.NO,
            settings =
                Settings(
                    filterEnabled = true,
                    categories = FilterCategory.entries.toSet(),
                    appScanEnabled = shown.enabled,
                ),
            apps = shown,
        )

    /** Whether the tick and the exclamation are drawn: their pixels against a plain one of the same drawing. */
    private fun marks(shown: AppsModuleState): Pair<Boolean, Boolean> {
        apps = shown
        rule.waitForIdle()
        val node = rule.onNodeWithContentDescription("Estado de la protección", substring = true)
        val image = node.captureToImage().asAndroidBitmap()
        val left = (image.width - GLYPH_DP) / 2

        fun differs(
            x: Int,
            y: Int,
        ): Boolean {
            val plain = image.getColor(left + PLAIN_DP, PLAIN_DP)
            val here = image.getColor(left + x, y)
            return abs(here.luminance() - plain.luminance()) > MARK_LUMINANCE
        }
        return differs(44, 61) to differs(48, 40)
    }

    /** Neither the tick of a phone with nothing to look at nor the exclamation of a threat: as a partial shield. */
    @Test
    fun something_to_review_is_drawn_as_a_partial_protection() {
        val resolver = ApplicationProvider.getApplicationContext<Context>().contentResolver
        Global.putFloat(resolver, Global.ANIMATOR_DURATION_SCALE, 0f)
        rule.setContent { AuroraTheme(AuroraColors(backdrop = Backdrop.Light)) { ShieldCard(state(apps)) } }

        assertEquals("protected", true to false, marks(PROTECTING))
        assertEquals("threat", false to true, marks(PROTECTING.copy(knownMalware = 1)))
        assertEquals("partial", false to false, marks(AppsModuleState()))
        assertEquals("review", false to false, marks(PROTECTING.copy(toReview = true)))
    }

    private companion object {
        const val NOW = 1_800_000_000_000L
        const val GLYPH_DP = 96
        const val PLAIN_DP = 40
        const val MARK_LUMINANCE = 0.1f
    }
}
