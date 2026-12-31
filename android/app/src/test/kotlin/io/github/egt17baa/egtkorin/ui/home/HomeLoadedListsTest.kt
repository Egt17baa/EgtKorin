// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Home while the engine goes on with older lists than the installed ones. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class HomeLoadedListsTest {
    @get:Rule
    val rule = createComposeRule()

    /** New lists are installed but the engine goes on with the old ones: the shield says it and the card dates them. */
    @Test
    fun `old lists still loaded in the engine are said with their date`() {
        val now = 1_800_000_000_000L
        val old = now / 1000 - 8 * 24 * 3600
        val home =
            HomeState(
                engine = EngineStatus.Ready("0.1.0"),
                checking = false,
                filter = FilterState.Active(emptySet()),
                settings = Settings(filterEnabled = true, appScanEnabled = true),
                apps = PROTECTING,
                listsInstalledAtUnix = now / 1000,
                listsLoadedAtUnix = old,
                listsIncomplete = emptySet(),
                nowMs = now,
            )
        rule.setContent { AuroraTheme { HomeScreen(home, actions = HomeActions(), notice = HomeNotice()) } }

        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("Las listas de amenazas tienen más de 7 días").assertExists()
        rule.onNodeWithText("Las listas tienen más de 7 días", substring = true).performScrollTo().assertExists()
        rule.onNodeWithText(Formats.date(old), substring = true).assertExists()
        rule.onNodeWithText(Formats.date(now / 1000), substring = true).assertDoesNotExist()
    }
}
