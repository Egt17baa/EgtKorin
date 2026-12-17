// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.log

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class LogScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val state =
        LogState(
            items =
                listOf(
                    LogItem(2, "ads.example", FilterCategory.ADS, null, 0, allowed = false),
                    LogItem(1, "ok.example", FilterCategory.ADS, "Browser", 0, allowed = true),
                ),
            loading = false,
        )

    @Test
    fun `log_allow_button_adds_exception - the button carries the domain`() {
        var allowed: String? = null
        rule.setContent { AuroraTheme { LogScreen(state, actions = LogActions(onAllow = { allowed = it })) } }

        rule
            .onNode(hasContentDescription("Permitir este dominio: ads.example"))
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals("ads.example", allowed)
        rule.onNodeWithText("Permitido").assertExists()
        rule.onNodeWithText("App desconocida", substring = true).assertExists()
    }

    @Test
    fun `category chips filter and the back button is reachable`() {
        var filter: FilterCategory? = FilterCategory.MALWARE
        var back = false
        rule.setContent {
            AuroraTheme { LogScreen(state, actions = LogActions(onFilter = { filter = it }, onBack = { back = true })) }
        }
        rule
            .onNodeWithText("Todo")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithText("‹ Atrás")
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals(null, filter)
        assertEquals(true, back)
    }

    @Test
    fun `empty log says so`() {
        rule.setContent { AuroraTheme { LogScreen(LogState(loading = false)) } }
        rule.onNodeWithText("No se ha bloqueado nada en los últimos 7 días.").assertExists()
    }

    @Test
    fun `clear_log_button - is reachable and asks to clear`() {
        var cleared = false
        rule.setContent { AuroraTheme { LogScreen(state, actions = LogActions(onClear = { cleared = true })) } }

        rule
            .onNodeWithText("Borrar registro")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        assertEquals(true, cleared)
    }

    @Test
    fun `an empty log has nothing to clear`() {
        rule.setContent { AuroraTheme { LogScreen(LogState(loading = false)) } }
        rule.onNodeWithText("Borrar registro").assertDoesNotExist()
    }

    /**
     * Engine review I5: a phishing or malware block has no «Permitir este dominio», and never reads «Permitido» even
     * when the domain is among the exceptions (they cover ads and trackers only); it says it cannot be allowed here.
     */
    @Test
    fun `a danger block cannot be allowed from the log`() {
        val danger =
            LogState(
                items =
                    listOf(
                        LogItem(2, "evil.example", FilterCategory.PHISHING, null, 0, allowed = false),
                        LogItem(1, "worse.example", FilterCategory.MALWARE, null, 0, allowed = true),
                    ),
                loading = false,
            )
        rule.setContent { AuroraTheme { LogScreen(danger) } }

        rule.onNode(hasContentDescription("Permitir este dominio", substring = true)).assertDoesNotExist()
        rule.onNodeWithText("Permitido").assertDoesNotExist()
        rule.onAllNodesWithText("No se puede permitir desde aquí", substring = true).assertCountEquals(2)
    }
}
