// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.lists.UpdateFailure
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class SettingsScreenTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `settings_upstream_choice_persists - the radio rows report the choice`() {
        var chosen: Upstream? = null
        rule.setContent {
            AuroraTheme { SettingsScreen(SettingsState(), actions = SettingsActions(onUpstream = { chosen = it })) }
        }
        rule.onNodeWithText("Quad9").assertIsSelected()
        rule.onNodeWithText("Cloudflare").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(Upstream.CLOUDFLARE, chosen)
    }

    @Test
    fun `settings_update_now_enqueues_work - the button and its confirmation`() {
        var taps = 0
        rule.setContent {
            AuroraTheme {
                val actions = SettingsActions(onUpdateNow = { taps++ })
                SettingsScreen(SettingsState(updateRequested = true), actions = actions)
            }
        }
        rule
            .onNodeWithText("Actualizar ahora")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(1, taps)
        rule
            .onNodeWithText("Actualización pedida; se hará en cuanto haya conexión.")
            .performScrollTo()
            .assertExists()
    }

    @Test
    fun `clock skew asks to check the date and time, operator stand-in is shown`() {
        val state =
            SettingsState(
                upstream = Upstream.OPERATOR,
                operatorFallback = true,
                lastUpdate = 0L to UpdateResult.Failed(UpdateFailure.CLOCK_SKEW),
            )
        rule.setContent { AuroraTheme { SettingsScreen(state) } }
        rule.onNodeWithText("Tu operador no ofrece DNS utilizable; usando Quad9").assertExists()
        rule.onNodeWithText("Comprueba la fecha y hora del móvil", substring = true).performScrollTo().assertExists()
    }

    @Test
    fun `lists_older_than_7_days_shows_warning`() {
        val now = 1_800_000_000_000L
        val state = SettingsState(listsInstalledAtUnix = now / 1000 - 8 * 86_400, nowMs = now)
        rule.setContent { AuroraTheme { SettingsScreen(state) } }
        rule.onNodeWithText("Las listas tienen más de 7 días", substring = true).performScrollTo().assertExists()
    }

    @Test
    fun `settings_links_to_licenses - the entry is a 48 dp button that opens the licences`() {
        var opened = 0
        rule.setContent {
            AuroraTheme { SettingsScreen(SettingsState(), actions = SettingsActions(onLicenses = { opened++ })) }
        }
        // The entry is the LazyColumn's last item, below the fold: until the list scrolls to it, it is not composed
        // and has no node, so performScrollTo (which needs the node) cannot reach it. Scroll the list instead.
        val licences = hasText("Licencias", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(licences)
        rule
            .onNode(licences)
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(1, opened)
    }
}
