// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.lists.UpdateFailure
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.ListsAgeState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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
    fun `settings_update_now - the button, and what becomes of it`() {
        var taps = 0
        var state by mutableStateOf(SettingsState())
        rule.setContent { AuroraTheme { SettingsScreen(state, actions = SettingsActions(onUpdateNow = { taps++ })) } }
        rule
            .onNodeWithText("Actualizar ahora")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(1, taps)
        val waits = "No hay conexión. Las listas se actualizarán cuando la haya."
        val said = mapOf(UpdateRequest.RUNNING to "Actualizando las listas…", UpdateRequest.WAITING to waits)
        for (request in UpdateRequest.entries) {
            state = state.copy(updateRequest = request)
            rule.waitForIdle()
            val shown = said.values.filter { rule.onAllNodesWithText(it).fetchSemanticsNodes().isNotEmpty() }
            assertEquals("$request", listOfNotNull(said[request]), shown)
        }
        // The answer, read out when it comes.
        state = state.copy(updateRequest = UpdateRequest.NONE, lastUpdate = 1_800_000_000_000L to UpdateResult.UpToDate)
        rule
            .onNodeWithText("Última actualización", substring = true)
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
    }

    @Test
    fun `the two legal pages are two links, each of its own`() {
        val opened = mutableListOf<LegalPage>()
        rule.setContent {
            AuroraTheme { SettingsScreen(SettingsState(), actions = SettingsActions(onLegalPage = { opened += it })) }
        }
        for (label in listOf("Aviso legal", "Política de privacidad")) {
            val link = hasText(label, substring = true)
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(link)
            rule.onNode(link).performClick()
        }
        assertEquals(listOf(LegalPage.NOTICE, LegalPage.PRIVACY), opened)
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

    /**
     * General audit A-I7 (spec v1 §8.3, plan 4 design): the app says what the DNS filter does not cover (an app's own
     * encrypted DNS, a fixed resolver, DNS over TCP) and that turning it on replaces «DNS privado: Automático», next to
     * the choice of the outgoing DNS.
     */
    @Test
    fun `the filter's limits are stated where the outgoing DNS is chosen`() {
        rule.setContent { AuroraTheme { SettingsScreen(SettingsState()) } }

        // A LazyColumn item below the fold: scroll the list to it first.
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Lo que el filtro no cubre"))
        rule.onNodeWithText("Lo que el filtro no cubre").assertExists()
        rule.onNodeWithText("propio DNS cifrado", substring = true).assertExists()
        rule.onNodeWithText("servidor DNS fijo", substring = true).assertExists()
        rule.onNodeWithText("por TCP", substring = true).assertExists()
        rule.onNodeWithText("«DNS privado: Automático»", substring = true).assertExists()
        rule.onNodeWithText("los anuncios que llegan del mismo sitio", substring = true).assertExists()
        rule
            .onNodeWithText(
                "El filtro tampoco ve las conexiones que una app abre directamente a una dirección IP, sin " +
                    "preguntar por ningún nombre, así que no las bloquea.",
            ).assertExists()
        rule
            .onNodeWithText(
                "El filtro mira el nombre que pide cada app, no los alias (CNAME) que haya detrás. Si un nombre " +
                    "que no coincide con las listas lleva a otro que sí, no lo bloquea.",
            ).assertExists()
        val profile =
            rule.onNodeWithText(
                "EgtKorin solo cubre el usuario o perfil del móvil en el que está instalado. No filtra las " +
                    "conexiones ni analiza las apps y los archivos de los demás: por ejemplo, un perfil de trabajo, " +
                    "un espacio privado u otro usuario.",
            )
        profile.assertExists()
        // The last of the card.
        val above = rule.onNodeWithText("«DNS privado: Automático»", substring = true)
        assertTrue(profile.getUnclippedBoundsInRoot().top >= above.getUnclippedBoundsInRoot().bottom)
    }

    /** A-I7: the limits are in English and Spanish (Gradle runs unit tests in the module directory, android/app). */
    @Test
    fun `the filter's limits exist in both languages`() {
        val names =
            listOf(
                "filter_limits_title",
                "filter_limits",
                "filter_limits_direct_ip",
                "filter_limits_cname",
                "filter_limits_same_site",
                "filter_limits_private_dns",
                "limits_profile",
            )
        for (dir in listOf("values", "values-es")) {
            val xml = java.io.File("src/main/res/$dir/strings.xml").readText()
            for (name in names) {
                assertTrue("$dir lacks $name", xml.contains("<string name=\"$name\">"))
            }
        }
    }

    /** The person reads first that there are lists, and not that there are none. */
    @Test
    fun `an update that finds nothing newer says first that the lists are installed`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        for (age in ListsAgeState.entries - ListsAgeState.CURRENT) {
            val said = context.getString(updateResultText(UpdateResult.UpToDate, age))
            assertTrue(said, said.startsWith("Las listas están instaladas"))
            assertTrue(said, "no hay otras más nuevas publicadas" in said.lowercase())
            // It says nothing of the filter, which may be off or out of the way.
            assertFalse(said, "funcionan" in said)
        }
    }

    @Test
    fun `lists_older_than_7_days_shows_warning`() {
        val now = 1_800_000_000_000L
        val state = SettingsState(listsInstalledAtUnix = now / 1000 - 8 * 86_400, nowMs = now)
        rule.setContent { AuroraTheme { SettingsScreen(state) } }
        rule.onNodeWithText("Las listas instaladas tienen más de 7 días.").performScrollTo().assertExists()
        // It is said here, next to the button: nobody is sent to the settings from the settings.
        rule.onNodeWithText("en Ajustes", substring = true).assertDoesNotExist()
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
