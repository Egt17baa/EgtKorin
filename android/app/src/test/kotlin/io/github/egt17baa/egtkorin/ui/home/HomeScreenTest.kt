// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class HomeScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val all = FilterCategory.entries.toSet()

    private fun state(
        filter: FilterState = FilterState.Active(emptySet()),
        categories: Set<FilterCategory> = all,
        bypass: Boolean = false,
    ) = HomeState(
        engine = EngineStatus.Ready("0.1.0"),
        checking = false,
        filter = filter,
        privateDnsBypass = bypass,
        settings = Settings(filterEnabled = filter != FilterState.Off, categories = categories),
    )

    private fun show(
        state: HomeState,
        actions: HomeActions = HomeActions(),
        notice: HomeNotice = HomeNotice(),
    ) = rule.setContent { AuroraTheme { HomeScreen(state, actions = actions, notice = notice) } }

    @Test
    fun `shield_protected_only_when_dangerous_categories_on - Estas protegido`() {
        show(state())
        rule.onNodeWithText("Estás protegido").assertExists()
    }

    @Test
    fun `shield_warns_when_phishing_off - Proteccion parcial and what is off`() {
        show(state(FilterState.Active(setOf(FilterCategory.PHISHING)), categories = all - FilterCategory.PHISHING))
        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("Desactivado por ti: Phishing").assertExists()
        rule.onNodeWithText("Estás protegido").assertDoesNotExist()
    }

    @Test
    fun `lists not installed yet say so, not that the user switched them off`() {
        show(state(FilterState.Active(setOf(FilterCategory.PHISHING, FilterCategory.MALWARE))))
        rule.onNodeWithText("Aún no disponible (las listas se están preparando): Phishing, Malware").assertExists()
    }

    @Test
    fun `shield_shows_private_dns_warning`() {
        show(state(bypass = true))
        rule.onNodeWithText("El DNS privado está activado").assertExists()
        rule.onNodeWithText("Estás protegido").assertDoesNotExist()
    }

    @Test
    fun `fallback and error use the fixed texts`() {
        show(state(FilterState.Fallback))
        rule.onNodeWithText("La protección está detenida por un error; tienes internet sin filtrar").assertExists()
    }

    @Test
    fun `failed settings show an unknown status, never protected`() {
        show(state().copy(settingsFailed = true))
        rule.onNodeWithText("Estado de la protección desconocido").assertExists()
        rule.onNodeWithText("Estás protegido").assertDoesNotExist()
    }

    @Test
    fun `engine unavailable error explains it`() {
        show(state(FilterState.Error("engine unavailable")))
        rule.onNodeWithText("La protección se ha detenido por un error").assertExists()
        rule.onNodeWithText("El motor de protección no está disponible en este dispositivo").assertExists()
    }

    @Test
    fun `the protection switch reports the new value and is a 48 dp target`() {
        var toggled: Boolean? = null
        show(state(FilterState.Off), HomeActions(onToggle = { toggled = it }))
        rule
            .onNodeWithText("Protección")
            .assertIsOff()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(true, toggled)
    }

    @Test
    fun `module_card_toggles_category - the tile is the switch`() {
        var changed: Pair<FilterCategory, Boolean>? = null
        show(state(), HomeActions(onCategory = { c, on -> changed = c to on }))
        rule
            .onNode(hasContentDescription("Antiphishing: Activo"))
            .performScrollTo()
            .assertIsOn()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(FilterCategory.PHISHING to false, changed)
    }

    @Test
    fun `pause buttons while filtering, resume while paused`() {
        var paused: Long? = null
        show(state(), HomeActions(onPause = { paused = it }))
        rule.onNodeWithText("Pausar 15 min").performScrollTo().performClick()
        assertEquals(15L * 60 * 1000, paused)
    }

    @Test
    fun `vpn refusal and hidden alerts are explained`() {
        var opened = false
        show(
            state(FilterState.Off),
            HomeActions(onNotificationSettings = { opened = true }),
            HomeNotice(vpnDenied = true, alertsHidden = true),
        )
        rule.onNodeWithText("Sin el permiso de VPN la protección no puede activarse.").assertExists()
        rule.onNodeWithText("Permitir notificaciones").performScrollTo().performClick()
        assertEquals(true, opened)
    }

    @Test
    fun `lists_older_than_7_days_shows_warning`() {
        val now = 1_800_000_000_000L
        show(state().copy(nowMs = now, listsInstalledAtUnix = now / 1000 - 8 * 24 * 3600))
        rule.onNodeWithText("Las listas tienen más de 7 días", substring = true).performScrollTo().assertExists()
    }

    @Test
    fun `scan button is disabled and says it arrives soon`() {
        show(state())
        rule.onNodeWithText("Analizar ahora").performScrollTo().assertIsNotEnabled()
        rule.onNodeWithText("Disponible pronto").assertExists()
    }

    @Test
    fun `network tab opens the log and the exceptions, apps is coming soon`() {
        val opened = mutableListOf<Route>()
        show(state(), HomeActions(onOpen = { opened += it }))
        rule.onNodeWithText("Red").performClick()
        rule.onNodeWithText("Registro de bloqueos", substring = true).performClick()
        rule.onNodeWithText("Excepciones", substring = true).performClick()
        rule.onNodeWithText("Apps").performClick()
        rule.onNodeWithText("Próximamente").assertExists()
        assertEquals(listOf(Route.Log, Route.AllowList), opened)
    }

    @Test
    fun `shield card is announced with status, detail and engine version`() {
        show(state())
        rule
            .onNode(
                hasContentDescription(
                    "Estado de la protección: Estás protegido. El filtro DNS bloquea phishing y malware. Motor 0.1.0",
                ),
            ).assertExists()
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26])
class HomeScreenLegacyApiTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `renders on API 26 without blur and shows Partial protection in English`() {
        val state =
            HomeState(
                EngineStatus.Ready("0.1.0"),
                checking = false,
                filter = FilterState.Active(setOf(FilterCategory.MALWARE)),
                settings = Settings(filterEnabled = true, categories = setOf(FilterCategory.PHISHING)),
            )
        rule.setContent { AuroraTheme { HomeScreen(state) } }
        rule.onNodeWithText("Partial protection").assertExists()
        rule.onNodeWithText("You are protected").assertDoesNotExist()
    }
}
