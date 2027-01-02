// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.widget.FrameLayout
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.RootSignal
import io.github.egt17baa.egtkorin.apps.ScanProgress
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.filter.BootEntry
import io.github.egt17baa.egtkorin.filter.BootRecord
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.DefaultNetwork
import io.github.egt17baa.egtkorin.filter.EngineConfig
import io.github.egt17baa.egtkorin.filter.FilterInputs
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.PrivateDnsMonitor
import io.github.egt17baa.egtkorin.filter.PrivateDnsServer
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.LIST_AT
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.apps.ScanAction
import io.github.egt17baa.egtkorin.ui.apps.ScanPanelActions
import io.github.egt17baa.egtkorin.ui.apps.SpyStamp
import io.github.egt17baa.egtkorin.ui.assertReadNext
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.files.FILES_PROTECTING
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.textsInOrder
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
@Suppress("LargeClass") // One test per card of the home, over the same states.
class HomeScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val all = FilterCategory.entries.toSet()

    private fun state(
        filter: FilterState = FilterState.Active(emptySet()),
        categories: Set<FilterCategory> = all,
        bypass: StrictPrivateDns = StrictPrivateDns.NO,
        apps: AppsModuleState = PROTECTING,
    ) = HomeState(
        engine = EngineStatus.Ready("0.1.0"),
        checking = false,
        filter = filter,
        privateDnsBypass = bypass,
        settings =
            Settings(filterEnabled = filter != FilterState.Off, categories = categories, appScanEnabled = apps.enabled),
        apps = apps,
        listsInstalledAtUnix = 1_700_000_000,
        listsLoadedAtUnix = 1_700_000_000,
        listsIncomplete = emptySet(),
        nowMs = 1_700_000_000_000,
    )

    /** The apps, the files and the dangerous lists may lack the same thing: said once, in the shield. */
    @Test
    fun `a list that came out incomplete is said once and never as protection`() {
        val cases =
            mapOf(
                ListWhole.INCOMPLETE to R.string.hash_list_incomplete,
                ListWhole.NOT_KNOWN to R.string.hash_list_not_known,
            )
        var shown by mutableStateOf(state())
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        rule.onNodeWithText("Protección activa").assertExists()
        for ((whole, text) in cases) {
            val files = FILES_PROTECTING.copy(hashListWhole = whole)
            shown = state(apps = PROTECTING.copy(hashListWhole = whole)).copy(files = files)
            rule.onNodeWithText("Protección parcial").assertExists()
            rule.onNodeWithText("Protección activa").assertDoesNotExist()
            val said = ApplicationProvider.getApplicationContext<Context>().getString(text)
            assertEquals(1, rule.onAllNodesWithText(said).fetchSemanticsNodes().size)
        }
    }

    /** What is said of the lists of phishing and malware is a reason of the partial shield: it stands on no other. */
    @Test
    fun `the sentences on incomplete lists only stand under partial protection`() {
        val sentences =
            listOf(R.string.shield_lists_incomplete, R.string.shield_lists_not_known)
                .map { context.getText(it).toString().substringBefore("%") }
        val both = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE)
        val shields =
            listOf(
                state(),
                state(FilterState.Active(emptySet(), noList = both)),
                state(apps = PROTECTING.copy(knownMalware = 1)),
                state(FilterState.Off),
                state(FilterState.Starting),
                state(FilterState.Paused(Settings.PAUSED_UNTIL_REENABLED)),
                state(bypass = StrictPrivateDns.YES),
                state(bypass = StrictPrivateDns.UNKNOWN),
            )
        val marks = listOf(null, setOf("phishing", "malware"), setOf("phishing"), setOf("ads", "hashes"), emptySet())
        var shown by mutableStateOf(state())
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        val titles = mutableMapOf<String, Int>()
        for (home in shields) {
            for (mark in marks) {
                shown = home.copy(listsIncomplete = mark)
                rule.waitForIdle()
                val texts = rule.textsInOrder()
                val said = sentences.count { sentence -> texts.any { sentence in it } }
                val title = str(shieldTitle(shown.shield))
                rule.onNodeWithText(title).assertExists()
                if (title != "Protección parcial") assertEquals("$title/$mark", 0, said)
                titles.merge(title, said, Int::plus)
            }
        }
        assertEquals("said under it", 3, titles["Protección parcial"])
        assertTrue("$titles", "Protección activa" in titles)
    }

    private fun showApps(
        apps: AppsModuleState,
        actions: HomeActions = HomeActions(),
        busy: Boolean = false,
        failed: ScanAction? = null,
    ) {
        show(state(apps = apps).copy(appScanBusy = busy, appScanFailed = failed), actions)
        rule.onNodeWithText("Apps").performClick()
    }

    private fun show(
        state: HomeState,
        actions: HomeActions = HomeActions(),
        notice: HomeNotice = HomeNotice(),
    ) = rule.setContent { AuroraTheme { HomeScreen(state, actions = actions, notice = notice) } }

    /** From the phone's setting to the screen: one that Android refuses to give never ends in «Protección activa». */
    @Test
    fun `a private DNS setting that cannot be read is never shown as protection`() {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        shadowOf(connectivity).setLinkProperties(connectivity.activeNetwork, LinkProperties())

        fun home(mode: () -> String?): HomeState {
            val server = PrivateDnsServer(connectivity, mode)
            val monitor = PrivateDnsMonitor(connectivity, server = server)
            monitor.start()
            val bypass = monitor.network.value.privateDnsStrict
            monitor.stop()
            return state(bypass = bypass).copy(privateDnsServerSet = server.isSet())
        }
        var shown by mutableStateOf(home { "off" })
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        rule.onNodeWithText("Protección activa").assertExists()
        shown = home { throw SecurityException("refused") }
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
        rule.onNodeWithText(str(shieldTitle(Shield.Unknown))).assertExists()
    }

    @Test
    fun `shield_protected_only_when_dangerous_categories_on - Estas protegido`() {
        show(state())
        rule.onNodeWithText("Protección activa").assertExists()
    }

    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun str(
        id: Int,
        vararg args: Any,
    ): String = context.getString(id, *args)

    /** The filter's state for a generation with [kinds], as the runner publishes it (EngineConfig, FP-7). */
    private fun filterFor(
        kinds: Set<String>?,
        named: Set<String>? = kinds,
        withheld: Set<String> = emptySet(),
    ): FilterState.Active {
        val lists =
            kinds?.let { k ->
                ActiveLists(1, k.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }, named, withheld)
            }
        val inputs = FilterInputs(Settings(categories = all), emptyList(), lists, DefaultNetwork(), emptyList())
        return FilterState.Active(EngineConfig.missing(inputs), EngineConfig.noList(inputs))
    }

    private val withoutMalware = setOf("ads", "trackers", "phishing", "hashes")

    /** The line, formatted from the resources (the test never repeats the literal). */
    private fun noListLine(): String = str(R.string.shield_detail_no_list, str(R.string.module_malware_sites))

    /**
     * FP-7 (Q4 «Decirlo y seguir»): the installed manifest does not name `malware`, the filter is on, the lists are
     * current. Home says «Protección activa» and the line «Sin lista disponible: Webs de malware»; the malware sites
     * card says «Sin lista disponible», never «Activo».
     */
    @Test
    fun category_without_a_list_is_not_shown_as_protecting() {
        show(state(filterFor(withoutMalware)))
        rule.onNodeWithText(str(R.string.shield_protected)).assertExists()
        rule.onNodeWithText(noListLine()).assertExists()
        val malwareCard = str(R.string.module_malware_sites)
        val noList = str(R.string.module_description, malwareCard, str(R.string.module_status_no_list))
        rule.onNode(hasContentDescription(noList)).assertExists()
        val active = str(R.string.module_description, malwareCard, str(R.string.module_status_active))
        rule.onNode(hasContentDescription(active)).assertDoesNotExist()
    }

    /** FP-7: with every list and the app scanner complete, «Protección activa» never comes without the line. */
    @Test
    fun protected_with_absent_malware_always_carries_the_line() {
        show(state(filterFor(withoutMalware)))
        rule.onNodeWithText(str(R.string.shield_detail_protected)).assertExists()
        rule.onAllNodesWithText(noListLine()).assertCountEquals(1)
    }

    /**
     * FP-7 fix round 1, m-1 (L.2: the line on Home «siempre que falte»): with a threat found and the filter on, the
     * detail still carries «Sin lista disponible: Webs de malware» and the phishing list's scope (C1).
     */
    @Test
    fun threat_with_the_filter_on_carries_the_line_and_the_phishing_scope() {
        show(state(filterFor(withoutMalware), apps = PROTECTING.copy(knownMalware = 2)))
        rule.onNodeWithText(str(R.string.apps_shield_threat_detail, 2)).assertExists()
        rule.onAllNodesWithText(noListLine()).assertCountEquals(1)
        val scope =
            "La lista de phishing se centra sobre todo en estafas dirigidas a usuarios de Polonia, así que reconoce " +
                "menos de las que circulan en otros países."
        rule.onNodeWithText(scope).assertExists()
        rule.onNodeWithText(str(R.string.shield_protected)).assertDoesNotExist()
    }

    /** m-1: with the filter off, a threat says nothing about the lists the filter would load. */
    @Test
    fun threat_with_the_filter_off_has_no_filter_lines() {
        show(state(FilterState.Off, apps = PROTECTING.copy(knownMalware = 2)))
        rule.onNodeWithText(str(R.string.apps_shield_threat_detail, 2)).assertExists()
        rule.onNodeWithText(noListLine()).assertDoesNotExist()
        rule.onNodeWithText(str(R.string.lists_phishing_scope)).assertDoesNotExist()
    }

    private fun assertPartialWithoutTheLine(filter: FilterState.Active) {
        show(state(filter))
        rule.onNodeWithText(str(R.string.shield_partial)).assertExists()
        rule.onNodeWithText(noListLine()).assertDoesNotExist()
        rule.onNodeWithText(str(R.string.shield_protected)).assertDoesNotExist()
    }

    /** FP-7: a named list the engine refused uses the fault texts, never the line. */
    @Test
    fun kind_named_but_unreadable_is_a_fault_not_scope() {
        assertPartialWithoutTheLine(filterFor(withoutMalware, named = withoutMalware + "malware"))
    }

    /** FP-7: a kind the channel withheld (here with the copy the phone kept) uses the fault texts, never the line. */
    @Test
    fun withheld_kind_is_a_fault_not_scope() {
        assertPartialWithoutTheLine(filterFor(withoutMalware + "malware", withoutMalware, setOf("malware")))
    }

    /** FP-7: with no generation installed, «se están preparando» as before, never the line. */
    @Test
    fun no_lists_yet_still_says_preparing() {
        show(state(filterFor(null)))
        val names = listOf(R.string.category_phishing, R.string.category_malware).joinToString(", ") { str(it) }
        rule.onNodeWithText(str(R.string.shield_detail_not_ready, names)).assertExists()
        rule.onNodeWithText(noListLine()).assertDoesNotExist()
    }

    /** The shield's detail shows the phishing list's scope, on a protected and on a partial shield. */
    @Test
    fun shield_detail_shows_phishing_scope() {
        show(state(FilterState.Active(setOf(FilterCategory.PHISHING)), categories = all - FilterCategory.PHISHING))
        rule.onNodeWithText(str(R.string.lists_phishing_scope)).assertExists()
    }

    @Test
    fun shield_detail_shows_phishing_scope_when_protected() {
        show(state())
        rule.onNodeWithText(str(R.string.lists_phishing_scope)).assertExists()
    }

    @Test
    fun `shield_warns_when_phishing_off - Proteccion parcial and what is off`() {
        show(state(FilterState.Active(setOf(FilterCategory.PHISHING)), categories = all - FilterCategory.PHISHING))
        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("Desactivado por ti: Phishing").assertExists()
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
    }

    @Test
    fun `lists not installed yet say so, not that the user switched them off`() {
        show(state(FilterState.Active(setOf(FilterCategory.PHISHING, FilterCategory.MALWARE))))
        rule.onNodeWithText("Aún no disponible (las listas se están preparando): Phishing, Malware").assertExists()
    }

    /** Review S-m7: a filter card on old lists says so, not «Aún no disponible». */
    @Test
    fun `filter cards on old lists say the lists are not up to date`() {
        show(state().copy(listsInstalledAtUnix = 1_700_000_000 - 8 * 86_400))
        rule.onAllNodesWithText("Listas no al día", useUnmergedTree = true).assertCountEquals(2)
        rule.onAllNodesWithText("Aún no disponible", useUnmergedTree = true).assertCountEquals(0)
    }

    /**
     * Review N-1: the Antivirus and Files tiles on old lists say «Listas no al día» too, after
     * their own line, on screen and in their TalkBack text. No new text.
     */
    @Test
    fun `the antivirus and files tiles on old lists say the lists are not up to date`() {
        val today = state().let { it.copy(files = FILES_PROTECTING, settings = it.settings.copy(filesEnabled = true)) }
        var home by mutableStateOf(today.copy(listsInstalledAtUnix = 1_700_000_000 - 8 * 86_400))
        rule.setContent { AuroraTheme { HomeScreen(home, actions = HomeActions(), notice = HomeNotice()) } }
        val notCurrent = "Listas no al día"
        rule.onAllNodesWithText(notCurrent, substring = true, useUnmergedTree = true).assertCountEquals(4)
        for (name in listOf("Antivirus", "Archivos")) {
            val tile = hasContentDescription("$name: ", substring = true)
            rule.onNode(tile.and(hasContentDescription(notCurrent, substring = true))).assertExists()
        }
        // Control: with lists of today no tile says it.
        home = today
        rule.waitForIdle()
        rule.onAllNodesWithText(notCurrent, substring = true, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test
    fun `shield_shows_private_dns_warning`() {
        show(state(bypass = StrictPrivateDns.YES))
        rule.onNodeWithText("El DNS privado está activado").assertExists()
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
        rule.onNodeWithText("Algunas apps pueden quedarse sin conexión", substring = true).assertExists()
        rule.onNodeWithText("Abrir los ajustes de red").assertExists()
    }

    /** Before turning it on, and with any other thing the shield says: what it does, and the way to change it. */
    @Test
    fun `a private DNS server set on the phone is said whatever the shield says`() {
        var opened = 0
        val warning = "algunas apps pueden quedarse sin conexión"
        val threat = state(apps = PROTECTING.copy(knownMalware = 1)).copy(privateDnsServerSet = true)
        var home by mutableStateOf(threat)
        val actions = HomeActions(onNetworkSettings = { opened++ })
        rule.setContent { AuroraTheme { HomeScreen(home, actions = actions, notice = HomeNotice()) } }
        val states = listOf(FilterState.Off, FilterState.Starting, FilterState.Paused(42), FilterState.Fallback)
        for (shown in listOf(threat) + states.map { state(it).copy(privateDnsServerSet = true) }) {
            home = shown
            rule.waitForIdle()
            rule.onNodeWithText(warning, substring = true).assertExists()
            rule.onNodeWithText("Abrir los ajustes de red").performScrollTo().performClick()
        }
        assertEquals(1 + states.size, opened)
        home = state(FilterState.Off)
        rule.waitForIdle()
        rule.onNodeWithText(warning, substring = true).assertDoesNotExist()
        rule.onNodeWithText("Abrir los ajustes de red").assertDoesNotExist()
    }

    @Test
    fun `fallback and error use the fixed texts`() {
        show(state(FilterState.Fallback))
        rule.onNodeWithText("La protección está detenida por un error; tienes internet sin filtrar").assertExists()
    }

    @Test
    fun `an unreadable filter state shows an unknown status, never protected`() {
        show(state().copy(filterFailed = true))
        rule.onNodeWithText("Estado de la protección desconocido").assertExists()
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
    }

    // Spec 5b §6 M11: settings that cannot be read do not hide the filter state, which is known.
    @Test
    fun `unreadable settings show the filter state with a note`() {
        show(state(FilterState.Fallback).copy(settingsFailed = true))
        rule.onNodeWithText("La protección está detenida por un error; tienes internet sin filtrar").assertExists()
        rule.onNodeWithText("No se pudieron leer o guardar los ajustes.").assertExists()
        rule.onNodeWithText("Estado de la protección desconocido").assertDoesNotExist()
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
        val accepted = state(FilterState.Off).run { copy(settings = settings.copy(filterNoticeAccepted = true)) }
        show(accepted, HomeActions(onToggle = { toggled = it }))
        rule
            .onNodeWithText("Protección")
            .assertIsOff()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(true, toggled)
    }

    /** Which DNS the notice names, and whether it was accepted, is in the settings. */
    @Test
    fun `the protection switch waits for the settings`() {
        val home = state(FilterState.Off)
        var shown by mutableStateOf(home.copy(settingsRead = false))
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        rule.onNodeWithText("Protección").assertIsNotEnabled()
        for (read in listOf(home, home.copy(settingsRead = false, settingsFailed = true))) {
            shown = read
            rule.onNodeWithText("Protección").assertIsEnabled()
            shown = home.copy(settingsRead = false)
            rule.onNodeWithText("Protección").assertIsNotEnabled()
        }
    }

    @Test
    fun `module_card_toggles_category - the tile is the switch`() {
        var changed: Pair<FilterCategory?, Boolean>? = null
        show(state(), HomeActions(onModule = { k, on -> changed = k.category to on }))
        rule
            .onNode(hasContentDescription("Antiphishing: Activo"))
            .performScrollTo()
            .assertIsOn()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(FilterCategory.PHISHING to false, changed)
    }

    /** Counsel's words, under the modules: what blocking ads and trackers may break, and where to allow it. */
    @Test
    fun `what blocking ads and trackers may break is said under the modules`() {
        show(state())
        rule
            .onNodeWithText(
                "Bloquear anuncios y rastreadores puede hacer que alguna app o web no funcione bien. Si te pasa, " +
                    "mira en «Registro de bloqueos» qué se ha bloqueado como anuncio o rastreador y pulsa «Permitir " +
                    "este dominio».",
            ).performScrollTo()
            .assertExists()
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
        // A-I1: the shield is partial and says why.
        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("Las listas de amenazas tienen más de 7 días").assertExists()
    }

    @Test
    fun home_scan_button_enabled_when_module_on() {
        var scans = 0
        show(state(), HomeActions(scan = ScanPanelActions(onScanNow = { scans++ })))
        rule
            .onNodeWithText("Analizar ahora")
            .performScrollTo()
            .assertIsEnabled()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(1, scans)
    }

    @Test
    fun `scan button is disabled with the module off and says why`() {
        show(state(apps = AppsModuleState()))
        rule.onNodeWithText("Analizar ahora").performScrollTo().assertIsNotEnabled()
        rule.onNodeWithText("Activa el antivirus de apps para analizar").assertExists()
    }

    @Test
    fun `network tab opens the log and the exceptions, apps shows the app antivirus`() {
        val opened = mutableListOf<Route>()
        show(state(), HomeActions(onOpen = { opened += it }))
        rule.onNodeWithText("Red").performClick()
        rule.onNodeWithText("Registro de bloqueos", substring = true).performClick()
        rule.onNodeWithText("Excepciones", substring = true).performClick()
        rule.onNodeWithText("Apps").performClick()
        rule.onNodeWithText("Antivirus de apps").assertExists()
        rule.onNodeWithText("Lista de apps", substring = true).performScrollTo().performClick()
        rule.onNodeWithText("Ajustes del antivirus de apps", substring = true).performScrollTo().performClick()
        assertEquals(listOf(Route.Log, Route.AllowList, Route.Apps, Route.AppScanSettings), opened)
    }

    @Test
    fun running_offers_pause_only() {
        val running = PROTECTING.copy(fullRunning = true, progress = ScanProgress(true, 3, 10, "com.example.x"))
        showApps(running)
        rule.onNodeWithText("Analizando 3 de 10").assertExists()
        rule.onNodeWithText("Pausar").assertExists()
        rule.onNodeWithText("Analizar ahora").assertDoesNotExist()
        rule.onNodeWithText("Reanudar").assertDoesNotExist()
        rule.onNodeWithText("com.example.x", substring = true).assertDoesNotExist()
    }

    @Test
    fun paused_offers_resume_only() {
        showApps(PROTECTING.copy(initialDone = false, paused = true, fullRunning = true))
        rule.onNodeWithText("En pausa").assertExists()
        rule.onNodeWithText("Reanudar").assertExists()
        rule.onNodeWithText("Pausar").assertDoesNotExist()
        rule.onNodeWithText("Analizar ahora").assertDoesNotExist()
    }

    @Test
    fun pending_says_so_and_offers_scan_now() {
        showApps(PROTECTING.copy(initialDone = false))
        rule.onNodeWithText("Pendiente: el primer análisis continuará solo").assertExists()
        rule.onNodeWithText("Analizar ahora").assertIsEnabled()
        rule.onNodeWithText("Pausar").assertDoesNotExist()
    }

    @Test
    fun pause_and_resume_buttons() {
        val calls = mutableListOf<String>()
        val actions =
            HomeActions(scan = ScanPanelActions(onScanNow = { calls += "resume" }, onPause = { calls += "pause" }))
        showApps(PROTECTING.copy(fullRunning = true), actions)
        rule.onNodeWithText("Pausar").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("pause"), calls)
    }

    @Test
    fun `resume is the scan call`() {
        val calls = mutableListOf<String>()
        val actions =
            HomeActions(scan = ScanPanelActions(onScanNow = { calls += "resume" }, onPause = { calls += "pause" }))
        showApps(PROTECTING.copy(initialDone = false, paused = true), actions)
        rule.onNodeWithText("Reanudar").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("resume"), calls)
    }

    @Test
    fun `a busy control disables its button`() {
        showApps(PROTECTING.copy(fullRunning = true), busy = true)
        rule.onNodeWithText("Pausar").assertIsNotEnabled()
    }

    @Test
    fun `a busy control disables its button - in every phase that has one`() {
        val phases =
            listOf(
                PROTECTING to "Analizar ahora",
                PROTECTING.copy(initialDone = false) to "Analizar ahora",
                PROTECTING.copy(paused = true) to "Reanudar",
                PROTECTING.copy(unreadable = true) to "Analizar ahora",
            )
        var apps by mutableStateOf(phases.first().first)
        rule.setContent {
            AuroraTheme { HomeScreen(state(apps = apps).copy(appScanBusy = true), actions = HomeActions()) }
        }
        rule.onNodeWithText("Apps").performClick()
        for ((phase, label) in phases) {
            apps = phase
            rule.waitForIdle()
            rule.onNodeWithText(label).performScrollTo().assertIsNotEnabled()
        }
    }

    @Test
    fun `a failed control is shown until dismissed`() {
        var dismissed = false
        val actions = HomeActions(scan = ScanPanelActions(onDismiss = { dismissed = true }))
        showApps(PROTECTING, actions, failed = ScanAction.START)
        rule.onNodeWithText("No se pudo iniciar el análisis. Inténtalo de nuevo.").assertExists()
        rule.onNodeWithText("Cerrar").performScrollTo().performClick()
        assertEquals(true, dismissed)
    }

    @Test
    fun `apps_tab_shows_tracker_step_stopped - the notice`() {
        showApps(PROTECTING.copy(trackerStepStopped = true))
        rule.onNodeWithText(TRACKER_STEP_STOPPED).performScrollTo().assertExists()
    }

    @Test
    fun `apps_tab_tracker_step_stopped_gone_after_a_healthy_pass - no notice`() {
        showApps(PROTECTING)
        rule.onNodeWithText(TRACKER_STEP_STOPPED).assertDoesNotExist()
    }

    // Task 13 m1: with the module off no pass runs it again, so the notice would promise what will not happen.
    @Test
    fun tracker_notice_hidden_with_the_module_off() {
        showApps(AppsModuleState(enabled = false, initialDone = true, trackerStepStopped = true))
        rule.onNodeWithText(TRACKER_STEP_STOPPED).assertDoesNotExist()
    }

    // Task 13 m2: a cursor that cannot be read now claims nothing, not even an old stop.
    @Test
    fun tracker_notice_hidden_while_the_cursor_is_unreadable() {
        showApps(PROTECTING.copy(trackerStepStopped = true, unreadable = true))
        rule.onNodeWithText(TRACKER_STEP_STOPPED).assertDoesNotExist()
    }

    @Test
    fun threat_shield_keeps_the_protection_switch() {
        val opened = mutableListOf<Route>()
        var toggled: Boolean? = null
        val actions = HomeActions(onToggle = { toggled = it }, onOpen = { opened += it })
        show(state(apps = PROTECTING.copy(knownMalware = 2)), actions)
        rule.onNodeWithText("Atención: hay apps que coinciden con la lista de malware conocido").assertExists()
        rule
            .onNodeWithText("Apps que coinciden con la lista de malware conocido: 2. Ábrelas para ver los detalles.")
            .assertExists()
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
        rule.onNodeWithText("Ver las apps").assertHeightIsAtLeast(48.dp).performClick()
        rule
            .onNodeWithText("Protección")
            .performScrollTo()
            .assertIsOn()
            .performClick()
        rule.onNodeWithText("Pausar 15 min").performScrollTo().assertExists()
        assertEquals(listOf(Route.Apps), opened)
        assertEquals(false, toggled)
    }

    @Test
    fun `partial protection names the app scanner gap`() {
        show(state(apps = PROTECTING.copy(initialDone = false, paused = true)))
        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("El primer análisis de apps está en pausa").assertExists()
    }

    @Test
    fun notifications_missing_shows_hint() {
        var opened = 0
        val actions = HomeActions(onNotificationSettings = { opened++ })
        // canPost() is false for a refused permission and for a switched-off «Avisos de apps» channel alike.
        showApps(PROTECTING.copy(notificationsAllowed = false), actions)
        rule.onNodeWithText(NOTIFICATIONS_HINT).performScrollTo().assertExists()
        rule
            .onNodeWithText("Permitir notificaciones")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(1, opened)
    }

    /** Rereview n1: an alert state not read yet, or whose read failed, is never taken as «allowed»: the hint shows. */
    @Test
    fun `unread notification state shows the hint`() {
        showApps(PROTECTING.copy(notificationsAllowed = null))
        rule.onNodeWithText(NOTIFICATIONS_HINT).performScrollTo().assertExists()
    }

    @Test
    fun `no notification hint when alerts can be shown`() {
        showApps(PROTECTING)
        rule.onNodeWithText(NOTIFICATIONS_HINT).assertDoesNotExist()
    }

    @Test
    fun `no notification hint with the module off`() {
        showApps(AppsModuleState(notificationsAllowed = false))
        rule.onNodeWithText(NOTIFICATIONS_HINT).assertDoesNotExist()
    }

    @Test
    fun root_banner_only_with_signals() {
        showApps(PROTECTING.copy(root = setOf(RootSignal.TEST_KEYS, RootSignal.SU_BINARY)))
        rule
            .onNodeWithText(
                "Tu móvil parece estar rooteado (hay un archivo su, el sistema está firmado con claves de prueba)",
            ).performScrollTo()
            .assertExists()
    }

    @Test
    fun `no root banner without signals`() {
        showApps(PROTECTING)
        rule.onNodeWithText("rooteado", substring = true).assertDoesNotExist()
    }

    @Test
    fun `the apps tab counts what the scanner found`() {
        showApps(PROTECTING.copy(scanned = 40, knownMalware = 1, high = 2, failed = 3))
        rule.onNodeWithText("Apps analizadas: 40").assertExists()
        rule.onNodeWithText("Coincidencias con malware conocido: 1").assertExists()
        rule.onNodeWithText("Riesgo alto: 2").assertExists()
        rule.onNodeWithText("No se pudieron analizar: 3").assertExists()
    }

    /** Zero is said only of apps that were all compared, and never of what they declare. */
    @Test
    fun declared_apps_are_counted_and_the_count_is_not_shown_at_zero() {
        val listed = "Apps que coinciden con una lista pública de apps espía"
        val declared = "Apps que se declaran de supervisión"
        val notCompared = "Apps no comparadas con la lista de apps espía"
        val compared = PROTECTING.copy(spyStamps = setOf(SpyStamp(false, LIST_AT)), spyList = StalkerwareList(LIST_AT))
        var apps by mutableStateOf(compared)
        rule.setContent { AuroraTheme { HomeScreen(state(apps = apps)) } }
        rule.onNodeWithText("Apps").performClick()

        fun said(text: String): Int {
            rule.waitForIdle()
            return rule.textsInOrder().count { text in it }
        }
        assertEquals(listOf(1, 0, 0), listOf("$listed: 0", declared, notCompared).map(::said))
        apps = compared.copy(listed = 2, declared = 1)
        assertEquals(listOf(1, 1, 0), listOf("$listed: 2", "$declared: 1", notCompared).map(::said))
        apps = compared.copy(spyList = StalkerwareList())
        assertEquals("not zero: not compared", listOf(0, 1), listOf(listed, notCompared).map(::said))
        apps = compared.copy(spyList = StalkerwareList(), listed = 1)
        assertEquals(listOf(1, 1), listOf("$listed: 1", notCompared).map(::said))
        for (first in FIRST_SCANS) {
            val some = compared.copy(initialDone = false, paused = first.paused, fullRunning = first.fullRunning)
            apps = some
            assertEquals("$first: most not looked at", 0, said(listed))
            apps = some.copy(listed = 1)
            assertEquals("$first", 1, said("$listed: 1"))
        }
        apps = compared.copy(spyList = null)
        assertEquals("not read yet", listOf(0, 0), listOf(listed, notCompared).map(::said))
        apps = compared.copy(spyList = StalkerwareList(LIST_AT, whole = ListWhole.INCOMPLETE))
        assertEquals(1, said("La lista instalada de apps espía salió incompleta"))
    }

    /** A zero reads as «nothing there»: only once every app was looked at, and malware with the whole list of now. */
    @Test
    fun a_zero_is_said_only_of_apps_that_were_all_looked_at() {
        val malware = "Coincidencias con malware conocido"
        val high = "Riesgo alto"
        val failed = "No se pudieron analizar"
        val week = 8L * 24 * 3600
        val done = PROTECTING.copy(rowListTimes = setOf(LIST_AT))
        val now = LIST_AT * 1000
        var shown by mutableStateOf(state(apps = done).copy(nowMs = now))
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        rule.onNodeWithText("Apps").performClick()

        fun show(apps: AppsModuleState): List<String> {
            shown = state(apps = apps).copy(nowMs = now)
            rule.waitForIdle()
            return rule.textsInOrder()
        }

        fun List<String>.said(text: String) = count { it == text }
        val zeros = show(done)
        for (count in listOf(malware, high, failed)) assertEquals(1, zeros.said("$count: 0"))

        val first = FIRST_SCANS.map { it.copy(rowListTimes = setOf(LIST_AT)) }
        val notCompared =
            listOf(
                done.copy(rowListTimes = emptySet()),
                done.copy(hashListAt = null),
                done.copy(rowListTimes = setOf(LIST_AT, LIST_AT - 1)),
                done.copy(hashListWhole = ListWhole.INCOMPLETE),
                done.copy(hashListWhole = ListWhole.NOT_KNOWN),
                done.copy(hashListAt = LIST_AT - week, rowListTimes = setOf(LIST_AT - week)),
                done.copy(hashListAt = LIST_AT + week, rowListTimes = setOf(LIST_AT + week)),
            )
        for (apps in first + notCompared) {
            assertEquals("$apps", 0, show(apps).said("$malware: 0"))
            assertEquals("$apps", 1, show(apps.copy(knownMalware = 1)).said("$malware: 1"))
        }
        for (apps in first) {
            val none = show(apps)
            val one = show(apps.copy(high = 1, failed = 1))
            for (count in listOf(high, failed)) {
                assertEquals("$apps", listOf(0, 1), listOf(none.said("$count: 0"), one.said("$count: 1")))
            }
        }
        val some = show(done.copy(failed = 3))
        assertEquals("said beside it", listOf(1, 1), listOf(some.said("$malware: 0"), some.said("$failed: 3")))
    }

    @Test
    fun `an unreadable state claims no count and still offers scan now`() {
        showApps(PROTECTING.copy(scanned = 40, knownMalware = 1, unreadable = true))
        rule.onNodeWithText("No se pudo leer el estado del antivirus de apps; se vuelve a intentar.").assertExists()
        rule.onNodeWithText("Apps analizadas: 40").assertDoesNotExist()
        rule.onNodeWithText("Coincidencias con malware conocido: 1").assertDoesNotExist()
        rule.onNodeWithText("Analizar ahora").assertIsEnabled()
    }

    @Test
    fun antivirus_card_writes_app_scan_setting() {
        var changed: Pair<ModuleKind, Boolean>? = null
        show(state(), HomeActions(onModule = { k, on -> changed = k to on }))
        rule
            .onNode(hasContentDescription("Antivirus: Apps analizadas: 0"))
            .performScrollTo()
            .assertIsOn()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(ModuleKind.Antivirus to false, changed)
    }

    @Test
    fun malware_sites_card_toggles_malware_category() {
        var changed: Pair<ModuleKind, Boolean>? = null
        show(state(), HomeActions(onModule = { k, on -> changed = k to on }))
        rule
            .onNode(hasContentDescription("Webs de malware: Activo"))
            .performScrollTo()
            .assertIsOn()
            .performClick()
        assertEquals(ModuleKind.MalwareSites to false, changed)
        assertEquals(1, rule.onAllNodesWithText("Webs de malware").fetchSemanticsNodes().size)
    }

    @Test
    fun `shield card is announced with status, detail and engine version`() {
        show(state())
        rule
            .onNode(
                hasContentDescription(
                    "Estado de la protección: Protección activa. El filtro bloquea las webs que figuran en las " +
                        "listas de phishing y malware de EgtKorin. Ninguna protección lo detecta todo. " +
                        str(R.string.lists_phishing_scope) + " Motor 0.1.0",
                ),
            ).assertExists()
    }

    @Test
    fun no_root_banner_with_the_module_off() {
        showApps(PROTECTING.copy(enabled = false, root = setOf(RootSignal.SU_BINARY, RootSignal.TEST_KEYS)))
        rule.onNodeWithText("rooteado", substring = true).assertDoesNotExist()
    }

    @Test
    fun antivirus_tile_is_disabled_while_a_scan_call_is_in_flight() {
        val changed = mutableListOf<Pair<ModuleKind, Boolean>>()
        var busy by mutableStateOf(true)
        val actions = HomeActions(onModule = { k, on -> changed += k to on })
        rule.setContent { AuroraTheme { HomeScreen(state().copy(appScanBusy = busy), actions = actions) } }

        rule
            .onNode(hasContentDescription("Antivirus: Apps analizadas: 0"))
            .performScrollTo()
            .assertIsNotEnabled()
            .performClick()
        assertEquals(emptyList<Pair<ModuleKind, Boolean>>(), changed)
        for (other in listOf("Webs de malware", "Antiphishing", "Anuncios", "Rastreadores")) {
            rule.onNode(hasContentDescription("$other: Activo")).performScrollTo().assertIsEnabled()
        }

        busy = false
        rule.waitForIdle()
        rule
            .onNode(hasContentDescription("Antivirus: Apps analizadas: 0"))
            .performScrollTo()
            .assertIsEnabled()
            .performClick()
        assertEquals(listOf(ModuleKind.Antivirus to false), changed)
    }

    @Test
    fun files_module_asks_consent_before_switching_on() {
        val changed = mutableListOf<Pair<ModuleKind, Boolean>>()
        show(state(), HomeActions(onModule = { k, on -> changed += k to on }))
        rule
            .onNode(hasContentDescription("Archivos: Desactivado"))
            .performScrollTo()
            .assertIsOff()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals("nothing is switched on before the explainer is accepted", emptyList<Any>(), changed)
        val explainer = hasText("Acceso a todos los archivos", substring = true)
        rule.onNode(explainer and hasAnyAncestor(isDialog())).assertExists()
        rule.onNode(hasText("Cerrar") and hasAnyAncestor(isDialog())).performClick()
        assertEquals(emptyList<Any>(), changed)

        rule.onNode(hasContentDescription("Archivos: Desactivado")).performScrollTo().performClick()
        rule.onNode(hasText("Continuar") and hasAnyAncestor(isDialog())).assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf(ModuleKind.Files to true), changed)
    }

    @Test
    fun files_tab_switch_off_is_direct_and_on_asks_consent() {
        val changed = mutableListOf<Pair<ModuleKind, Boolean>>()
        val opened = mutableListOf<Route>()
        val actions = HomeActions(onModule = { k, on -> changed += k to on }, onOpen = { opened += it })
        var files by mutableStateOf(FILES_PROTECTING)
        rule.setContent { AuroraTheme { HomeScreen(state().copy(files = files), actions = actions) } }
        val tab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
        rule.onNode(hasText("Archivos") and tab).performClick()

        rule
            .onNode(hasText("Antimalware de archivos") and isToggleable())
            .performScrollTo()
            .assertIsOn()
            .performClick()
        assertEquals(listOf(ModuleKind.Files to false), changed)

        files = files.copy(enabled = false)
        rule.waitForIdle()
        rule.onNode(hasText("Antimalware de archivos") and isToggleable()).performScrollTo().performClick()
        rule.onNode(hasText("Continuar") and hasAnyAncestor(isDialog())).performClick()
        assertEquals(listOf(ModuleKind.Files to false, ModuleKind.Files to true), changed)

        rule.onNodeWithText("Ver los resultados", substring = true).performScrollTo().performClick()
        assertEquals(listOf(Route.Files), opened)
    }

    @Test
    fun shield_with_a_file_match_opens_the_file_results() {
        val opened = mutableListOf<Route>()
        show(state().copy(files = FILES_PROTECTING.copy(threats = 1)), HomeActions(onOpen = { opened += it }))

        rule.onNodeWithText("Atención: hay archivos que coinciden con la lista de malware conocido").assertExists()
        rule.onNodeWithText("Ver las apps").assertDoesNotExist()
        rule
            .onNodeWithText("Ver los archivos")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(listOf(Route.Files), opened)
    }

    @Test
    fun shield_says_why_an_incomplete_full_scan_does_not_count() {
        val files = FILES_PROTECTING.copy(initialFullDone = false, fullUnlisted = true)
        show(state().copy(files = files))

        rule.onNodeWithText("Protección parcial").assertExists()
        rule.onNodeWithText("una carpeta no se pudo leer", substring = true).assertExists()
        rule.onNodeWithText("Protección activa").assertDoesNotExist()
    }

    @Test
    fun full_scan_offer_also_on_home_once_the_module_is_on() {
        val files = FILES_PROTECTING.copy(initialFullDone = false)
        show(state().copy(files = files, filesJustEnabled = true))
        rule.onNodeWithText("¿Quieres hacer ahora un análisis completo?", substring = true).performScrollTo()
    }

    private val review = "Hay algo que conviene revisar en tus apps"

    /** Who looks over the shoulder learns nothing: no name, count or reason, and the way to the apps. */
    @Test
    fun something_to_review_is_said_without_details() {
        val opened = mutableListOf<Route>()
        val apps = PROTECTING.copy(toReview = true, listed = 2, high = 1, declared = 1)
        show(state(apps = apps), HomeActions(onOpen = { opened += it }))
        rule.assertSaid(1, review)
        val shield = rule.onNodeWithContentDescription(review, substring = true).fetchSemanticsNode()
        val said = shield.config[SemanticsProperties.ContentDescription].single()
        val expected = listOf("Estado de la protección: $review.", str(R.string.lists_phishing_scope))
        assertTrue(said, said.startsWith(expected.joinToString(" ")))
        for (word in listOf("espía", "vigil", "Riesgo", "Coincid", "supervis", "Protección activa")) {
            assertTrue(word, rule.textsInOrder().none { word in it })
        }
        rule.onNodeWithText("Ver las apps").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf<Route>(Route.Apps), opened)
    }

    private fun notRunning(apps: AppsModuleState = PROTECTING) =
        state(apps = apps).copy(filter = FilterState.Off) // the switch is on, and nothing filters

    /** «Off», and the advice of turning it on, are for a switch that is off. */
    @Test
    fun a_switch_that_is_on_with_no_filter_is_never_called_off() {
        rule.setContent { AuroraTheme { HomeScreen(notRunning()) } }
        rule.onNodeWithText("La protección no está funcionando").assertExists()
        rule
            .onNodeWithText(
                "El interruptor está encendido, pero el filtro de webs no está en marcha: " +
                    "ahora mismo no bloquea nada. Si sigue así, apaga el interruptor y vuelve a encenderlo.",
            ).assertExists()
        rule.onNodeWithText(str(R.string.shield_off)).assertDoesNotExist()
        rule.onNodeWithText(str(R.string.shield_detail_off)).assertDoesNotExist()
    }

    private fun started(
        first: BootEntry,
        minutes: Long,
        filterOn: Boolean = true,
    ): BootSeen {
        val record =
            BootRecord(
                boot = 2,
                first = first,
                firstMs = 0,
                filterOn = filterOn,
                filesOn = true,
                seenBefore = true,
                understood = minutes > 0,
            )
        return BootSeen(record, ClockNow(0, minutes * 60_000, 2))
    }

    /** One of the three at most, under the shield, short, with its buttons in sight. */
    @Test
    fun the_card_about_starting_by_itself_says_what_was_seen() {
        val active = FilterState.Active(emptySet())
        var shown by mutableStateOf(state(active).copy(boot = started(BootEntry.APP, 0)))
        val tapped = mutableListOf<String>()
        val actions =
            HomeActions(
                onAppSettings = { tapped += "settings" },
                onBootUnderstood = { tapped += "understood" },
            )
        rule.setContent { AuroraTheme { HomeScreen(shown, actions = actions) } }
        val texts =
            listOf(
                R.string.boot_card_unseen_short,
                R.string.boot_card_filter_failed_short,
                R.string.boot_card_watch_failed_short,
            )

        fun says(text: Int?) =
            texts.forEach {
                val found = rule.onAllNodesWithText(str(it)).fetchSemanticsNodes().size
                assertEquals(str(it), if (it == text) 1 else 0, found)
            }
        says(R.string.boot_card_unseen_short)
        rule
            .onNodeWithText("Abrir en los ajustes de Android")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        rule
            .onNodeWithText("Entendido")
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        assertEquals(listOf("settings", "understood"), tapped)

        shown = state(active).copy(boot = started(BootEntry.APP, 10))
        says(R.string.boot_card_filter_failed_short)
        rule.onNodeWithText("Abrir en los ajustes de Android").assertExists()
        rule.onNodeWithText("Entendido").assertDoesNotExist()

        val watching = FilesModuleState(enabled = true, watch = WatchMode.PARTIAL)
        shown = state(FilterState.Off).copy(boot = started(BootEntry.APP, 10, filterOn = false), files = watching)
        says(R.string.boot_card_watch_failed_short)
        rule.onNodeWithText("Entendido").assertDoesNotExist()

        shown = state(active).copy(boot = null)
        says(null)
        rule.onNodeWithText("Abrir en los ajustes de Android").assertDoesNotExist()
        shown = state(active).copy(boot = started(BootEntry.APP, 0), privateDnsServerSet = true)
        says(null)
    }

    /** Folded or whole, it is right under the shield, and its buttons are reached. */
    @Test
    @Config(qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_letter_the_card_about_starting_by_itself_is_whole() {
        val shown = state(FilterState.Active(emptySet())).copy(boot = started(BootEntry.APP, 0))
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        val short = str(R.string.boot_card_unseen_short)
        val full = str(R.string.boot_card_unseen_full)

        fun assertAll(
            text: String,
            toggle: String,
        ) {
            rule.assertReadNext(text, toggle, "Abrir en los ajustes de Android", "Entendido")
            listOf(text, toggle, "Abrir en los ajustes de Android", "Entendido").forEach { rule.assertWhole(it) }
            rule.onNodeWithText("Entendido").assertIsDisplayed()
        }
        assertAll(short, "Más detalles")
        val texts = rule.textsInOrder()
        assertTrue("$texts", texts.indexOf(short) < texts.indexOfFirst { "Comprobar enlace" in it })
        rule.onNodeWithText("Más detalles").performScrollTo().performClick()
        assertAll(full, "Menos detalles")
    }

    /** Off and on again would cut the other VPN off: it is said, and not advised. Not known: as always. */
    @Test
    fun beside_another_vpn_the_shield_does_not_advise_the_switch() {
        var other by mutableStateOf<Boolean?>(true)
        rule.setContent { AuroraTheme { HomeScreen(notRunning().copy(otherVpn = other)) } }
        rule.onNodeWithText("La protección no está funcionando").assertExists()
        rule
            .onNodeWithText(
                "El filtro de webs no ha arrancado porque hay otra VPN conectada, y no bloquea nada. " +
                    "Si lo activas en EgtKorin, la otra VPN puede desconectarse.",
            ).assertExists()
        rule.onNodeWithText(str(R.string.shield_detail_not_running)).assertDoesNotExist()
        other = null
        rule.onNodeWithText(str(R.string.shield_detail_not_running)).assertExists()
    }

    /** The states of the shield that say something else first, by the title of each. */
    private fun besideAnother(apps: AppsModuleState): Map<Int, HomeState> =
        mapOf(
            R.string.shield_partial to
                state(FilterState.Active(setOf(FilterCategory.PHISHING)), all - FilterCategory.PHISHING, apps = apps),
            R.string.shield_private_dns to state(bypass = StrictPrivateDns.YES, apps = apps),
            R.string.shield_paused to state(FilterState.Paused(Settings.PAUSED_UNTIL_REENABLED), apps = apps),
            R.string.shield_starting to state(FilterState.Starting, apps = apps),
            R.string.filter_retrying to state(FilterState.Retrying, apps = apps),
            R.string.filter_fallback to state(FilterState.Fallback, apps = apps),
            R.string.filter_error to state(FilterState.Error("x"), apps = apps),
            R.string.shield_unavailable to state(apps = apps).copy(engine = EngineStatus.Unavailable),
            R.string.shield_off to state(FilterState.Off, apps = apps),
            R.string.shield_not_running to notRunning(apps),
        )

    private fun shieldSaid(): String {
        val shield = rule.onNodeWithContentDescription("Estado de la protección", substring = true)
        return shield.fetchSemanticsNode().config[SemanticsProperties.ContentDescription].single()
    }

    /** The last line, next to the button: the title keeps being that of the state, and is not because of the apps. */
    @Test
    fun beside_another_state_it_is_one_line_and_the_way_to_the_apps() {
        val opened = mutableListOf<Route>()
        val apps = PROTECTING.copy(toReview = true, listed = 2, high = 1, declared = 1)
        var shown by mutableStateOf(state())
        rule.setContent { AuroraTheme { HomeScreen(shown, actions = HomeActions(onOpen = { opened += it })) } }
        for ((title, home) in besideAnother(apps)) {
            // With the lines that are added to any state, too.
            shown = home.copy(settingsFailed = true, operatorFallback = true)
            rule.waitForIdle()
            val case = str(title)
            rule.onNodeWithText(case).assertExists()
            rule.assertSaid(1, review)
            val said = shieldSaid().removeSuffix(" Motor 0.1.0")
            assertTrue(said, said.startsWith("Estado de la protección: $case.") && said.endsWith(review))
            for (word in listOf("espía", "vigil", "Riesgo", "Coincid", "supervis")) {
                assertTrue("$case: $word", rule.textsInOrder().none { word in it })
            }
            for (tag in listOf("watch-amber", "watch-lifebuoy")) {
                rule.onAllNodesWithTag(tag, useUnmergedTree = true).assertCountEquals(0)
            }
            opened.clear()
            rule
                .onNodeWithText("Ver las apps")
                .performScrollTo()
                .assertHeightIsAtLeast(48.dp)
                .performClick()
            assertEquals(case, listOf<Route>(Route.Apps), opened)
        }
    }

    @Test
    fun the_other_states_keep_their_own_words_and_button() {
        val apps = PROTECTING.copy(toReview = true)
        val cases =
            mapOf(
                state(apps = apps).copy(checking = true) to 0,
                state(apps = apps).copy(filterFailed = true) to 0,
                state(apps = apps).copy(files = FILES_PROTECTING.copy(threats = 1)) to 0,
                state(apps = apps.copy(enabled = false)) to 0,
                state(FilterState.Off, apps = apps.copy(enabled = false)) to 0,
                state(apps = apps.copy(knownMalware = 1)) to 1,
            ) + besideAnother(PROTECTING).values.associateWith { 0 }
        var shown by mutableStateOf(state())
        rule.setContent { AuroraTheme { HomeScreen(shown) } }
        for ((home, buttons) in cases) {
            shown = home
            rule.waitForIdle()
            rule.assertSaid(0, review)
            val found = rule.onAllNodesWithText("Ver las apps").fetchSemanticsNodes().size
            assertEquals("${home.shield}", buttons, found)
        }
    }

    /** The view of the screens, and every time that what is on it was kept for accessibility tools or given to all. */
    private class WatchedView(
        context: Context,
    ) : FrameLayout(context) {
        val told = mutableListOf<Boolean>()

        override fun setAccessibilityDataSensitive(sensitive: Int) {
            told += sensitive == ACCESSIBILITY_DATA_SENSITIVE_YES
            super.setAccessibilityDataSensitive(sensitive)
        }
    }

    /** A tool that is not for accessibility would read on home that something was found, whatever the shield says. */
    @Test
    fun home_is_kept_while_there_is_something_to_review() {
        fun shields(apps: AppsModuleState) =
            besideAnother(apps).values +
                listOf(
                    state(apps = apps),
                    state(apps = apps).copy(checking = true),
                    state(apps = apps).copy(filterFailed = true),
                    state(apps = apps).copy(files = FILES_PROTECTING.copy(threats = 1)),
                    state(apps = apps.copy(knownMalware = 1)),
                )
        val none = shields(PROTECTING) + shields(PROTECTING.copy(enabled = false, toReview = true))
        val some = shields(PROTECTING.copy(toReview = true))
        val kinds =
            Shield::class.java.declaredClasses
                .filter(Shield::class.java::isAssignableFrom)
                .toSet()
        assertEquals("every shield", kinds - Shield.Protected::class.java, some.map { it.shield.javaClass }.toSet())

        val view = WatchedView(context)
        var shown by mutableStateOf(none.first())
        rule.setContent {
            CompositionLocalProvider(LocalView provides view) { AuroraTheme { HomeScreen(shown) } }
        }
        for ((home, review) in none.map { it to false } + some.map { it to true }) {
            for (tab in listOf("Inicio", "Red", "Apps", "Archivos", "Avanzado")) {
                shown = home
                rule.onNodeWithText(tab).performClick()
                rule.waitForIdle()
                val kept = tab == "Apps" || (tab == "Inicio" && review)
                assertEquals("$tab, ${home.shield}, $review", kept, view.isAccessibilityDataSensitive)
            }
        }
        // From one that is kept to the other, and back: not uncovered in between.
        shown = some.first()
        rule.onNodeWithText("Inicio").performClick()
        rule.waitForIdle()
        view.told.clear()
        for (tab in listOf("Apps", "Inicio")) {
            rule.onNodeWithText(tab).performClick()
            rule.waitForIdle()
        }
        assertEquals(emptyList<Boolean>(), view.told)
        // Nor while the shield says something else for a moment.
        for (home in some) {
            shown = home
            rule.waitForIdle()
        }
        assertEquals(emptyList<Boolean>(), view.told)
        shown = none.first()
        rule.waitForIdle()
        assertEquals(listOf(false), view.told)
    }

    /** The mark starts in the list of apps: on home it would tell what it is about. */
    @Test
    fun home_never_shows_the_amber_or_the_lifebuoy() {
        val hidden = PROTECTING.copy(toReview = true)
        val cases = listOf(hidden, hidden.copy(listed = 1), hidden.copy(listed = 1, knownMalware = 1))
        var apps by mutableStateOf(cases.first())
        rule.setContent { AuroraTheme { HomeScreen(state(apps = apps)) } }
        for (case in cases) {
            apps = case
            rule.waitForIdle()
            rule.assertSaid(if (case.knownMalware == 0) 1 else 0, review)
            for (tag in listOf("watch-amber", "watch-lifebuoy")) {
                rule.onAllNodesWithTag(tag, useUnmergedTree = true).assertCountEquals(0)
            }
        }
    }
}

/** The first scan not begun, running and paused. */
private val FIRST_SCANS =
    PROTECTING.copy(initialDone = false).let { listOf(it, it.copy(fullRunning = true), it.copy(paused = true)) }

private const val NOTIFICATIONS_HINT =
    "Las notificaciones no están permitidas. EgtKorin no puede avisarte al momento; " +
        "lo que encuentre mientras tanto se verá solo aquí."

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class HomeScreenEnglishTest {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun `shows Partial protection in English`() {
        val state =
            HomeState(
                EngineStatus.Ready("0.1.0"),
                checking = false,
                filter = FilterState.Active(setOf(FilterCategory.MALWARE)),
                settings = Settings(filterEnabled = true, categories = setOf(FilterCategory.PHISHING)),
            )
        rule.setContent { AuroraTheme { HomeScreen(state) } }
        rule.onNodeWithText("Partial protection").assertExists()
        rule.onNodeWithText("Protection on").assertDoesNotExist()
    }
}

private const val TRACKER_STEP_STOPPED =
    "El análisis de rastreadores se ha parado. Se volverá a intentar en la siguiente pasada."
