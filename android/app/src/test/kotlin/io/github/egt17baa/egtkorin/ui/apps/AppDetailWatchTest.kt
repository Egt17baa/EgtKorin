// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.files.headings
import io.github.egt17baa.egtkorin.ui.textsInOrder
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What the details of an app say of its level and of its comparison with the list, and in which order. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h5000dp") // Tall enough to compose the whole sheet.
class AppDetailWatchTest {
    @get:Rule
    val rule = createComposeRule()

    private var state by mutableStateOf(AppDetailState())
    private val calls = mutableListOf<String>()
    private val launched = mutableListOf<Intent>()

    private fun stateOf(row: AppScanResultEntity) =
        AppDetailState(
            packageName = WATCHED,
            loaded = true,
            row = row,
            enabled = true,
            capabilities = ActiveCapabilities(setOf(WATCHED), setOf(WATCHED), emptySet()),
            nowMs = LIST_AT * 1000,
            stalkerwareList = StalkerwareList(LIST_AT, whole = ListWhole.WHOLE),
            stalkerwareListRead = true,
        )

    private fun start() {
        val actions =
            AppDetailActions(
                onBack = { calls += "back" },
                onContacts = { calls += "contacts" },
                onReport = { calls += "report" },
                onRemove = { calls += "remove" },
                launch = { launched += it },
            )
        rule.setContent { AuroraTheme { AppDetailScreen(state, WATCHED, actions) } }
    }

    /** The texts of the sheet of [shown], in their order. */
    private fun texts(shown: AppDetailState): List<String> {
        state = shown
        rule.waitForIdle()
        return rule.textsInOrder()
    }

    private fun texts(row: AppScanResultEntity) = texts(stateOf(row))

    private fun List<String>.place(text: String): Int {
        val at = indexOfFirst { text in it }
        assertTrue("«$text» is not in $this", at >= 0)
        return at
    }

    private fun assertOrder(
        texts: List<String>,
        vararg parts: String,
    ) {
        val places = parts.map { texts.place(it) }
        assertEquals("$texts", places.sorted(), places)
    }

    private val both = malwareRow().listed()

    @Test
    fun help_comes_before_removal_and_removal_last() {
        start()
        for (row in listOf(hiddenRow(), listedRow(), both)) {
            val help = listOf(SheetPart.CONTACTS, SheetPart.KEEP, SheetPart.REPORT, SheetPart.ASSISTANT)
            val order = sheetOrder(row)
            assertEquals("together and in this order", help, order.filter { it in help })
            assertTrue(order.indexOf(SheetPart.WATCH) < order.indexOf(SheetPart.CONTACTS))
            assertTrue(order.indexOf(SheetPart.ASSISTANT) < order.indexOf(SheetPart.FACTS))
            assertEquals("each part once", order.distinct(), order)
            val title = if (row == hiddenRow()) HIDDEN else LISTED
            assertOrder(texts(row), title, CONTACTS, KEEP, REPORT, ASSISTANT, "Nombre de la app")
            rule.assertSaid(1, ASSISTANT)
            rule.assertSaid(0, UNINSTALL)
            for (label in listOf(CONTACTS, KEEP, REPORT, ASSISTANT)) {
                rule.onNodeWithText(label).assertHeightIsAtLeast(48.dp)
            }
        }
    }

    @Test
    fun no_uninstall_before_the_assistant() {
        for (row in listOf(hiddenRow(), listedRow(), both, malwareRow().copy(watchLevel = hiddenRow().watchLevel))) {
            assertFalse(SheetPart.UNINSTALL in sheetOrder(row))
            assertTrue(SheetPart.ASSISTANT in sheetOrder(row))
        }
        start()
        val texts = texts(listedRow())
        val before = texts.subList(0, texts.place(ASSISTANT))
        assertTrue("$before", before.none { "ajustes" in it || "esinstalar" in it })
    }

    /** What the two buttons of help do: open who to call, and close the sheet. Nothing of Android is opened. */
    @Test
    fun keeping_it_for_now_closes_the_sheet_and_the_removal_opens_the_assistant() {
        start()
        texts(listedRow())
        rule.onNodeWithText(CONTACTS).performClick()
        rule.onNodeWithText(KEEP).performClick()
        rule.onNodeWithText(REPORT).performClick()
        assertEquals(listOf("contacts", "back", "report"), calls)
        calls.clear()
        rule.onNodeWithText(ASSISTANT).performClick()
        assertEquals(listOf("remove"), calls)
        rule.assertSaid(0, "Antes de eliminar") // The assistant warns before its first step.
        assertEquals(emptyList<Intent>(), launched)
    }

    /** Nothing was found in it, or nothing that asks for another order: the report is offered once all the same. */
    @Test
    fun an_app_with_no_level_offers_it_too() {
        start()
        val high = scanRow(WATCHED, AppVerdict.HIGH)
        for (row in listOf(scanRow(WATCHED), high, malwareRow(), capableRow(), declaredRow())) {
            assertOrder(texts(row), "Nombre de la app", REPORT, UNINSTALL)
            rule.assertSaid(1, REPORT)
            rule.assertSaid(1, UNINSTALL)
            rule.assertSaid(0, ASSISTANT)
        }
        rule.onNodeWithText(REPORT).performClick()
        assertEquals(listOf("report"), calls)
        assertEquals(emptyList<Intent>(), launched)
    }

    @Test
    fun malware_keeps_its_order() {
        start()
        for (row in listOf(malwareRow(), scanRow(WATCHED, AppVerdict.HIGH), scanRow(WATCHED))) {
            val found = if (row == malwareRow()) SheetPart.MALWARE else SheetPart.RISK
            assertEquals(listOf(found, SheetPart.FACTS, SheetPart.UNINSTALL), sheetOrder(row))
            val texts = texts(row)
            val settings = "Abrir ajustes de accesibilidad"
            assertOrder(texts, "Nombre de la app", settings, UNINSTALL, "Abrir ajustes de la app")
            assertTrue(texts.none { it == CONTACTS || it == KEEP })
        }
        val declared = malwareRow().copy(watchLevel = declaredRow().watchLevel, monitoringMark = MonitoringMark.CHILD)
        assertOrder(texts(declared), MALWARE, "Se declara app de control parental", UNINSTALL)
        for (row in listOf(declaredRow(), capableRow())) {
            val today = listOf(SheetPart.WATCH, SheetPart.RISK, SheetPart.FACTS, SheetPart.UNINSTALL)
            assertEquals(today, sheetOrder(row))
        }
    }

    @Test
    fun app_in_both_lists_shows_the_spy_part_first() {
        start()
        val texts = texts(both)
        assertOrder(texts, LISTED, "es idéntico a una muestra", MALWARE, "malware conocido", CONTACTS, KEEP, ASSISTANT)
        assertEquals(listOf(LISTED, MALWARE), rule.headings().drop(1).take(2))
    }

    @Test
    fun low_risk_is_never_shown_with_a_level() {
        start()
        val levels = listOf(declaredRow(), capableRow(AppVerdict.LOW), hiddenRow().copy(verdict = AppVerdict.LOW))
        for (row in levels + scanRow(WATCHED).listed() + declaredRow(verdict = AppVerdict.NOT_RATED)) {
            val texts = texts(row)
            for (risk in listOf("Riesgo bajo", "Solo comparada", "El nivel de riesgo")) {
                assertTrue("$texts", texts.none { risk in it })
            }
        }
        val declared = "Se declara app de control parental"
        assertOrder(texts(declaredRow(verdict = AppVerdict.MEDIUM)), declared, "Riesgo medio")
        assertOrder(texts(hiddenRow()), HIDDEN, "Riesgo alto")
        val undetermined = declaredRow().copy(reasons = listOf("?SMS"), status = ScanStatus.PARTIAL)
        assertOrder(texts(undetermined), declared, "Riesgo sin determinar · Análisis incompleto")
    }

    @Test
    fun level_not_known_says_so() {
        start()
        for (unsure in listOf(WatchState.PENDING, WatchState.UNKNOWN)) {
            val risks = listOf(AppVerdict.LOW, AppVerdict.MEDIUM).map { scanRow(WATCHED, it) }
            for (row in risks + malwareRow() + capableRow() + declaredRow()) {
                val texts = texts(row.copy(watchState = unsure))
                assertEquals("$unsure $texts", 1, texts.count { UNKNOWN in it })
                assertTrue("$texts", texts.none { "Riesgo bajo" in it })
            }
            assertTrue(texts(scanRow(WATCHED).listed().copy(watchState = unsure)).none { UNKNOWN in it })
            // The sheet always has a title of its own.
            texts(scanRow(WATCHED).copy(watchState = unsure))
            assertEquals(UNKNOWN, rule.headings()[1])
        }
        assertTrue(texts(scanRow(WATCHED)).none { UNKNOWN in it })
    }

    @Test
    fun keyboard_warning_is_shown_when_chosen_and_first_on_a_list_match() {
        start()
        val keyboard = listOf(RiskReason.KEYBOARD_SELECTED.name, RiskReason.AUTOFILL_SELECTED.name)
        val autofill = listOf(RiskReason.AUTOFILL_SELECTED.name)
        val risks = listOf(AppVerdict.LOW, AppVerdict.HIGH).map { scanRow(WATCHED, it) }
        for (row in risks + malwareRow() + hiddenRow() + declaredRow()) {
            texts(row.copy(reasons = keyboard))
            rule.assertSaid(1, TYPES)
            rule.assertSaid(0, FILLS)
            texts(row.copy(reasons = autofill))
            rule.assertSaid(0, TYPES)
            rule.assertSaid(1, FILLS)
            texts(row.copy(reasons = keyboard.map { "?$it" }))
            rule.assertSaid(0, TYPES)
            rule.assertSaid(0, FILLS)
        }
        for (row in listOf(listedRow(), both)) {
            val texts = texts(row.copy(reasons = keyboard))
            assertEquals("just after the title", texts.place(LISTED) + 1, texts.place(TYPES))
        }
        // Read just now, though the row does not have it yet.
        texts(stateOf(scanRow(WATCHED)).copy(facts = liveFacts(WATCHED).copy(keyboardSelected = true)))
        rule.assertSaid(1, TYPES)
    }

    @Test
    fun trust_is_not_offered_on_a_list_match() {
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            assertFalse(stateOf(listedRow(match)).canTrust)
        }
        assertTrue("on the others, as before", stateOf(hiddenRow()).canTrust)
        assertTrue(stateOf(scanRow(WATCHED, AppVerdict.HIGH).copy(stalkerwareMatch = StalkerwareMatch.NONE)).canTrust)
        assertFalse(stateOf(listedRow().copy(signingDigest = null)).noSigner)
        // Trusted before it was in the list, maybe by somebody else: it says when, and does not reassure.
        start()
        val texts = texts(stateOf(listedRow()).copy(trustRow = trustOf(WATCHED)))
        assertTrue("$texts", texts.any { it == "Marcada como de confianza el ${Formats.date(0)}" })
        assertTrue("$texts", texts.any { it == "Ya no confío" })
        assertTrue("$texts", texts.none { "Confías en esta app" in it || it == "De confianza" })
    }

    @Test
    fun trusted_app_shows_the_date_it_was_marked() {
        start()
        val marked = trustOf(WATCHED).copy(addedMs = LIST_AT * 1000)
        val date = "Marcada como de confianza el ${Formats.date(LIST_AT)}"
        for (row in listOf(scanRow(WATCHED), hiddenRow())) {
            assertOrder(texts(stateOf(row).copy(trustRow = marked)), date, "Confías en esta app")
            texts(stateOf(row).copy(trustRow = marked.copy(signingDigest = "bb22")))
            rule.assertSaid(0, "Marcada como de confianza")
        }
        texts(stateOf(malwareRow()).copy(trustRow = marked))
        rule.assertSaid(0, "Marcada como de confianza")
    }

    @Test
    fun no_level_says_nothing_good() {
        start()
        val texts = texts(none)
        assertEquals(1, texts.count { "EgtKorin no reconoce todas las apps que sirven para vigilar" in it })
        val rest = texts.filterNot { "EgtKorin no reconoce todas" in it }.joinToString("\n")
        assertFalse(rest, Regex("vigil|esp[ií]a|supervis|no está en", RegexOption.IGNORE_CASE).containsMatchIn(rest))
        assertNull(watchTitle(null, null))
    }

    /** With any level, and with a risk that is medium, high or not determined. */
    @Test
    fun where_to_look_for_help_is_said_once() {
        start()
        val undetermined = scanRow(WATCHED, AppVerdict.LOW, reasons = listOf("?SMS"))
        val risks = listOf(scanRow(WATCHED, AppVerdict.MEDIUM), scanRow(WATCHED, AppVerdict.HIGH), undetermined)
        for (row in risks + declaredRow() + capableRow() + hiddenRow() + listedRow() + both) {
            texts(row)
            rule.assertSaid(1, SEEK)
        }
        val failed = scanRow(WATCHED, AppVerdict.HIGH, ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR)
        for (row in listOf(scanRow(WATCHED), malwareRow(), scanRow(WATCHED, AppVerdict.NOT_RATED), failed)) {
            texts(row)
            rule.assertSaid(0, SEEK)
        }
        texts(failed.listed())
        rule.assertSaid(1, SEEK)
        rule.assertSaid(1, "No se pudo analizar")
    }

    private val none = scanRow(WATCHED).copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = LIST_AT)

    private fun with(
        row: AppScanResultEntity,
        list: StalkerwareList,
    ) = stateOf(row).copy(stalkerwareList = list)

    /** Without a comparison with the list of now, that is said; a match stays, whatever the list. */
    @Test
    fun not_compared_with_the_list_is_said() {
        start()
        val installed = StalkerwareList(LIST_AT, whole = ListWhole.WHOLE)
        val old = LIST_AT - 8 * DAY
        val cases =
            listOf(
                with(none.copy(stalkerwareMatch = null), installed),
                with(none.copy(stalkerwareListAtUnix = LIST_AT - 1), installed),
                with(none, StalkerwareList()),
                with(none, StalkerwareList(unpublished = true)),
                with(none.copy(stalkerwareListAtUnix = old), StalkerwareList(old, whole = ListWhole.WHOLE)),
                with(none.copy(stalkerwareListAtUnix = LIST_AT + 3 * DAY), StalkerwareList(LIST_AT + 3 * DAY)),
            )
        for (case in cases) {
            texts(case)
            rule.assertSaid(1, NOT_COMPARED)
            texts(case.copy(row = case.row?.copy(verdict = AppVerdict.KNOWN_MALWARE)))
            rule.assertSaid(1, NOT_COMPARED)
            texts(case.copy(row = case.row?.listed()))
            rule.assertSaid(0, NOT_COMPARED)
            texts(case.copy(row = case.row?.listed()?.copy(stalkerwareListAtUnix = null)))
            rule.assertSaid(0, NOT_COMPARED)
            rule.assertSaid(0, "Lista de EgtKorin del")
            rule.assertSaid(1, "Coincide con una lista pública de apps espía")
        }
        texts(with(none, installed))
        rule.assertSaid(0, NOT_COMPARED)
        texts(with(none, StalkerwareList()).copy(stalkerwareListRead = false))
        rule.assertSaid(0, NOT_COMPARED)
    }

    @Test
    fun an_old_list_is_said_once_with_the_text_of_old_lists() {
        start()
        val old = LIST_AT - 8 * DAY
        val row = none.copy(stalkerwareListAtUnix = old)
        texts(with(row.copy(hashesListAtUnix = LIST_AT), StalkerwareList(old)))
        rule.assertSaid(1, OLD_LISTS)
        texts(with(row.copy(hashesListAtUnix = old), StalkerwareList(old)))
        rule.assertSaid(1, OLD_LISTS)
        texts(with(row, StalkerwareList()).copy(row = row.copy(hashesListAtUnix = LIST_AT)))
        rule.assertSaid(0, OLD_LISTS)
    }

    @Test
    fun a_list_that_did_not_come_out_whole_is_said() {
        start()
        val marks = mapOf(ListWhole.WHOLE to null, ListWhole.INCOMPLETE to INCOMPLETE, ListWhole.NOT_KNOWN to NOT_WHOLE)
        assertEquals(ListWhole.entries.toSet(), marks.keys)
        for ((whole, said) in marks) {
            texts(with(none, StalkerwareList(LIST_AT, whole = whole)))
            for (text in listOf(INCOMPLETE, NOT_WHOLE)) rule.assertSaid(if (text == said) 1 else 0, text)
            texts(with(none.listed(), StalkerwareList(LIST_AT, whole = whole)))
            for (text in listOf(INCOMPLETE, NOT_WHOLE)) rule.assertSaid(0, text)
        }
    }

    /** The sources are those of the list of apps, never of the malware one; before a read nothing is said. */
    @Test
    fun the_details_follow_the_list_and_its_sources() =
        runTest {
            val lists = MutableSharedFlow<StalkerwareList>()
            val model =
                AppDetailViewModel(
                    AppDetailSources(
                        row = { flowOf(none) },
                        trust = flowOf(emptyList()),
                        settings = flowOf(Settings(appScanEnabled = true)),
                        capabilities = { ActiveCapabilities(null, null, null) },
                        facts = { _, _ -> null },
                        trackers = { emptyMap() },
                        trustApp = {},
                        untrustApp = {},
                        cancelAlert = {},
                        scan = { _, _ -> 0 },
                        clock = { LIST_AT * 1000 },
                        hashListAt = flowOf(LIST_AT),
                        knownMatchSources = { HashSources(LIST_AT, listOf("Otra")) },
                        stalkerwareList = lists,
                        stalkerwareSources = flowOf(HashSources(LIST_AT, listOf("Fuente Uno"))),
                    ),
                    UnconfinedTestDispatcher(testScheduler),
                )
            model.show(WATCHED)
            assertNull("not read yet", model.state.value.spyListGap)
            lists.emit(StalkerwareList())
            assertEquals(SpyListGap.NOT_COMPARED, model.state.value.spyListGap)
            lists.emit(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE))
            assertNull(model.state.value.spyListGap)
            start()
            val texts = texts(model.state.value.copy(row = none.listed()))
            assertOrder(texts, LISTED, "Fuente: Fuente Uno. Lista de EgtKorin del ${Formats.date(LIST_AT)}.")
            model.close()
        }

    private companion object {
        const val DAY = 24L * 3600
        const val HIDDEN = "Sin icono, origen sin comprobar y con accesos delicados"
        const val LISTED = "Coincide con una lista pública de apps espía"
        const val MALWARE = "Coincide con malware conocido"
        const val CONTACTS = "Ver a quién llamar"
        const val KEEP = "Mantener por ahora"
        const val REPORT = "Guardar un informe"
        const val ASSISTANT = "Quiero quitarla"
        const val UNINSTALL = "Desinstalar"
        const val UNKNOWN = "No se pudo comprobar si esta app puede vigilar"
        const val TYPES =
            "Puede leer lo que escribes. Si crees que alguien te vigila, no busques ayuda escribiendo en este móvil."
        const val FILLS =
            "Puede ver los datos que rellena. Si crees que alguien te vigila, no busques ayuda escribiendo en " +
                "este móvil."
        const val SEEK =
            "Si crees que alguien te vigila, busca ayuda desde un móvil u ordenador que esa persona no haya podido " +
                "tocar. Lo que hagas en este puede verse."
        const val NOT_COMPARED = "No comparada con la lista de apps espía"
        const val OLD_LISTS = "7 días"
        const val INCOMPLETE = "La lista instalada de apps espía salió incompleta"
        const val NOT_WHOLE = "No se pudo comprobar si la lista instalada de apps espía salió incompleta"
    }
}
