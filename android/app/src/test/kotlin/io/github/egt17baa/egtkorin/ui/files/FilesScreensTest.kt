// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.SemanticsNodeInteractionsProvider
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.WatchCoordinator
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** The texts of the heading nodes on screen, in order. */
internal fun SemanticsNodeInteractionsProvider.headings(): List<String> =
    onAllNodes(isHeading(), useUnmergedTree = true).fetchSemanticsNodes().map { node ->
        node.config.getOrElse(SemanticsProperties.Text) { emptyList() }.joinToString("")
    }

/**
 * Review NB-1, on a screen showing one file of an APK with risk reasons `LOW` and `OVERLAY` and verdict and status
 * [pair]: the headings start with [screenTitle], then the verdict's [title]; «APK sin instalar» and the level only on a
 * complete «Sin coincidencias», «Motivos» with the reason on every other pair; the reason is on screen on all.
 */
internal fun SemanticsNodeInteractionsProvider.assertApkLevelOnlyOnNoMatch(
    context: Context,
    pair: Pair<FileVerdict, FileStatus>,
    screenTitle: String,
    title: String,
) {
    val level = pair.first == FileVerdict.NO_MATCH && pair.second == FileStatus.COMPLETE
    val headings = headings()
    assertEquals("$pair", listOf(screenTitle, title), headings.take(2))
    for (text in listOf("APK sin instalar: ", context.getString(R.string.apps_risk_low))) {
        val found = onAllNodesWithText(text, substring = true, useUnmergedTree = true).fetchSemanticsNodes().size
        assertEquals("$pair: $text", level, found > 0)
    }
    assertEquals("$pair: «Motivos»", !level, context.getString(R.string.files_detail_reasons) in headings)
    val reason = context.getString(checkNotNull(FileTexts.apkReasonText("OVERLAY")))
    val reasons = onAllNodesWithText(reason, substring = true, useUnmergedTree = true).fetchSemanticsNodes()
    assertTrue("$pair: the reason is shown", reasons.isNotEmpty())
}

/** The Files tab, the results, a file's details and the quarantine as the user sees them (Robolectric, Spanish). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FilesScreensTest {
    @get:Rule
    val rule = createComposeRule()

    private val calls = mutableListOf<String>()
    private val honestLimit = "EgtKorin solo reconoce archivos que ya están en su lista de malware conocido"
    private val sha = "0123456789abcdef".repeat(4)
    private val id = "123e4567-e89b-12d3-a456-426614174000"

    private val tabActions =
        FilesTabActions(
            onEnabled = { calls += "enabled:$it" },
            onRealtime = { calls += "realtime:$it" },
            onGrantAccess = { calls += "grant" },
            onFullScan = { calls += "full" },
            onCancelFullScan = { calls += "cancel" },
            onDismissOffer = { calls += "later" },
            onOpenResults = { calls += "results" },
            onOpenQuarantine = { calls += "quarantine" },
            onNotificationSettings = { calls += "notifications" },
        )

    private fun showTab(tab: FilesTabState) {
        rule.setContent { AuroraTheme { Scrolling { FilesModuleCard(tab, tabActions) } } }
    }

    /** The tab sits in Home's scrolling column. */
    @Composable
    private fun Scrolling(content: @Composable () -> Unit) {
        Column(Modifier.verticalScroll(rememberScrollState())) { content() }
    }

    private fun text(
        value: String,
        substring: Boolean = false,
    ): SemanticsNodeInteraction = rule.onNodeWithText(value, substring = substring).performScrollTo()

    /** A node of a lazy screen, scrolled into composition first. */
    private fun lazy(
        value: String,
        substring: Boolean = false,
    ): SemanticsNodeInteraction {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(value, substring = substring))
        return rule.onNodeWithText(value, substring = substring)
    }

    private fun count(
        value: String,
        substring: Boolean = true,
    ) = rule.onAllNodesWithText(value, substring = substring).fetchSemanticsNodes().size

    private fun item(
        reason: QuarantineReason,
        origin: QuarantineOrigin = QuarantineOrigin.PATH,
        itemId: String = id,
    ): QuarantineItem {
        val folder = if (origin == QuarantineOrigin.PATH) "Download" else null
        return QuarantineItem(itemId, "factura.pdf", folder, origin, 1, reason)
    }

    private fun showQuarantine(state: QuarantineScreenState) =
        rule.setContent {
            AuroraTheme {
                QuarantineScreen(
                    state,
                    QuarantineActions(
                        onRestore = { calls += "restore:$it" },
                        onDelete = { calls += "delete:$it" },
                        onSaveAs = { held, name -> calls += "saveAs:$held:$name" },
                        onDismissLeftBehind = { calls += "dismissLeftBehind" },
                    ),
                )
            }
        }

    private fun inDialog(value: String) {
        rule.onNode(hasText(value, substring = true) and hasAnyAncestor(isDialog())).assertExists()
    }

    private fun dialogButton(label: String) = rule.onNode(hasText(label) and hasAnyAncestor(isDialog())).performClick()

    private fun analyzeFileWorks(files: FilesModuleState) {
        val actions = FilesTabActions(onAnalyzeFile = { calls += "analyze" })
        rule.setContent { AuroraTheme { Scrolling { FilesModuleCard(FilesTabState(files), actions) } } }
        text("Analizar archivo").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals("the system picker only: no permission asked", listOf("analyze"), calls)
    }

    @Test
    fun analyze_file_is_on_the_tab_without_access() = analyzeFileWorks(FILES_PROTECTING.copy(access = false))

    @Test
    fun analyze_file_is_on_the_tab_with_the_module_off() = analyzeFileWorks(FilesModuleState(enabled = false))

    @Test
    fun no_access_says_only_analyze_file_works() {
        showTab(FilesTabState(FILES_PROTECTING.copy(access = false)))

        text("Sin acceso a todos los archivos solo funciona «Analizar archivo»", substring = true)
        // Task 21's button: the explainer first (legal opinion C3), the system screen only after «Conceder».
        text("Conceder acceso a todos los archivos").assertHeightIsAtLeast(48.dp).performClick()
        assertTrue(calls.isEmpty())
        inDialog("Acceso a todos los archivos")
        dialogButton("Conceder acceso a todos los archivos")
        assertEquals(listOf("grant"), calls)
        assertEquals(
            "no real-time switch without access",
            0,
            count("Vigilancia de Descargas en tiempo real", substring = false),
        )
    }

    @Test
    fun stopped_watch_shown_with_reason() {
        val refused = WatchCoordinator.START_REFUSED
        val stopped = FILES_PROTECTING.copy(watch = WatchMode.STOPPED, watchStoppedReason = refused)
        var state by mutableStateOf(FilesTabState(stopped))
        rule.setContent { AuroraTheme { Scrolling { FilesModuleCard(state, tabActions) } } }
        assertTrue(count("detenida por Android; la revisión de Descargas cada 15 minutos sigue activa") > 0)

        state = FilesTabState(stopped.copy(watchStoppedReason = "something else"))
        rule.waitForIdle()
        assertEquals("no Android cause claimed", 0, count("por Android"))
        val noCause =
            "Vigilancia de Descargas en tiempo real detenida; la revisión de Descargas cada 15 minutos sigue activa"
        assertTrue(count(noCause) > 0)
    }

    /**
     * Review m7: a watch behind a refused offer does not count its files (the refused ones are not counted), so it
     * names no number, never «0 archivos esperan».
     */
    @Test
    fun a_watch_behind_names_no_count() {
        showTab(FilesTabState(FILES_PROTECTING.copy(watchBehind = true, queued = 0)))

        text("hay archivos pendientes de revisar", substring = true).assertExists()
        assertEquals(0, count("archivos esperan"))
        assertEquals(0, count("archivo espera"))
    }

    /** Review m7: with alerts off a risk is still shown in the app; what is missing is the alert. */
    @Test
    fun alerts_off_gap_says_no_alert_would_be_given() {
        val gap = RuntimeEnvironment.getApplication().getString(R.string.files_gap_notifications_off)

        assertTrue(gap, "no se avisaría" in gap)
    }

    @Test
    fun realtime_switch_calls_the_setting() {
        showTab(FilesTabState(FILES_PROTECTING))

        text("Vigilancia de Descargas en tiempo real").performClick()
        assertEquals(listOf("realtime:false"), calls)
    }

    @Test
    fun no_realtime_switch_where_real_time_was_not_measured() {
        // Legal opinion of the final review, I2 (C11); director decisions 6 §15 and §18.
        showTab(FilesTabState(FILES_PROTECTING.copy(watch = WatchMode.PERIODIC, realtimeAvailable = false)))

        assertEquals(0, count("Vigilancia de Descargas en tiempo real", substring = false))
        text("Vigilancia ahora: Revisión de Descargas cada 15 minutos")
        text("solo cubre la carpeta Descargas", substring = true)
    }

    @Test
    fun full_scan_offered_when_module_turned_on() {
        showTab(FilesTabState(FILES_PROTECTING.copy(initialFullDone = false), offerFullScan = true))

        text("¿Quieres hacer ahora un análisis completo?", substring = true)
        rule
            .onAllNodesWithText("Análisis completo")[0]
            .performScrollTo()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        text("Más tarde").performClick()
        assertEquals(listOf("full", "later"), calls)
    }

    @Test
    fun full_scan_not_offered_once_done_or_without_the_offer() {
        showTab(FilesTabState(FILES_PROTECTING, offerFullScan = true))
        assertEquals(0, count("¿Quieres hacer ahora un análisis completo?"))
    }

    @Test
    fun incomplete_full_scan_says_why_and_never_says_no_match() {
        val files =
            FILES_PROTECTING.copy(initialFullDone = false, lastFullDoneMs = 1_800_000_000_000, fullTruncated = true)
        showTab(FilesTabState(files))

        text("hay demasiados archivos o carpetas", substring = true)
        text("Por eso el primer análisis completo todavía no cuenta como terminado.")
        val noMatch = count("Sin coincidencias", false)
        assertEquals("«Sin coincidencias» only after a pass that saw everything", 0, noMatch)
    }

    @Test
    fun unreadable_folder_says_why() {
        showTab(FilesTabState(FILES_PROTECTING.copy(initialFullDone = false, fullUnlisted = true)))
        text("una carpeta no se pudo leer", substring = true)
    }

    @Test
    fun notifications_missing_shows_hint() {
        showTab(FilesTabState(FILES_PROTECTING.copy(notificationsAllowed = false)))

        text("Las notificaciones están desactivadas", substring = true)
        text("Permitir notificaciones").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("notifications"), calls)
    }

    @Test
    fun honest_limit_always_visible() {
        var screen by mutableIntStateOf(0)
        rule.setContent {
            AuroraTheme {
                when (screen) {
                    0 -> Scrolling { FilesModuleCard(FilesTabState(), tabActions) }
                    1 -> FilesScreen(FilesListState(loaded = true))
                    2 -> FileDetailScreen(FileDetailState(path = "/sdcard/a", loaded = true))
                    else -> QuarantineScreen(QuarantineScreenState(loaded = true))
                }
            }
        }
        text(honestLimit, substring = true)
        for (i in 1..2) {
            screen = i
            rule.waitForIdle()
            lazy(honestLimit, substring = true)
        }
        screen = 3
        rule.waitForIdle()
        lazy("La cuarentena guarda los archivos solo en este móvil", substring = true)
    }

    @Test
    fun rows_sorted_by_gravity_no_match_only_counted() {
        val rows =
            listOf(
                storedRow("/sdcard/Download/zeta.txt"),
                storedRow("/sdcard/Download/b.zip", FileVerdict.NO_MATCH, FileStatus.PARTIAL),
                storedRow("/sdcard/Download/c.rar", FileVerdict.UNSCANNED, FileStatus.FAILED),
                storedRow("/sdcard/Download/d.pdf", FileVerdict.RISK),
                storedRow("/sdcard/Download/e.apk", FileVerdict.KNOWN_MALWARE),
                storedRow("/sdcard/Download/alpha.txt"),
            ).map(::fileRow)
        val sorted = sortFileRows(rows)
        assertEquals(
            listOf("e.apk", "d.pdf", "c.rar", "b.zip", "alpha.txt", "zeta.txt"),
            sorted.map { it.name },
        )
        // Decisions-7 §43.4 (m-6): in any list the files read empty come last, a name that starts with a dot too.
        assertEquals(
            listOf("e.apk", "d.pdf", "c.rar", "b.zip", "alpha.txt", "zeta.txt", ".nomedia", "a.bin"),
            sortFileRows(listOf(readEmptyRow("a.bin"), readEmptyRow(".nomedia")) + rows).map { it.name },
        )
        val shown = sorted.filterNot(::isNoMatch)
        rule.setContent {
            AuroraTheme {
                FilesScreen(
                    FilesListState(loaded = true, rows = shown, noMatch = 2),
                    FilesListActions(onOpen = { calls += it }),
                )
            }
        }

        lazy("2 archivos sin coincidencias no se muestran en la lista.")
        assertEquals(0, count("zeta.txt"))
        val e = hasContentDescription("e.apk. Coincide con malware conocido. Download")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(e)
        rule.onNode(e).assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("/sdcard/Download/e.apk"), calls)
    }

    /** Decisions-7 §17 V1: results of another analyzer version are said to wait for a read, never no-match. */
    @Test
    fun results_of_another_analyzer_version_are_said_to_wait_for_a_read() {
        rule.setContent { AuroraTheme { FilesScreen(FilesListState(loaded = true, noMatch = 0, pendingAgain = 3)) } }

        lazy("Hay archivos pendientes de analizar de nuevo con la versión actual de EgtKorin")
    }

    /**
     * GAP-2 (director decisions-7 §48.2): files with no match not yet compared with the hash list installed now are
     * said with the module's existing texts, never counted among the «sin coincidencias»: that they have not been
     * compared with the installed list, or, with none installed, that there is no list to compare with.
     */
    @Test
    fun files_not_compared_with_the_installed_list_are_said_apart() {
        var state by mutableStateOf(FilesListState(loaded = true, noMatch = 0, notRematched = 2))
        rule.setContent { AuroraTheme { FilesScreen(state) } }
        val context = ApplicationProvider.getApplicationContext<Context>()
        val notRematched = context.getString(R.string.files_gap_not_rematched)
        val noList = context.getString(R.string.files_gap_no_hash_list)
        lazy(notRematched)
        assertEquals(0, count(noList))

        state = state.copy(noHashList = true)
        rule.waitForIdle()
        lazy(noList)
        assertEquals(0, count(notRematched))

        state = FilesListState(loaded = true, noMatch = 3)
        rule.waitForIdle()
        assertEquals(0, count(notRematched))
        assertEquals(0, count(noList))
    }

    /**
     * GAP-2: the sheet of a «Sin coincidencias» compared with an older hash list than the one installed now, or with
     * none installed, never says «Sin coincidencias» nor the note that it is not in the list: its first heading is the
     * existing text that files have not been compared with the installed list. An APK keeps its level (an analysis at
     * the current version). Compared with the list installed now, it is «Sin coincidencias» again.
     */
    @Test
    fun the_sheet_of_a_no_match_compared_with_an_older_list_never_says_no_match() {
        val apk = storedRow("/sdcard/Download/t.apk").copy(apkRisk = "LOW", apkReasons = listOf("OVERLAY"))
        val plain = storedRow("/sdcard/Download/a.pdf")
        var shown by mutableStateOf(plain)
        var installed by mutableStateOf<Long?>(plain.hashesListAtUnix!! + 1)
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(
                        path = shown.path,
                        loaded = true,
                        row = shown,
                        analyzerVersion = shown.analyzerVersion,
                        hashListAt = installed,
                    ),
                )
            }
        }
        val context = ApplicationProvider.getApplicationContext<Context>()
        val noMatch = context.getString(R.string.files_verdict_no_match)
        val notInList = "EgtKorin no ha encontrado este archivo en su lista de malware conocido"
        val notRematched = context.getString(R.string.files_gap_not_rematched)
        val screen = context.getString(R.string.files_detail_title)
        for (row in listOf(plain, apk)) {
            shown = row
            for (now in listOf(row.hashesListAtUnix!! + 1, null)) {
                installed = now
                rule.waitForIdle()
                assertEquals("${row.path} $now", 0, count(noMatch))
                assertEquals("${row.path} $now", 0, count(notInList))
                assertEquals(listOf(screen, notRematched), rule.headings().take(2))
            }
        }
        assertEquals(1, count(context.getString(R.string.apps_risk_low)))
        installed = apk.hashesListAtUnix
        rule.waitForIdle()
        assertEquals(1, count(noMatch, substring = false))
        assertEquals(0, count(notRematched))
    }

    /**
     * Review S-I4 (spec §5.3: «medio o bajo solo se ven en la ficha»): a «Sin coincidencias» APK with reasons is
     * listed, its line says its risk, and its sheet is reachable.
     */
    @Test
    fun an_apk_file_with_risk_reasons_is_listed_with_its_level() {
        val calls = mutableListOf<String>()
        val apk =
            storedRow("/sdcard/Download/tool.apk").copy(apkRisk = "MEDIUM", apkReasons = listOf("OVERLAY"))
        val row = fileRow(apk)
        assertFalse(isNoMatch(row))
        val partial = fileRow(storedRow("/sdcard/b.zip", FileVerdict.NO_MATCH, FileStatus.PARTIAL))
        val sorted = sortFileRows(listOf(fileRow(storedRow("/sdcard/a.txt")), row, partial))
        assertEquals(listOf("b.zip", "tool.apk", "a.txt"), sorted.map { it.name })
        rule.setContent {
            AuroraTheme {
                FilesScreen(
                    FilesListState(loaded = true, rows = listOf(row)),
                    FilesListActions(onOpen = { calls += it }),
                )
            }
        }

        val node = hasContentDescription("tool.apk. APK sin instalar: Riesgo medio. Download")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(node)
        rule.onNode(node).performClick()
        assertEquals(listOf("/sdcard/Download/tool.apk"), calls)
    }

    /**
     * Review NA-1 (decisions-7 §6.1): only a complete «Sin coincidencias» APK shows its level in the list. Every other
     * verdict and status of an APK with risk reasons keeps its verdict's title, on the visible line and in the TalkBack
     * text: a known match (moved or not) never reads «Riesgo bajo», a partial analysis stays «Análisis parcial». The
     * table runs over every value of both enums, so a new value is covered (or fails) by itself.
     */
    @Test
    fun only_a_complete_no_match_apk_shows_its_level_in_the_list() {
        val apkLine = "APK sin instalar: Riesgo bajo"
        val stored =
            FileVerdict.entries.flatMap { v ->
                FileStatus.entries.map { s -> storedRow("/sdcard/Download/${v}_$s.apk", v, s) }
            } + storedRow("/sdcard/Download/not_moved.apk", FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.OTHER)
        val rows = stored.map { fileRow(it.copy(apkRisk = "LOW", apkReasons = listOf("OVERLAY"))) }
        val texts = mutableMapOf<String, FileRowTexts>()
        rule.setContent {
            AuroraTheme {
                rows.forEach { texts[it.path] = fileRowTexts(it) }
                FilesScreen(FilesListState(loaded = true, rows = rows), FilesListActions())
            }
        }
        val context = ApplicationProvider.getApplicationContext<Context>()
        for (row in rows) {
            val shown = texts.getValue(row.path)
            val apk = row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE
            val plain = FileTexts.verdictTitle(row.verdict, row.status, readEmpty = false)
            val title = if (apk) apkLine else context.getString(plain)
            assertEquals(row.path, "$title · Download", shown.line)
            assertEquals(row.path, "${row.name}. $title. Download", shown.description)
            assertEquals(row.path, apk, apkLine in shown.description)
            val node = hasContentDescription(shown.description)
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(node)
            rule.onNode(node).assertExists()
        }
        val known = context.getString(R.string.files_verdict_known_match)
        for (path in rows.filter { it.verdict == FileVerdict.KNOWN_MALWARE }.map { it.path }) {
            assertTrue(path, texts.getValue(path).line.startsWith(known))
        }
        val partial = context.getString(R.string.files_verdict_partial)
        assertTrue(texts.getValue("/sdcard/Download/NO_MATCH_PARTIAL.apk").line.startsWith(partial))
    }

    /**
     * Review NB-1 (decisions-7 §7): on the sheet of an APK with risk reasons, only a complete «Sin coincidencias» has
     * the section with its level. Every other verdict and status (RISK included) lists the reasons under «Motivos»,
     * with no level; the verdict's title is the first heading after the screen's own. Over every value of both enums.
     */
    @Test
    fun the_sheet_shows_an_apk_level_only_for_a_complete_no_match() {
        val pairs = FileVerdict.entries.flatMap { v -> FileStatus.entries.map { s -> v to s } }

        fun row(pair: Pair<FileVerdict, FileStatus>) =
            storedRow("/sdcard/Download/t.apk", pair.first, pair.second)
                .copy(apkRisk = "LOW", apkReasons = listOf("OVERLAY"))
        var shown by mutableStateOf(row(pairs.first()))
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(
                        shown.path,
                        loaded = true,
                        row = shown,
                        analyzerVersion = shown.analyzerVersion,
                        hashListAt = shown.hashesListAtUnix,
                    ),
                )
            }
        }
        val context = ApplicationProvider.getApplicationContext<Context>()
        for (pair in pairs) {
            shown = row(pair)
            rule.waitForIdle()
            val title = context.getString(FileTexts.verdictTitle(pair.first, pair.second, readEmpty = false))
            rule.assertApkLevelOnlyOnNoMatch(context, pair, context.getString(R.string.files_detail_title), title)
        }
    }

    /**
     * Decisions-7 §19.3 4b (re-review-2 m-1): the sheet opened straight on a «Sin coincidencias» of another analyzer
     * version, or with the version unknown (an alert's tap, a restored back stack), never says «Sin coincidencias» nor
     * that analysis's APK level: it says the file waits for a read at the current version. The same decision as the
     * list ([FileTexts.pendingAgain]).
     */
    @Test
    fun the_sheet_of_a_no_match_of_another_version_says_it_waits_for_a_read() {
        val old = storedRow("/sdcard/Download/t.apk").copy(apkRisk = "LOW", apkReasons = listOf("OVERLAY"))
        var version by mutableStateOf<Int?>(old.analyzerVersion + 1)
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(
                        path = old.path,
                        loaded = true,
                        row = old,
                        analyzerVersion = version,
                        hashListAt = old.hashesListAtUnix,
                    ),
                )
            }
        }
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Decisions-7 §23.5: one file's title is the singular text, never the module's plural gap line.
        val pending = "Pendiente de analizar de nuevo con la versión actual de EgtKorin"
        val plural = context.getString(R.string.files_gap_analyzer_updated)
        val noMatch = context.getString(R.string.files_verdict_no_match)
        for (now in listOf(old.analyzerVersion + 1, null)) {
            version = now
            rule.waitForIdle()
            assertEquals("$now", 0, count(noMatch))
            assertEquals("$now", 0, count(context.getString(R.string.apps_risk_low)))
            assertEquals("$now", 1, count(pending, substring = false))
            assertEquals("$now", 0, count(plural))
        }
        version = old.analyzerVersion
        rule.waitForIdle()
        assertEquals(1, count(noMatch, substring = false))
        assertEquals(0, count(pending))
    }

    /** Decisions-7 §23.6: a pending row in the list says it waits for a read: no «Sin coincidencias», no level. */
    @Test
    fun a_pending_row_in_the_list_says_it_waits_for_a_read() {
        val row =
            FileRow("/sdcard/Download/t.apk", "t.apk", "Download", FileVerdict.NO_MATCH, FileStatus.COMPLETE)
                .copy(pendingAgain = true)
        var texts: FileRowTexts? = null
        rule.setContent { AuroraTheme { texts = fileRowTexts(row) } }
        rule.waitForIdle()
        assertEquals(
            FileRowTexts(
                "Pendiente de analizar de nuevo con la versión actual de EgtKorin · Download",
                "t.apk. Pendiente de analizar de nuevo con la versión actual de EgtKorin. Download",
            ),
            texts,
        )
    }

    @Test
    fun detail_shows_full_sha256_and_hash_only_note() {
        val row =
            storedRow("/sdcard/Download/x.rar", FileVerdict.NO_MATCH, FileStatus.PARTIAL, sha256 = sha)
                .copy(issues = listOf("hash_only_format"))
        rule.setContent { AuroraTheme { FileDetailScreen(FileDetailState(path = row.path, loaded = true, row = row)) } }

        lazy("SHA-256: $sha")
        assertEquals("the note stands for its issue, once", 1, count("Este formato solo se compara por su hash"))
        lazy("Carpeta: Download")
        assertEquals("only a risk can be moved by hand", 0, count("Mover a cuarentena"))
    }

    @Test
    fun detail_move_button_only_for_a_risk() {
        val row = storedRow("/sdcard/Download/d.pdf", FileVerdict.RISK, sha256 = sha)
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(path = row.path, loaded = true, row = row),
                    FileDetailActions(onMove = { calls += "move" }, onOpenQuarantine = { calls += "open:$it" }),
                )
            }
        }

        lazy("Mover a cuarentena").assertHeightIsAtLeast(48.dp).performClick()
        lazy("Ver en la cuarentena", substring = true).performClick()
        assertEquals(listOf("move", "open:null"), calls)
    }

    @Test
    fun detail_retry_button_only_for_a_match_whose_move_failed() {
        val failed =
            storedRow("/sdcard/Download/e.apk", FileVerdict.KNOWN_MALWARE, sha256 = sha)
                .copy(moveFailure = MoveFailure.NO_SPACE)
        val state = mutableStateOf(FileDetailState(path = failed.path, loaded = true, row = failed))
        rule.setContent {
            AuroraTheme { FileDetailScreen(state.value, FileDetailActions(onMove = { calls += "retry" })) }
        }

        lazy("No queda espacio en el móvil para moverlo. El archivo sigue donde estaba.")
        assertEquals("a match is never offered «Mover a cuarentena»", 0, count("Mover a cuarentena"))
        lazy("Reintentar").assertHeightIsAtLeast(48.dp).performClick()
        assertEquals(listOf("retry"), calls)

        // A pending move (no failure yet) offers nothing: EgtKorin moves it itself.
        state.value = state.value.copy(row = failed.copy(moveFailure = null))
        rule.waitForIdle()
        assertEquals(0, count("Reintentar"))
    }

    /**
     * Audit verdict seam I2 (spec §5.3): an APK file's medium or low risk is seen on its sheet, with the reasons and
     * trackers, and its note never says the rules saw nothing (they did).
     */
    @Test
    fun detail_shows_an_apk_files_risk_reasons_and_trackers() {
        val apk =
            storedRow("/sdcard/Download/app.apk").copy(
                apkRisk = "MEDIUM",
                apkReasons = listOf("OVERLAY", "UNKNOWN_SOURCE"),
                apkTrackers = listOf("com.example.ads"),
            )
        val state =
            FileDetailState(
                path = apk.path,
                loaded = true,
                row = apk,
                analyzerVersion = apk.analyzerVersion,
                hashListAt = apk.hashesListAtUnix,
            )
        rule.setContent { AuroraTheme { FileDetailScreen(state) } }

        lazy("Sin coincidencias")
        lazy("APK sin instalar: Riesgo medio")
        lazy("• Puede mostrarse encima de otras apps")
        lazy("• Es un archivo APK sin instalar: EgtKorin no puede saber de qué tienda procede")
        lazy("• com.example.ads")
        lazy(
            "EgtKorin ha encontrado el código de estos SDK dentro del APK. " +
                "Eso no indica qué datos enviaría la app, ni si enviaría alguno. No cambian el nivel de riesgo.",
        )
        assertEquals(
            "the rules flagged this APK: the «nothing flagged» note is false",
            0,
            count(
                "EgtKorin no ha encontrado este archivo en su lista de malware conocido " +
                    "ni ha visto en él nada que sus reglas señalen. Eso no garantiza nada sobre el archivo.",
            ),
        )
        lazy(
            "EgtKorin no ha encontrado este archivo en su lista de malware conocido. Es un APK: abajo están los " +
                "motivos que sus reglas señalan según lo que declara. Es una estimación: no indica que el archivo " +
                "cause ningún daño y no garantiza nada sobre él.",
        )
    }

    @Test
    fun restore_match_needs_confirmation() {
        showQuarantine(QuarantineScreenState(loaded = true, items = listOf(item(QuarantineReason.KNOWN_MALWARE))))

        lazy("Restaurar").assertHeightIsAtLeast(48.dp).performClick()
        assertTrue("a tap only asks", calls.isEmpty())
        inDialog("Este archivo coincide con la lista de malware conocido")
        dialogButton("Restaurar")
        assertEquals(listOf("restore:$id"), calls)
    }

    @Test
    fun restore_of_a_risk_also_needs_the_tap_and_its_confirmation() {
        showQuarantine(QuarantineScreenState(loaded = true, items = listOf(item(QuarantineReason.RISK_BY_USER))))

        lazy("Restaurar").performClick()
        inDialog("Volverá a su carpeta")
        assertTrue(calls.isEmpty())
        dialogButton("Restaurar")
        assertEquals(listOf("restore:$id"), calls)
    }

    @Test
    fun delete_needs_confirmation() {
        showQuarantine(QuarantineScreenState(loaded = true, items = listOf(item(QuarantineReason.RISK_BY_USER))))

        lazy("Borrar").assertHeightIsAtLeast(48.dp).performClick()
        assertTrue(calls.isEmpty())
        inDialog("Se borrará de la cuarentena para siempre")
        dialogButton("Borrar")
        assertEquals(listOf("delete:$id"), calls)
    }

    @Test
    fun alert_highlight_opens_no_dialog_and_does_nothing() {
        showQuarantine(
            QuarantineScreenState(loaded = true, items = listOf(item(QuarantineReason.KNOWN_MALWARE)), highlight = id),
        )

        lazy("Este es el archivo del aviso.")
        rule.onNode(isDialog()).assertDoesNotExist()
        assertTrue(calls.isEmpty())
    }

    @Test
    fun picked_match_is_restored_through_save_as_after_its_confirmation() {
        val picked = item(QuarantineReason.KNOWN_MALWARE, QuarantineOrigin.PICKED).copy(saveName = "factura.pdf.apk")
        showQuarantine(QuarantineScreenState(loaded = true, items = listOf(picked)))
        lazy("Archivo elegido o compartido, sin carpeta.")

        lazy("Restaurar").assertHeightIsAtLeast(48.dp).performClick()
        assertTrue("a tap only asks", calls.isEmpty())
        inDialog("Al restaurarlo eliges dónde guardarlo")
        dialogButton("Restaurar")
        assertEquals("«Guardar como» with the provider's whole name", listOf("saveAs:$id:factura.pdf.apk"), calls)
        lazy("Borrar")
    }

    @Test
    fun picked_risk_restore_says_the_user_chooses_where() {
        showQuarantine(
            QuarantineScreenState(
                loaded = true,
                items = listOf(item(QuarantineReason.RISK_BY_USER, QuarantineOrigin.PICKED)),
            ),
        )
        lazy("Restaurar").performClick()
        inDialog("Al restaurarlo tendrás que elegir dónde guardarlo.")
        dialogButton("Restaurar")
        assertEquals(listOf("saveAs:$id:factura.pdf"), calls)
    }

    @Test
    fun busy_hides_the_buttons_and_a_document_left_behind_is_said() {
        showQuarantine(
            QuarantineScreenState(
                loaded = true,
                busy = true,
                items = listOf(item(QuarantineReason.KNOWN_MALWARE, QuarantineOrigin.PICKED)),
                leftBehind = listOf("factura.pdf"),
            ),
        )
        lazy("no se pudo borrar el archivo incompleto que dejó: factura.pdf", substring = true)
        assertEquals(0, count("Restaurar", false))
        assertEquals(0, count("Borrar", false))
    }

    @Test
    fun a_kept_restore_says_why() {
        showQuarantine(
            QuarantineScreenState(
                loaded = true,
                message = QuarantineMessage.Kept(RestoreResult.Kept.FOLDER_UNAVAILABLE),
            ),
        )
        lazy("No restaurado: la carpeta original no está disponible", substring = true)
        lazy("La cuarentena está vacía.")
    }
}
