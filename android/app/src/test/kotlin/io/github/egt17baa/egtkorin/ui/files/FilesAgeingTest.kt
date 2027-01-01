// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.storedFiles
import io.github.egt17baa.egtkorin.ui.FileDetailRoute
import io.github.egt17baa.egtkorin.ui.FilesRoute
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.home.HomeScreen
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What the screens of the stored files say once the hash list is old by the clock (Invariant 1): the card of a file
 * changes its title, the results and the last full pass say it once, and bad news stays as it was.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h4000dp")
class FilesAgeingTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var now = (LIST + 6 * DAY) * 1000
    private val installed = MutableStateFlow<Long?>(LIST)
    private val version = MutableStateFlow<Int?>(1)
    private val row = MutableStateFlow(storedRow("/sdcard/Download/a.pdf").copy(hashesListAtUnix = LIST))
    private val closing = mutableListOf<() -> Unit>()

    @After
    fun tearDown() = closing.forEach { it() }

    /** [seconds] after the date of the list. */
    private fun at(seconds: Long) {
        now = (LIST + seconds) * 1000
    }

    private fun count(text: String) = rule.onAllNodesWithText(text).fetchSemanticsNodes().size

    private fun count(id: Int): Int {
        rule.waitForIdle()
        return count(context.getString(id))
    }

    private fun show(screen: @Composable () -> Unit) = rule.setContent { AuroraTheme { screen() } }

    /** The screen left and in front again, [seconds] after the date of the list. */
    private fun comeBackAt(seconds: Long) {
        rule.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        at(seconds)
        rule.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
    }

    // --- the rule -----------------------------------------------------------------------------------------------

    @Test
    fun a_list_is_old_one_second_past_each_bound() {
        val clock = (LIST + 100 * DAY) * 1000
        val today = LIST + 100 * DAY
        assertFalse("7 days", ListsAge.isOldList(today - 7 * DAY, clock))
        assertTrue("7 days and 1 s", ListsAge.isOldList(today - 7 * DAY - 1, clock))
        assertFalse("48 h ahead", ListsAge.isOldList(today + 2 * DAY, clock))
        assertTrue("48 h and 1 s ahead", ListsAge.isOldList(today + 2 * DAY + 1, clock))
        assertTrue("no date", ListsAge.isStale(null, clock))
    }

    /** Over every value of both enums: only a complete no match changes its title. */
    @Test
    fun only_the_title_of_a_complete_no_match_changes() {
        val cases = FileVerdict.entries.flatMap { v -> FileStatus.entries.map { v to it } }
        for ((verdict, status) in cases) assertOnlyNoMatchChanges(verdict, status, readEmpty = false)
        for (status in FileStatus.entries - FileStatus.COMPLETE) {
            assertOnlyNoMatchChanges(FileVerdict.NO_MATCH, status, readEmpty = true)
        }
    }

    private fun assertOnlyNoMatchChanges(
        verdict: FileVerdict,
        status: FileStatus,
        readEmpty: Boolean,
    ) {
        val case = "$verdict $status $readEmpty"
        val title = FileTexts.verdictTitle(verdict, status, readEmpty)
        val notes = listOfNotNull(FileTexts.verdictNote(verdict, status, false, readEmpty))
        val partial = verdict == FileVerdict.NO_MATCH && !readEmpty
        val expected =
            when {
                partial && status == FileStatus.COMPLETE -> {
                    VerdictTexts(R.string.files_verdict_partial, listOf(R.string.check_lists_old))
                }

                partial || verdict == FileVerdict.RISK -> {
                    VerdictTexts(title, notes + R.string.check_lists_old)
                }

                else -> {
                    VerdictTexts(title, notes)
                }
            }
        val fresh = FileTexts.verdictTexts(verdict, status, false, readEmpty, listsOld = false)
        assertEquals(case, VerdictTexts(title, notes), fresh)
        assertEquals(case, expected, FileTexts.verdictTexts(verdict, status, false, readEmpty, listsOld = true))
    }

    // --- the card of a file --------------------------------------------------------------------------------------

    private fun detail(): FileDetailViewModel {
        val sources =
            FileDetailSources(
                row = { row },
                moveByUser = { _, _ -> null },
                analyzerVersion = version,
                hashListAt = installed,
                clock = { now },
            )
        return FileDetailViewModel(sources, Dispatchers.Unconfined).also { closing += it::close }
    }

    private fun showDetail() {
        val path = row.value.path
        show { FileDetailRoute(detail, path, {}, {}) }
    }

    private val detail by lazy { detail() }

    @Test
    fun the_card_of_a_file_ages_and_a_new_list_with_the_row_compared_again_gives_the_word_back() {
        showDetail()
        assertEquals(1, count(R.string.files_verdict_no_match))
        assertEquals(0, count(R.string.check_lists_old))

        comeBackAt(7 * DAY + 1)
        assertEquals(0, count(R.string.files_verdict_no_match))
        assertEquals(0, count(R.string.files_no_match_note))
        assertEquals(1, count(R.string.files_verdict_partial))
        assertEquals(1, count(R.string.check_lists_old))

        // A new list: first the row is not compared with it (that text alone), then it is.
        installed.value = LIST + 7 * DAY
        assertEquals(1, count(R.string.files_detail_not_rematched))
        assertEquals(0, count(R.string.files_verdict_partial))
        assertEquals(0, count(R.string.check_lists_old))
        row.value = row.value.copy(hashesListAtUnix = LIST + 7 * DAY)
        assertEquals(1, count(R.string.files_verdict_no_match))
        assertEquals(1, count(R.string.files_no_match_note))
        assertEquals(0, count(R.string.check_lists_old))
    }

    @Test
    fun a_card_that_waits_for_a_read_says_that_first() {
        at(8 * DAY)
        version.value = 2
        showDetail()
        assertEquals(1, count(R.string.files_detail_pending_again))
        assertEquals(0, count(R.string.files_verdict_no_match))
        assertEquals(0, count(R.string.files_verdict_partial))
        assertEquals(0, count(R.string.check_lists_old))
    }

    /** The title and the button of bad news, of a failure and of a file read empty are the same with an old list. */
    @Test
    fun what_is_not_a_no_match_keeps_its_title_and_its_button() {
        val base = row.value
        val risk = base.copy(verdict = FileVerdict.RISK)
        val match = base.copy(verdict = FileVerdict.KNOWN_MALWARE)
        val failed = base.copy(verdict = FileVerdict.UNSCANNED, status = FileStatus.FAILED)
        val empty = base.copy(status = FileStatus.PARTIAL, issues = listOf("read_empty"))
        val partial = base.copy(status = FileStatus.PARTIAL, issues = listOf("hash_only_format"))
        val rows: List<Triple<FileScanResultEntity, Int, Int>> =
            listOf(
                Triple(risk, R.string.files_verdict_risk, 1),
                Triple(match, R.string.files_verdict_known_match, 0),
                Triple(failed, R.string.files_verdict_unscanned, 0),
                Triple(empty, R.string.files_verdict_read_empty, 0),
                Triple(partial, R.string.files_verdict_partial, 1),
            )
        showDetail()
        for ((stored, title, line) in rows) {
            row.value = stored
            for ((seconds, lines) in listOf(DAY to 0, 8 * DAY to line)) {
                comeBackAt(seconds)
                assertEquals("${stored.verdict} $seconds", 1, count(title))
                assertEquals("${stored.verdict} $seconds", lines, count(R.string.check_lists_old))
                val button = if (stored === risk) 1 else 0
                assertEquals("${stored.verdict} $seconds", button, count(R.string.files_alert_quarantine))
            }
        }
    }

    @Test
    fun the_clock_of_a_card_is_asked_every_minute_while_it_is_visible() =
        runTest {
            val sources = FileDetailSources({ row }, { _, _ -> null }, clock = { now })
            val vm = FileDetailViewModel(sources, UnconfinedTestDispatcher(testScheduler))
            try {
                vm.visible(true)
                at(7 * DAY + 1)
                testScheduler.advanceTimeBy(MINUTE_MS + 1)
                assertEquals(now, vm.state.value.nowMs)
            } finally {
                vm.close()
            }
        }

    // --- the results --------------------------------------------------------------------------------------------

    private fun list(vararg rows: FileScanResultEntity): FilesViewModel {
        val files = storedFiles(MutableStateFlow(rows.toList()))
        return FilesViewModel(files, version, installed, Dispatchers.Unconfined, clock = { now })
            .also { closing += it::close }
    }

    @Test
    fun the_results_say_it_once_and_keep_the_count_and_the_rows() {
        val risk = row.value.copy(path = "/sdcard/Download/b.pdf", verdict = FileVerdict.RISK)
        val vm = list(row.value, risk)
        show { FilesRoute(vm, {}, {}) }
        val counted = context.resources.getQuantityString(R.plurals.files_results_no_match_count, 1, 1)
        assertEquals(0, count(R.string.check_lists_old))
        val before = vm.state.value

        comeBackAt(7 * DAY + 1)
        assertEquals(1, count(R.string.check_lists_old))
        assertEquals("the count stays", 1, count(counted))
        assertEquals("nothing but the clock changed", before.copy(nowMs = now), vm.state.value)
        val line = rule.onNodeWithText(context.getString(R.string.check_lists_old)).fetchSemanticsNode()
        val count = rule.onNodeWithText(counted).fetchSemanticsNode()
        assertTrue("right before the count", line.positionInRoot.y < count.positionInRoot.y)

        installed.value = null
        assertEquals("with no list its own text stands alone", 0, count(R.string.check_lists_old))
        assertEquals(1, count(R.string.files_gap_no_hash_list))
    }

    @Test
    fun with_nothing_stored_the_results_say_nothing_of_the_lists() {
        at(8 * DAY)
        val vm = list()
        show { FilesRoute(vm, {}, {}) }
        assertEquals(0, count(R.string.check_lists_old))
    }

    // --- the Files tab -------------------------------------------------------------------------------------------

    private val passed = FILES_PROTECTING.copy(lastFullFound = 0, lastCompleteFullVersion = 1)

    /** The tab over the home state, as the app builds it: its list's date is [FilesModuleState.hashListAt]. */
    @Test
    fun the_last_full_pass_says_the_lists_are_old_in_the_place_of_the_word() {
        val listMs = checkNotNull(passed.hashListAt) * 1000
        var home by mutableStateOf(HomeState(checking = false, files = passed, nowMs = listMs + 7 * DAY * 1000))
        show { HomeScreen(home) }
        // The tab, not the tile of the module with the same name.
        rule.onNode(hasText(context.getString(R.string.files_tab)) and isSelectable()).performClick()
        val emptyLine = context.resources.getQuantityString(R.plurals.files_full_no_match_read_empty, 2, 2)
        assertEquals(1, count(R.string.files_full_no_match))
        assertEquals(0, count(R.string.check_lists_old))

        for (files in listOf(passed, passed.copy(readEmpty = 2))) {
            home = home.copy(files = files, nowMs = listMs + 7 * DAY * 1000 + 1000)
            assertEquals(0, count(R.string.files_full_no_match))
            assertEquals(0, count(emptyLine))
            assertEquals(1, count(R.string.check_lists_old))
        }
        home = home.copy(nowMs = listMs + 7 * DAY * 1000)
        rule.waitForIdle()
        assertEquals("within its 7 days", 1, count(emptyLine))
        assertEquals(0, count(R.string.check_lists_old))

        // What the pass found, and a word that was not there, stay as they were.
        for (files in listOf(passed.copy(lastFullFound = 3), passed.copy(lastCompleteFullVersion = 0))) {
            home = home.copy(files = files, nowMs = listMs + 8 * DAY * 1000)
            assertEquals(0, count(R.string.check_lists_old))
            assertEquals(0, count(R.string.files_full_no_match))
        }
    }

    /** The age of the list is not the module's: the shield has its own line for it. */
    @Test
    fun the_module_and_its_gaps_do_not_know_of_it() {
        show { Column(Modifier.verticalScroll(rememberScrollState())) { Tab(listsOld = true) } }
        assertEquals(1, count(R.string.check_lists_old))
        assertTrue(passed.protects)
        assertTrue(passed.fullNoMatchShown)
        assertEquals(null, passed.gap)
    }

    @Composable
    private fun Tab(listsOld: Boolean) = FilesModuleCard(FilesTabState(passed, listsOld = listsOld), FilesTabActions())

    private companion object {
        const val DAY = 24L * 60 * 60

        /** 2026-12-01T00:00:00Z. */
        const val LIST = 1_796_083_200L
        const val MINUTE_MS = 60_000L
    }
}
