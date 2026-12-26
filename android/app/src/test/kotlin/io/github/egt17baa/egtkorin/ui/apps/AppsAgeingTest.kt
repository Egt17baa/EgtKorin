// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What the screens of the apps say once the hash list is old by the clock (Invariant 1): one line, on the card and on
 * the list. The level and the title stay: they come from what the app declares, not from the list.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h4000dp")
class AppsAgeingTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val pkg = "com.example.app"

    /** [seconds] after the date of the list, in milliseconds. */
    private fun at(seconds: Long) = (LIST_AT + seconds) * 1000

    private fun count(text: String): Int {
        rule.waitForIdle()
        return rule.onAllNodesWithText(text).fetchSemanticsNodes().size
    }

    private fun count(id: Int) = count(context.getString(id))

    private fun state(
        row: AppScanResultEntity,
        seconds: Long,
    ) = AppDetailState(packageName = pkg, loaded = true, row = row, enabled = true, nowMs = at(seconds))

    /** Each row, and how many times the line is there with an old list. */
    private val cards =
        listOf(
            scanRow(pkg, AppVerdict.LOW) to 1,
            scanRow(pkg, AppVerdict.MEDIUM) to 1,
            scanRow(pkg, AppVerdict.HIGH) to 1,
            scanRow(pkg, AppVerdict.NOT_RATED) to 1,
            scanRow(pkg, AppVerdict.KNOWN_MALWARE) to 0,
            scanRow(pkg, AppVerdict.UNSCANNED, ScanStatus.FAILED, failure = ScanFailure.FILE_UNREADABLE) to 0,
            // The text that there is no list is already there: not both.
            scanRow(pkg, AppVerdict.LOW, ScanStatus.PARTIAL, failure = ScanFailure.NO_HASH_LIST)
                .copy(hashesListAtUnix = null) to 0,
            // Its list's date is not known, and nothing else says so.
            scanRow(pkg, AppVerdict.LOW).copy(hashesListAtUnix = null) to 1,
        )

    @Test
    fun the_card_of_an_app_gets_one_line_and_keeps_its_title() {
        var shown by mutableStateOf(state(cards.first().first, DAY))
        rule.setContent { AuroraTheme { AppDetailScreen(shown, pkg) } }
        assertEquals(1, count(R.string.apps_risk_low))
        for ((row, lines) in cards) {
            val title = context.getString(verdictTitle(appRow(row, null)))
            val dated = context.getString(R.string.files_detail_list, Formats.date(LIST_AT))
            val known = row.hashesListAtUnix != null
            shown = state(row, 7 * DAY)
            val before = count(title)
            val always = if (known) 0 else lines
            assertEquals("${row.verdict}: exactly 7 days", always, count(R.string.check_lists_old))
            assertEquals("${row.verdict}", if (known) 1 else 0, count(dated))
            shown = state(row, 7 * DAY + 1)
            assertEquals("${row.verdict} ${row.failure}", lines, count(R.string.check_lists_old))
            assertEquals("${row.verdict}: the same title", before, count(title))
            assertEquals("${row.verdict}", if (known) 1 else 0, count(dated))
        }
    }

    @Test
    fun a_card_of_a_list_dated_after_the_clock_says_so() {
        val row = scanRow(pkg)
        assertFalse(state(row, -2 * DAY).listsOld)
        assertTrue(state(row, -2 * DAY - 1).listsOld)
    }

    @Test
    fun the_list_of_apps_says_it_once_above_and_keeps_its_rows() {
        val rows = listOf(appRow(scanRow("com.example.a"), null))
        val system = rows.map { it.copy(packageName = "com.example.s") }
        val base = AppListState(loaded = true, main = rows, system = system)
        var shown by mutableStateOf(base.copy(hashListAt = LIST_AT, nowMs = at(7 * DAY)))
        rule.setContent { AuroraTheme { AppListScreen(shown) } }
        assertEquals(0, count(R.string.check_lists_old))
        shown = shown.copy(nowMs = at(7 * DAY + 1))
        assertEquals(1, count(R.string.check_lists_old))
        // No list, or nothing stored: the texts of always.
        for (other in listOf(shown.copy(hashListAt = null), shown.copy(main = emptyList(), system = emptyList()))) {
            shown = other
            assertEquals(0, count(R.string.check_lists_old))
        }
    }

    @Test
    fun both_models_ask_the_clock_when_visible_and_every_minute() =
        runTest {
            var now = at(6 * DAY)
            val dispatcher = UnconfinedTestDispatcher(testScheduler)
            val row = scanRow(pkg)
            val list =
                AppListViewModel(
                    flowOf(Settings(appScanEnabled = true)),
                    flowOf(listOf(row)),
                    flowOf(emptyList()),
                    dispatcher,
                    hashListAt = MutableStateFlow(LIST_AT),
                    clock = { now },
                )
            val card =
                AppDetailViewModel(
                    AppDetailSources(
                        row = { flowOf(row) },
                        trust = flowOf(emptyList()),
                        settings = flowOf(Settings(appScanEnabled = true)),
                        capabilities = { ActiveCapabilities(null, null, null) },
                        facts = { _, _ -> null },
                        trackers = { emptyMap() },
                        trustApp = {},
                        untrustApp = {},
                        cancelAlert = {},
                        scan = { _, _ -> 0 },
                        clock = { now },
                        hashListAt = flowOf(LIST_AT),
                    ),
                    dispatcher,
                )
            // Closed even if the row fails: a ticker left in the test's scheduler would never let it end.
            try {
                card.show(pkg)
                val old = { listOf(list.state.value.listsOld, card.state.value.listsOld) }
                list.visible(true)
                card.visible(true)
                assertEquals(listOf(false, false), old())
                now = at(7 * DAY + 1)
                testScheduler.advanceTimeBy(MINUTE_MS + 1)
                assertEquals(listOf(true, true), old())
                list.visible(false)
                card.visible(false)
                now = at(6 * DAY)
                testScheduler.advanceTimeBy(5 * MINUTE_MS)
                assertEquals("hidden, nobody asks", listOf(true, true), old())
                list.visible(true)
                card.visible(true)
                assertEquals("the card and the list are not kept old", listOf(false, false), old())
            } finally {
                list.close()
                card.close()
            }
        }

    private companion object {
        const val DAY = 24L * 60 * 60
        const val MINUTE_MS = 60_000L
    }
}
