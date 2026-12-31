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
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A level says nothing of a comparison that was not made: with no hash list, or with another one than the installed,
 * the details of an app and the list of apps say so. The level stays: it comes from what the app declares.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h4000dp")
class AppsListGapTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val pkg = "com.example.app"
    private val none = R.string.apps_shield_no_hash_list
    private val another = R.string.apps_shield_not_rematched

    private fun count(id: Int): Int {
        rule.waitForIdle()
        return rule.onAllNodesWithText(context.getString(id)).fetchSemanticsNodes().size
    }

    private fun gaps() = count(none) to count(another)

    private fun state(
        row: AppScanResultEntity,
        installed: Long?,
        whole: ListWhole = ListWhole.WHOLE,
    ) = AppDetailState(
        packageName = pkg,
        loaded = true,
        row = row,
        enabled = true,
        nowMs = LIST_AT * 1000,
        hashListAt = installed,
        hashListRead = true,
        hashListWhole = whole,
    )

    @Test
    fun the_details_say_it_under_the_level_which_stays() {
        var shown by mutableStateOf(state(scanRow(pkg), LIST_AT))
        rule.setContent { AuroraTheme { AppDetailScreen(shown, pkg) } }
        for (level in listOf(AppVerdict.LOW, AppVerdict.MEDIUM, AppVerdict.HIGH, AppVerdict.NOT_RATED)) {
            val row = scanRow(pkg, level)
            val title = verdictTitle(appRow(row, null))
            shown = state(row, LIST_AT)
            assertEquals("$level: compared with the installed list", 0 to 0, gaps())
            assertEquals(1, count(title))
            shown = state(row, null)
            assertEquals("$level: no list", 1 to 0, gaps())
            assertEquals(1, count(title))
            shown = state(row, LIST_AT + 1)
            assertEquals("$level: another list", 0 to 1, gaps())
            assertEquals(1, count(title))
            shown = state(row.copy(hashesListAtUnix = null), LIST_AT)
            assertEquals("$level: with none", 0 to 1, gaps())
        }
    }

    @Test
    fun the_details_do_not_say_it_where_there_is_no_level_or_it_is_said_already() {
        val known = scanRow(pkg, AppVerdict.KNOWN_MALWARE)
        val failed = scanRow(pkg, AppVerdict.UNSCANNED, ScanStatus.FAILED, failure = ScanFailure.FILE_UNREADABLE)
        for (row in listOf(known, failed)) {
            for (installed in listOf(null, LIST_AT + 1)) assertNull(state(row, installed).listGap)
        }
        // The reason of the incomplete analysis is already that there was no list.
        val without =
            scanRow(pkg, AppVerdict.LOW, ScanStatus.PARTIAL, failure = ScanFailure.NO_HASH_LIST)
                .copy(hashesListAtUnix = null)
        assertNull(state(without, null).listGap)
        assertEquals(AppsListGap.NOT_REMATCHED, state(without, LIST_AT).listGap)
        assertNull("not read yet", state(scanRow(pkg), null).copy(hashListRead = false).listGap)
    }

    private fun listModel(
        rows: Flow<List<AppScanResultEntity>>,
        installed: Flow<Long?>,
        dispatcher: CoroutineDispatcher,
        whole: Flow<ListWhole> = flowOf(ListWhole.WHOLE),
    ) = AppListViewModel(
        flowOf(Settings(appScanEnabled = true)),
        rows,
        flowOf(emptyList()),
        dispatcher,
        hashListAt = installed,
        clock = { LIST_AT * 1000 },
        hashListWhole = whole,
    )

    @Test
    fun the_list_of_apps_says_it_once_above() =
        runTest {
            val rows = MutableStateFlow(listOf(scanRow("com.example.a"), scanRow("com.example.b", system = true)))
            val installed = MutableStateFlow<Long?>(LIST_AT)
            val model = listModel(rows, installed, UnconfinedTestDispatcher(testScheduler))
            var shown by mutableStateOf(model.state.value)
            rule.setContent { AuroraTheme { AppListScreen(shown) } }
            assertEquals("compared with the installed list", 0 to 0, gaps())

            installed.value = null
            shown = model.state.value
            assertEquals("no list", 1 to 0, gaps())

            installed.value = LIST_AT + 1
            shown = model.state.value
            assertEquals("another list", 0 to 1, gaps())

            rows.value = rows.value.map { it.copy(hashesListAtUnix = LIST_AT + 1) }
            shown = model.state.value
            assertEquals("compared again", 0 to 0, gaps())

            // A failed row has no level, and says why on its own.
            val failed = scanRow("com.example.c", AppVerdict.UNSCANNED, ScanStatus.FAILED).copy(hashesListAtUnix = null)
            rows.value = rows.value + failed
            shown = model.state.value
            assertEquals(0 to 0, gaps())

            rows.value = emptyList()
            installed.value = null
            shown = model.state.value
            assertEquals("no app, nothing to compare", 0 to 0, gaps())
            model.close()
        }

    private val marks =
        mapOf(
            ListWhole.WHOLE to null,
            ListWhole.INCOMPLETE to R.string.hash_list_incomplete,
            ListWhole.NOT_KNOWN to R.string.hash_list_not_known,
        )

    /** A list that did not come out whole, or nobody knows: under the level, which stays, and after the other two. */
    @Test
    fun the_details_say_that_the_list_came_out_incomplete() {
        assertEquals(ListWhole.entries.toSet(), marks.keys)
        var shown by mutableStateOf(state(scanRow(pkg), LIST_AT))
        rule.setContent { AuroraTheme { AppDetailScreen(shown, pkg) } }
        for ((whole, said) in marks) {
            shown = state(scanRow(pkg), LIST_AT, whole)
            for (text in marks.values.filterNotNull()) assertEquals("$whole", if (text == said) 1 else 0, count(text))
            assertEquals(1, count(verdictTitle(appRow(scanRow(pkg), null))))
            assertEquals(AppsListGap.NO_HASH_LIST, state(scanRow(pkg), null, whole).listGap)
            assertEquals(AppsListGap.NOT_REMATCHED, state(scanRow(pkg), LIST_AT + 1, whole).listGap)
            assertNull(state(scanRow(pkg, AppVerdict.KNOWN_MALWARE), LIST_AT, whole).listGap)
        }
    }

    @Test
    fun the_list_of_apps_says_once_above_that_the_list_came_out_incomplete() =
        runTest {
            val whole = MutableStateFlow(ListWhole.WHOLE)
            val rows = MutableStateFlow(listOf(scanRow("com.example.a"), scanRow("com.example.b")))
            val model = listModel(rows, flowOf(LIST_AT), UnconfinedTestDispatcher(testScheduler), whole)
            var shown by mutableStateOf(model.state.value)
            rule.setContent { AuroraTheme { AppListScreen(shown) } }
            for ((now, said) in marks) {
                whole.value = now
                shown = model.state.value
                for (text in marks.values.filterNotNull()) assertEquals("$now", if (text == said) 1 else 0, count(text))
            }
            model.close()
        }

    @Test
    fun the_details_follow_the_installed_list_and_say_nothing_before_it_is_read() =
        runTest {
            val installed = MutableSharedFlow<Long?>()
            val model =
                AppDetailViewModel(
                    AppDetailSources(
                        row = { flowOf(scanRow(pkg)) },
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
                        hashListAt = installed,
                        hashListWhole = flowOf(ListWhole.WHOLE),
                    ),
                    UnconfinedTestDispatcher(testScheduler),
                )
            model.show(pkg)
            assertEquals(
                pkg,
                model.state.value.row
                    ?.packageName,
            )
            assertNull("not read yet", model.state.value.listGap)
            installed.emit(null)
            assertEquals(AppsListGap.NO_HASH_LIST, model.state.value.listGap)
            installed.emit(LIST_AT + 1)
            assertEquals(AppsListGap.NOT_REMATCHED, model.state.value.listGap)
            installed.emit(LIST_AT)
            assertNull(model.state.value.listGap)
            model.close()
        }
}
