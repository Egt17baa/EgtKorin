// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LookEnd
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What a large file that waits for its turn says on its sheet, and how the module counts them. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w411dp-h3000dp")
class LargeFileScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()

    private fun count(text: Int): Int {
        rule.waitForIdle()
        return rule.onAllNodesWithText(context.getString(text), substring = true).fetchSemanticsNodes().size
    }

    /** «Análisis parcial» and what it waits for, under it; never among what could not be seen, where nothing is. */
    @Test
    fun a_file_that_waits_says_what_for_and_never_that_something_failed() {
        val part = storedRow("/sdcard/Download/a.zip", status = FileStatus.PARTIAL)
        var row by mutableStateOf(part.copy(issues = listOf("large_waiting")))
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(
                        path = row.path,
                        loaded = true,
                        row = row,
                        analyzerVersion = row.analyzerVersion,
                        hashListAt = row.hashesListAtUnix,
                        nowMs = row.hashesListAtUnix!! * 1000,
                    ),
                )
            }
        }
        assertEquals(1, count(R.string.files_verdict_partial))
        assertEquals(1, count(R.string.files_large_waiting))
        assertEquals(0, count(R.string.files_detail_not_seen))

        row = part.copy(issues = listOf("large_media_hash_only"))
        assertEquals(1, count(R.string.files_detail_not_seen))
        assertEquals(1, count(R.string.files_large_media_hash_only))
        assertEquals(0, count(R.string.files_hash_only_format))

        row = part.copy(verdict = FileVerdict.KNOWN_MALWARE, issues = listOf("large_waiting"))
        assertEquals("a known match waits for nothing", 0, count(R.string.files_large_waiting))
        assertEquals(0, count(R.string.files_detail_not_seen))
    }

    /** «Mirar ahora», with what it costs, only beside a file that waits to be read inside. */
    @Test
    fun a_file_that_waits_can_be_looked_at_now() {
        val part = storedRow("/sdcard/Download/a.zip", status = FileStatus.PARTIAL)
        val waiting = part.copy(issues = listOf("large_waiting"))
        var state by mutableStateOf(FileDetailState(path = waiting.path, loaded = true, row = waiting))
        var looks = 0
        var cancels = 0
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(state, FileDetailActions(onLook = { looks++ }, onCancelLook = { cancels++ }))
            }
        }
        assertEquals(1, count(R.string.files_large_look_now_battery))
        rule.onNodeWithText("Mirar ahora").performClick()
        assertEquals(1, looks)
        for (row in listOf(
            waiting.copy(verdict = FileVerdict.KNOWN_MALWARE),
            part.copy(issues = listOf("large_media_hash_only")),
            part.copy(issues = listOf("large_not_compared"), sha256 = null),
            part.copy(issues = listOf("time_limit")),
        )) {
            state = state.copy(row = row, look = LargeLook(row.path))
            assertEquals("${row.issues}", 0, count(R.string.files_large_look_now))
            assertEquals("${row.issues}", 0, count(R.string.files_large_progress_title))
        }

        state = state.copy(row = waiting)
        assertEquals(1, count(R.string.files_large_progress_title))
        assertEquals(0, count(R.string.files_large_look_now))
        rule.onAllNodesWithText("de dentro mirado", substring = true).assertCountEquals(0)
        state = state.copy(look = LargeLook(waiting.path, examined = 3))
        rule.onNodeWithText("3 archivos de dentro mirados").assertExists()
        assertEquals(1, count(R.string.files_verdict_partial))
        rule.onNodeWithText("Cancelar").performClick()
        assertEquals(1, cancels)

        state = state.copy(look = LargeLook("/sdcard/Download/b.zip"))
        assertEquals("of another file", 1, count(R.string.files_large_look_now))
    }

    /** Left before its end it says why, and no reason is made up. */
    @Test
    fun a_look_that_was_left_says_why() {
        val row = storedRow("/a.zip", status = FileStatus.PARTIAL).copy(issues = listOf("large_waiting"))
        var end by mutableStateOf(LookEnd.OTHER)
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(FileDetailState(row.path, true, row, look = LargeLook(row.path, 3, end)))
            }
        }
        val whys =
            mapOf(
                LookEnd.OTHER to null,
                LookEnd.CANCELLED to R.string.files_large_cancelled,
                LookEnd.UNPLUGGED to R.string.files_large_paused_unplugged,
                LookEnd.HOT to R.string.files_large_paused_heat,
                LookEnd.SAVER to R.string.files_large_paused_saver,
            )
        for ((now, why) in whys) {
            end = now
            whys.values.filterNotNull().forEach { assertEquals("$now", if (it == why) 1 else 0, count(it)) }
            val next = if (now == LookEnd.CANCELLED) 0 else 1
            assertEquals("$now", next, count(R.string.files_large_paused_next))
            assertEquals("$now", 1, count(R.string.files_large_look_now))
        }
    }

    @Test
    fun the_module_counts_the_ones_that_wait() {
        val res = context.resources
        assertEquals("Queda 1 archivo grande por revisar", filesGapLine(res, FilesGap.LARGE_PENDING, 1))
        assertEquals("Quedan 3 archivos grandes por revisar", filesGapLine(res, FilesGap.LARGE_PENDING, 3))
        val other = context.getString(R.string.files_gap_some_unanalysed)
        assertEquals(other, filesGapLine(res, FilesGap.SOME_UNANALYSED, 3))
    }
}
