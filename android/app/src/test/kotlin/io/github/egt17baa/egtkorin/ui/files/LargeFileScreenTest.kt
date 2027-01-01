// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What a large file that waits for its turn says on its sheet, and how the module counts them. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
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

    @Test
    fun the_module_counts_the_ones_that_wait() {
        val res = context.resources
        assertEquals("Queda 1 archivo grande por revisar", filesGapLine(res, FilesGap.LARGE_PENDING, 1))
        assertEquals("Quedan 3 archivos grandes por revisar", filesGapLine(res, FilesGap.LARGE_PENDING, 3))
        val other = context.getString(R.string.files_gap_some_unanalysed)
        assertEquals(other, filesGapLine(res, FilesGap.SOME_UNANALYSED, 3))
    }
}
