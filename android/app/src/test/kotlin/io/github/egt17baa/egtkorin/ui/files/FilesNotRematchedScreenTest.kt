// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * GAP-2: a «Sin coincidencias» compared with another hash list than the one installed
 * now (`NOT_REMATCHED`) is never titled nor counted «Sin coincidencias» in the Files tab, with the existing texts only.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FilesNotRematchedScreenTest {
    @get:Rule
    val rule = createComposeRule()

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

    /**
     * Files with no match not yet compared with the hash list installed now are said with the module's existing
     * texts, never counted among the «sin coincidencias»: that they have not been compared with the installed list,
     * or, with none installed, that there is no list to compare with.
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

    private fun wholenessTexts(): Map<ListWhole, String?> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return mapOf(
            ListWhole.WHOLE to null,
            ListWhole.INCOMPLETE to context.getString(R.string.hash_list_incomplete),
            ListWhole.NOT_KNOWN to context.getString(R.string.hash_list_not_known),
        )
    }

    /** A list that did not come out whole, or nobody knows: once above the list, and on each sheet it concerns. */
    @Test
    fun an_incomplete_list_is_said_above_the_list_and_on_the_sheet() {
        val plain = storedRow("/sdcard/Download/a.pdf")
        val threat = storedRow("/sdcard/Download/b.pdf", FileVerdict.KNOWN_MALWARE)
        var whole by mutableStateOf(ListWhole.WHOLE)
        var row by mutableStateOf<FileScanResultEntity?>(null)
        var at by mutableStateOf(plain.hashesListAtUnix)
        rule.setContent {
            AuroraTheme {
                when (val shown = row) {
                    null -> {
                        FilesScreen(
                            FilesListState(
                                loaded = true,
                                noMatch = 3,
                                noHashList = at == null,
                                hashListAt = at,
                                nowMs = plain.hashesListAtUnix!! * 1000,
                                hashListWhole = whole,
                            ),
                        )
                    }

                    else -> {
                        FileDetailScreen(
                            FileDetailState(
                                path = shown.path,
                                loaded = true,
                                row = shown,
                                analyzerVersion = shown.analyzerVersion,
                                hashListAt = at,
                                nowMs = plain.hashesListAtUnix!! * 1000,
                                hashListWhole = whole,
                            ),
                        )
                    }
                }
            }
        }
        val texts = wholenessTexts()

        fun assertSaid(
            what: String,
            said: String?,
        ) {
            rule.waitForIdle()
            for (text in texts.values.filterNotNull()) assertEquals(what, if (text == said) 1 else 0, count(text))
        }
        for ((now, said) in texts) {
            whole = now
            at = plain.hashesListAtUnix
            row = null
            assertSaid("list $now", said)
            row = plain
            assertSaid("sheet $now", said)
            row = threat
            assertSaid("a match is a match $now", null)
            at = null
            row = plain
            assertSaid("no list on the sheet $now", null)
            row = null
            assertSaid("no list above $now", null)
        }
    }

    /**
     * GAP-2: the sheet of a «Sin coincidencias» compared with an older hash list than the one installed now, or with
     * none installed, never says «Sin coincidencias» nor the note that it is not in the list: its first heading is the
     * existing text that files have not been compared with the installed list, or, with none installed (or none
     * readable), the list screen's own text that there is no list (review m2). An APK keeps its level (an analysis at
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
                        nowMs = plain.hashesListAtUnix!! * 1000,
                    ),
                )
            }
        }
        val context = ApplicationProvider.getApplicationContext<Context>()
        val noMatch = context.getString(R.string.files_verdict_no_match)
        val notInList = "EgtKorin no ha encontrado este archivo en su lista de malware conocido"
        val notRematched = context.getString(R.string.files_detail_not_rematched)
        val noList = context.getString(R.string.files_detail_no_hash_list)
        val screen = context.getString(R.string.files_detail_title)
        for (row in listOf(plain, apk)) {
            shown = row
            for (now in listOf(row.hashesListAtUnix!! + 1, null)) {
                installed = now
                rule.waitForIdle()
                assertEquals("${row.path} $now", 0, count(noMatch))
                assertEquals("${row.path} $now", 0, count(notInList))
                val heading = if (now == null) noList else notRematched
                assertEquals("${row.path} $now", listOf(screen, heading), rule.headings().take(2))
            }
        }
        assertEquals(1, count(context.getString(R.string.apps_risk_low)))
        installed = apk.hashesListAtUnix
        rule.waitForIdle()
        assertEquals(1, count(noMatch, substring = false))
        assertEquals(0, count(notRematched))
    }
}
