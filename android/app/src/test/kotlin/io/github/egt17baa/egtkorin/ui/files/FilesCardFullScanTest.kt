// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The card's line about the last complete pass says «Sin coincidencias» only when the module
 * protects now (no gap of any kind) and that pass ran at the current, known analyzer version; otherwise it gives the
 * date and the count, and no positive word.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FilesCardFullScanTest {
    @get:Rule
    val rule = createComposeRule()

    private val current = FILES_PROTECTING.copy(lastFullFound = 0, lastCompleteFullVersion = 1)

    private fun noMatchWords(files: FilesModuleState): Int {
        rule.setContent {
            AuroraTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    FilesModuleCard(FilesTabState(files), FilesTabActions())
                }
            }
        }
        val dated = rule.onAllNodesWithText("Último análisis completo", substring = true).fetchSemanticsNodes()
        assertEquals("the date and the count are always there", 1, dated.size)
        return rule.onAllNodesWithText("Sin coincidencias", substring = true).fetchSemanticsNodes().size
    }

    @Test
    fun a_pass_of_an_older_analyzer_version_says_no_positive_word() =
        assertEquals(0, noMatchWords(current.copy(lastCompleteFullVersion = 0)))

    @Test
    fun a_pass_at_the_current_version_with_the_module_protecting_says_no_matches() =
        assertEquals(
            1,
            noMatchWords(current),
        )

    @Test
    fun a_row_not_yet_compared_with_the_list_installed_now_hides_the_word() =
        assertEquals(0, noMatchWords(current.copy(rowListTimes = setOf(1_600_000_000))))

    @Test
    fun a_weekly_pass_overdue_hides_the_word() {
        val old = FILES_NOW.wallMs - 9 * 86_400_000L
        assertEquals(0, noMatchWords(current.copy(lastFullDoneMs = old, lastCompleteFullMs = old)))
    }

    /**
     * The card never says the bare «Sin coincidencias»: no note is beside it, so the line says what the word covers.
     * I-3: while files read empty are stored, it also counts them.
     */
    @Test
    fun the_word_is_never_bare_and_files_read_empty_are_counted() {
        var files by mutableStateOf(current.copy(readEmpty = 2))
        rule.setContent {
            AuroraTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    FilesModuleCard(FilesTabState(files), FilesTabActions())
                }
            }
        }

        fun exact(text: String) = rule.onAllNodesWithText(text).fetchSemanticsNodes().size
        assertEquals("the bare word, with two files read empty", 0, exact("Sin coincidencias"))
        assertEquals(1, exact("Sin coincidencias en lo analizado · 2 archivos leídos vacíos"))
        files = current.copy(readEmpty = 1)
        rule.waitForIdle()
        assertEquals("the bare word, with one file read empty", 0, exact("Sin coincidencias"))
        assertEquals(1, exact("Sin coincidencias en lo analizado · 1 archivo leído vacío"))
        files = current
        rule.waitForIdle()
        assertEquals("the bare word, with no file read empty", 0, exact("Sin coincidencias"))
        assertEquals("no file read empty: no count", 1, exact("Sin coincidencias en lo analizado"))
        assertEquals(1, rule.onAllNodesWithText("en lo analizado", substring = true).fetchSemanticsNodes().size)
        // The two lines have one condition: where one is not shown, neither is the other.
        files = current.copy(readEmpty = 2, lastCompleteFullVersion = 0)
        rule.waitForIdle()
        assertEquals(0, rule.onAllNodesWithText("Sin coincidencias", substring = true).fetchSemanticsNodes().size)
    }
}
