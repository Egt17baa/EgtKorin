// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The list row of a file read empty: a no-match, not complete, `read_empty` its only issue. */
internal fun readEmptyRow(name: String): FileRow =
    fileRow(
        storedRow("/sdcard/Download/$name", FileVerdict.NO_MATCH, FileStatus.PARTIAL)
            .copy(issues = listOf("read_empty")),
    )

/**
 * D-4: how the files read empty are shown. Never among the failures, never titled
 * «Análisis parcial»; one counted line, last, opens their list; their text says to restart the phone
 * before deleting one that should have content.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FilesReadEmptyScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val calls = mutableListOf<String>()
    private val sha = "ab".repeat(32)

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
     * D-4: the files read empty are one counted line, placed last, that opens their list; each
     * is titled «Leído vacío», never «Análisis parcial», and opens its sheet like any row.
     */
    @Test
    fun files_read_empty_are_one_counted_line_placed_last_that_opens_their_list() {
        val failure = fileRow(storedRow("/sdcard/Download/b.zip", FileVerdict.NO_MATCH, FileStatus.PARTIAL))
        val empties = listOf(".nomedia", "vacio.bin").map(::readEmptyRow)
        rule.setContent {
            AuroraTheme {
                FilesScreen(
                    FilesListState(true, rows = listOf(failure), noMatch = 2, pendingAgain = 1, readEmpty = empties),
                    FilesListActions(onOpen = { calls += it }),
                )
            }
        }

        // Whether the lazy list holds a row of a file read empty, composed or not.
        fun listed(name: String): Boolean {
            val row = hasContentDescription("$name. Leído vacío. Download")
            return runCatching { rule.onNode(hasScrollToNodeAction()).performScrollToNode(row) }.isSuccess
        }
        assertFalse("closed: no file read empty is listed", listed(".nomedia") || listed("vacio.bin"))
        val line = lazy("2 archivos leídos vacíos", substring = true)
        // Placed last: below the «Sin coincidencias» count and the files that wait for a read.
        val top = line.fetchSemanticsNode().boundsInRoot.top
        val waiting = "Hay archivos pendientes de analizar de nuevo con la versión actual de EgtKorin"
        for (above in listOf("2 archivos sin coincidencias no se muestran en la lista.", waiting)) {
            val node = rule.onNodeWithText(above).fetchSemanticsNode()
            assertTrue("$above is not above the line", node.boundsInRoot.top < top)
        }
        line.assertHeightIsAtLeast(48.dp).performClick()
        for (name in listOf(".nomedia", "vacio.bin")) {
            val row = hasContentDescription("$name. Leído vacío. Download")
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(row)
            rule.onNode(row).assertHeightIsAtLeast(48.dp)
        }
        rule.onNode(hasContentDescription("vacio.bin. Leído vacío. Download")).performClick()
        assertEquals(listOf("/sdcard/Download/vacio.bin"), calls)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("2 archivos leídos vacíos", substring = true))
        rule.onNodeWithText("2 archivos leídos vacíos", substring = true).performClick()
        assertFalse("closed again", listed(".nomedia") || listed("vacio.bin"))
    }

    /**
     * Re-review m-6: the counted line opens its list in place, so it says so: TalkBack hears whether the list
     * is open (its state) and can open or close it (expand and collapse); no «›», which elsewhere opens a screen.
     */
    @Test
    fun the_line_of_files_read_empty_says_whether_its_list_is_open_and_shows_no_chevron() {
        val empties = listOf(".nomedia", "vacio.bin").map(::readEmptyRow)
        rule.setContent { AuroraTheme { FilesScreen(FilesListState(true, readEmpty = empties)) } }

        fun state(value: String) = SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, value)
        val expand = SemanticsMatcher.keyIsDefined(SemanticsActions.Expand)
        val collapse = SemanticsMatcher.keyIsDefined(SemanticsActions.Collapse)
        val label = "2 archivos leídos vacíos"

        lazy(label, substring = true).assert(state("Lista cerrada")).assert(expand).assert(!collapse)
        assertEquals("no chevron of another screen", 0, count("›"))
        assertEquals("the glyph is not read out", 0, count("▾"))
        rule.onNodeWithText(label, substring = true).performSemanticsAction(SemanticsActions.Expand)

        lazy(label, substring = true).assert(state("Lista abierta")).assert(collapse).assert(!expand)
        val row = hasContentDescription(".nomedia. Leído vacío. Download")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(row)
        lazy(label, substring = true).performSemanticsAction(SemanticsActions.Collapse)

        lazy(label, substring = true).assert(state("Lista cerrada"))
        val listed = runCatching { rule.onNode(hasScrollToNodeAction()).performScrollToNode(row) }.isSuccess
        assertFalse("closed again", listed)
    }

    /** One file read empty is counted in the singular; with none there is no line. */
    @Test
    fun the_line_of_files_read_empty_counts_one_and_is_absent_with_none() {
        var state by mutableStateOf(FilesListState(loaded = true, readEmpty = listOf(readEmptyRow(".nomedia"))))
        rule.setContent { AuroraTheme { FilesScreen(state) } }

        lazy("1 archivo leído vacío", substring = true)
        assertEquals("a file read empty was examined", 0, count("Todavía no se ha examinado ningún archivo."))
        state = FilesListState(loaded = true)
        rule.waitForIdle()
        assertEquals(0, count("leído vacío"))
        assertEquals(0, count("leídos vacíos"))
        lazy("Todavía no se ha examinado ningún archivo.")
    }

    /**
     * D-4: the sheet of a file read empty is titled «Leído vacío» and says once what was read
     * and to restart the phone before deleting it; it is never «Análisis parcial» and has no «Lo que no se pudo ver».
     */
    @Test
    fun the_sheet_of_a_file_read_empty_says_what_was_read_and_to_restart_first() {
        val row =
            storedRow("/sdcard/Download/.nomedia", FileVerdict.NO_MATCH, FileStatus.PARTIAL, sha256 = sha)
                .copy(issues = listOf("read_empty"))
        rule.setContent { AuroraTheme { FileDetailScreen(FileDetailState(path = row.path, loaded = true, row = row)) } }

        val said =
            "EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de " +
                "su contenido. Si debería tener contenido, reinicia el móvil antes de borrarlo, subirlo o compartirlo."
        assertEquals(1, count("Leído vacío", substring = false))
        assertEquals("said once", 1, count(said))
        for (never in listOf("Análisis parcial", "Lo que no se pudo ver", "Sin coincidencias", "Mover a cuarentena")) {
            assertEquals(never, 0, count(never))
        }
    }

    /** A read of 0 bytes beside a failure is that failure's row: «Análisis parcial», both said. */
    @Test
    fun the_sheet_of_a_failure_that_also_read_empty_stays_a_partial_analysis() {
        val row =
            storedRow("/sdcard/Download/x.bin", FileVerdict.NO_MATCH, FileStatus.PARTIAL, sha256 = sha)
                .copy(issues = listOf("read_empty", "time_limit"))
        rule.setContent { AuroraTheme { FileDetailScreen(FileDetailState(path = row.path, loaded = true, row = row)) } }

        assertEquals(1, count("Análisis parcial", substring = false))
        assertEquals(0, count("Leído vacío", substring = false))
        lazy("Lo que no se pudo ver")
        lazy("EgtKorin leyó este archivo vacío (0 bytes)", substring = true)
    }
}
