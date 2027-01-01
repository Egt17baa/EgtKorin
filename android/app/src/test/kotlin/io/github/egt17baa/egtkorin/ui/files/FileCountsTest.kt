// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import android.text.format.Formatter
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What the file screens say of 0, 1 and 2 of something, in one language. */
@Suppress("LongParameterList") // One list per sentence.
class FileCounts(
    val examined: List<String>,
    val picked: List<String>,
    val last: List<String>,
    /** Of 1 and 2: with none, the card says something else. */
    val found: List<String>,
    val folders: List<String>,
    val quarantine: List<String>,
    val noMatch: List<String>,
)

/** Every sentence with a number agrees with it. */
@RunWith(RobolectricTestRunner::class)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class FileCountsTest(
    private val say: FileCounts,
) {
    @get:Rule
    val rule = createComposeRule()

    private var content by mutableStateOf<@Composable () -> Unit>({})

    private fun assertSays(
        text: String,
        screen: @Composable () -> Unit,
    ) {
        if (shown) content = screen else show(screen)
        rule.waitForIdle()
        assertEquals(text, 1, rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().size)
    }

    private var shown = false

    private fun show(screen: @Composable () -> Unit) {
        shown = true
        content = screen
        rule.setContent { AuroraTheme { content() } }
    }

    private fun tab(files: FilesModuleState): @Composable () -> Unit =
        {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                FilesModuleCard(FilesTabState(files), FilesTabActions())
            }
        }

    @Test
    fun the_full_scan_counts_its_files() {
        val date = Formats.dateTime(FILES_PROTECTING.lastFullDoneMs!!)
        for (n in 0..2) {
            assertSays(say.examined[n], tab(FILES_PROTECTING.copy(fullRunning = true, fullExamined = n)))
            assertSays(say.last[n].format(date), tab(FILES_PROTECTING.copy(fullExamined = n)))
        }
        for (n in 1..2) assertSays(say.found[n - 1], tab(FILES_PROTECTING.copy(lastFullFound = n)))
    }

    @Test
    fun the_folders_over_the_limit_are_counted() {
        for (n in 1..2) assertSays(say.folders[n - 1], tab(FILES_PROTECTING.copy(overflowFolders = n)))
    }

    @Test
    fun the_quarantine_counts_its_files() {
        val size = Formatter.formatShortFileSize(ApplicationProvider.getApplicationContext<Context>(), 2048)
        for (n in 0..2) {
            val held = FILES_PROTECTING.copy(quarantine = FILES_PROTECTING.quarantine.copy(count = n, bytes = 2048))
            assertSays(say.quarantine[n].format(size), tab(held))
        }
    }

    @Test
    fun the_list_counts_what_it_does_not_show() {
        for (n in 1..2) assertSays(say.noMatch[n - 1]) { FilesScreen(FilesListState(loaded = true, noMatch = n)) }
    }

    /** By the files that came, not by the analysed ones: «1 de 2 archivos». */
    @Test
    fun the_picked_files_are_counted_by_how_many_came() {
        for ((n, pair) in listOf(0 to 1, 0 to 2, 1 to 2).withIndex()) {
            val state = PickedResultState(analysed = pair.first, total = pair.second)
            assertSays(say.picked[n]) { PickedResultScreen(state) }
        }
    }
}

@Config(sdk = [35], qualifiers = "es")
class FileCountsSpanishTest :
    FileCountsTest(
        FileCounts(
            examined = listOf("0 archivos revisados", "1 archivo revisado", "2 archivos revisados"),
            picked =
                listOf("0 de 1 archivo analizado", "0 de 2 archivos analizados", "1 de 2 archivos analizados"),
            last =
                listOf("0 archivos examinados.", "1 archivo examinado.", "2 archivos examinados.")
                    .map { "Último análisis completo: %s, $it" },
            found =
                listOf(
                    "Encontró 1 archivo con coincidencia o riesgo.",
                    "Encontró 2 archivos con coincidencia o riesgo.",
                ),
            folders =
                listOf(
                    "Otra carpeta solo se revisa cada 15 minutos.",
                    "Otras 2 carpetas solo se revisan cada 15 minutos.",
                ),
            quarantine = listOf("0 archivos, %s", "1 archivo, %s", "2 archivos, %s"),
            noMatch =
                listOf(
                    "1 archivo sin coincidencias no se muestra en la lista.",
                    "2 archivos sin coincidencias no se muestran en la lista.",
                ),
        ),
    )

@Config(sdk = [35], qualifiers = "en")
class FileCountsEnglishTest :
    FileCountsTest(
        FileCounts(
            examined = listOf("0 files examined", "1 file examined", "2 files examined"),
            picked = listOf("0 of 1 file analysed", "0 of 2 files analysed", "1 of 2 files analysed"),
            last =
                listOf("0 files examined.", "1 file examined.", "2 files examined.").map { "Last full scan: %s, $it" },
            found = listOf("It found 1 file with a match or a risk.", "It found 2 files with a match or a risk."),
            folders =
                listOf(
                    "1 more folder is only checked every 15 minutes.",
                    "2 more folders are only checked every 15 minutes.",
                ),
            quarantine = listOf("0 files, %s", "1 file, %s", "2 files, %s"),
            noMatch =
                listOf("1 file with no match is not listed.", "2 files with no match are not listed."),
        ),
    )
