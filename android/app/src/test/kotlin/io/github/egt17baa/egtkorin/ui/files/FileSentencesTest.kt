// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.FileDecision
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.assertReadNext
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.reach
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** What the file screens must say in one language, word for word. */
@Suppress("LongParameterList") // One value per sentence.
class FileSentences(
    val noMatch: String,
    /** Under every «Sin coincidencias» of a file. */
    val unknownFormat: String,
    val noMatchInWhatWasAnalysed: String,
    val fourGb: String,
    /** Right behind [fourGb], in the honest limit. */
    val shield: String,
    val pdfLimit: String,
    val shownEmpty: String,
    val readEmpty: String,
    val reasons: String,
    val pdfForms: String,
    val officeMacros: String,
)

private val SPANISH =
    FileSentences(
        noMatch = "Sin coincidencias",
        unknownFormat = "Si guarda otros archivos dentro en un formato que EgtKorin no conoce, no los ha mirado.",
        noMatchInWhatWasAnalysed = "Sin coincidencias en lo analizado",
        fourGb = "de los de más de 4 GB, solo el nombre. ",
        shield =
            "Tener archivos de esos formatos, o de uno que EgtKorin no conoce, no cambia por sí solo el estado: el " +
                "escudo puede decir «Protección activa» sin que EgtKorin haya mirado lo que llevan dentro.",
        pdfLimit = "En un PDF, EgtKorin solo busca JavaScript",
        shownEmpty =
            "Si un archivo que acabas de guardar con otra app se ve vacío, reinicia el móvil antes de borrarlo, " +
                "subirlo o compartirlo: Android puede mostrar vacío un archivo que no lo está, y una app que revisa " +
                "archivos, como EgtKorin, puede causarlo.",
        readEmpty =
            "EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de su " +
                "contenido. Si debería tener contenido, reinicia el móvil antes de borrarlo, subirlo o compartirlo.",
        reasons = "Motivos",
        pdfForms =
            "Muchos formularios legítimos usan JavaScript. Si no esperabas este archivo, no lo abras.",
        officeMacros =
            "Muchas plantillas y hojas de cálculo legítimas usan macros. Si no esperabas este archivo, no lo abras " +
                "ni actives las macros.",
    )

private val ENGLISH =
    FileSentences(
        noMatch = "No matches",
        unknownFormat =
            "If it holds other files inside in a format EgtKorin does not know, it has not looked at them.",
        noMatchInWhatWasAnalysed = "No matches in what was analysed",
        fourGb = "for files larger than 4 GB, only the name. ",
        shield =
            "Having files in those formats, or in one EgtKorin does not know, does not by itself change the status: " +
                "the shield may say “Protection on” although EgtKorin has not looked at what is inside them.",
        pdfLimit = "In a PDF, EgtKorin only looks for JavaScript",
        shownEmpty =
            "If a file you have just saved with another app looks empty, restart the phone before you delete, " +
                "upload or share it: Android may show as empty a file that is not, and an app that checks files, " +
                "such as EgtKorin, can cause it.",
        readEmpty =
            "EgtKorin read this file as empty (0 bytes), so it could not analyse anything in it and knows nothing " +
                "about its content. If it should have content, restart the phone before you delete, upload or share " +
                "it.",
        reasons = "Reasons",
        pdfForms =
            "Many legitimate forms use JavaScript. If you were not expecting this file, do not open it.",
        officeMacros =
            "Many legitimate templates and spreadsheets use macros. If you were not expecting this file, do not " +
                "open it or enable the macros.",
    )

/**
 * Counsel's sentences on the file screens, each where the person reads the result, on a small phone with the largest
 * letter: there, whole, and read in their order. One subclass per language.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class FileSentencesTest(
    private val say: FileSentences,
) {
    @get:Rule
    val rule = createComposeRule()

    private val resources = ApplicationProvider.getApplicationContext<android.content.Context>().resources
    private val listAt = 1_700_000_000L

    /** One file: what its two cards are made of. */
    private class Case(
        val verdict: FileVerdict,
        val status: FileStatus = FileStatus.COMPLETE,
        val findings: List<FileFinding> = emptyList(),
        val issues: List<String> = emptyList(),
        val apk: Boolean = false,
    )

    /** The sheet of a stored file. */
    @Composable
    private fun Sheet(case: Case) {
        val row =
            storedRow("/sdcard/Download/a.bin", case.verdict, case.status).copy(
                findings = case.findings,
                issues = case.issues,
                apkRisk = "MEDIUM".takeIf { case.apk },
                apkReasons = listOf("OVERLAY").takeIf { case.apk }.orEmpty(),
            )
        val now = listAt * 1000
        FileDetailScreen(FileDetailState(row.path, true, row, hashListAt = listAt, analyzerVersion = 1, nowMs = now))
    }

    /** The card of a chosen or shared file. */
    @Composable
    private fun Picked(case: Case) {
        val risk = Risk(RiskLevel.MEDIUM, null, listOf(RiskReason.OVERLAY)).takeIf { case.apk }
        val hash = FileHash(true, "ab".repeat(32), 1_024, null, true, 0, nameRuleRan = true)
        val scan = FileScanOutcome(hash, null, null, emptyList(), risk)
        val decision = FileDecision(case.status, case.verdict, case.findings, case.issues)
        val result = PickedResult(Uri.parse("content://docs/1"), "a.bin", scan, decision, false)
        PickedResultScreen(PickedResultState(total = 1, analysed = 1, results = listOf(result)))
    }

    /** [check] on each of the two cards of [case]. */
    private fun onBothCards(
        case: Case,
        check: () -> Unit,
    ) {
        var picked by mutableStateOf(false)
        rule.setContent { AuroraTheme { if (picked) Picked(case) else Sheet(case) } }
        check()
        picked = true
        rule.waitForIdle()
        check()
    }

    private fun showTab(files: FilesModuleState) =
        rule.setContent {
            AuroraTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    FilesModuleCard(FilesTabState(files), FilesTabActions())
                }
            }
        }

    @Test
    fun a_result_with_no_match_says_what_was_not_looked_at() =
        onBothCards(Case(FileVerdict.NO_MATCH)) {
            rule.assertWhole(say.unknownFormat)
            rule.assertReadNext(say.noMatch, say.unknownFormat)
        }

    @Test
    fun an_apk_with_reasons_and_no_match_says_it_too() =
        onBothCards(Case(FileVerdict.NO_MATCH, apk = true)) {
            rule.assertWhole(say.unknownFormat)
            rule.assertReadNext(say.noMatch, say.unknownFormat)
        }

    /** Whatever the file: the title is never there without the sentence, and never the sentence under another. */
    @Test
    fun the_sentence_goes_with_the_title_in_every_case() {
        val flags = List(8) { n -> List(3) { (n shr it) and 1 == 1 } }
        val pairs = FileVerdict.entries.flatMap { v -> FileStatus.entries.map { s -> v to s } }
        val titled =
            pairs.flatMap { pair -> flags.map { pair to it } }.count { (pair, flag) ->
                val (apk, empty, old) = flag
                val said = FileTexts.verdictTexts(pair.first, pair.second, apk, empty, old)
                val title = resources.getString(said.title) == say.noMatch
                val notes = said.notes.map { FileTexts.noteText(resources, it, emptyList()) }
                assertEquals("$pair $flag", if (title) 1 else 0, notes.count { say.unknownFormat in it })
                title
            }
        assertEquals("a complete no-match with a list that is not old", 4, titled)
    }

    @Test
    fun the_last_full_pass_says_what_its_word_covers() {
        showTab(FILES_PROTECTING.copy(lastFullFound = 0, lastCompleteFullVersion = 1))
        rule.assertWhole(say.noMatchInWhatWasAnalysed)
        rule.assertSaid(1, say.noMatch)
    }

    @Test
    fun a_file_that_looks_empty_has_its_own_card_after_the_limit_on_pdfs() {
        showTab(FilesModuleState())
        rule.assertWhole(say.shownEmpty)
        rule.assertReadNext(say.pdfLimit, say.shownEmpty)
    }

    /** The formats, then what they do to the shield: before the larger files, which do change it. */
    @Test
    fun the_honest_limit_says_what_the_shield_does_not_count() {
        showTab(FilesModuleState())
        rule.assertWhole(say.fourGb + say.shield)
    }

    @Test
    fun a_file_read_empty_says_to_restart_first() =
        onBothCards(Case(FileVerdict.NO_MATCH, FileStatus.PARTIAL, issues = listOf("read_empty"))) {
            rule.assertWhole(say.readEmpty)
        }

    /** A finding of an entry puts its path behind the text: the sentence is a note of its own, and only once. */
    @Test
    fun a_risk_by_common_content_says_so_once_under_its_reasons() {
        val pdf = listOf("a.pdf", "b.pdf").map { FileFinding("pdf_javascript", it) }
        val office = listOf("c.docm", "d.docm").map { FileFinding("office_macro", it) }
        onBothCards(Case(FileVerdict.RISK, findings = pdf + office)) {
            rule.assertWhole(say.pdfForms)
            rule.assertWhole(say.officeMacros)
            rule.assertReadNext("(d.docm)", say.pdfForms, say.officeMacros)
            rule.assertSaid(1, say.pdfForms)
            rule.assertSaid(1, say.officeMacros)
        }
    }

    @Test
    fun each_note_goes_only_with_its_reason() =
        onBothCards(Case(FileVerdict.RISK, findings = listOf(FileFinding("pdf_javascript", null)))) {
            rule.assertWhole(say.pdfForms)
            rule.assertSaid(0, say.officeMacros)
        }

    /** What many legitimate files have says nothing in favour of one that is in the known-malware list. */
    @Test
    fun a_known_match_has_its_reasons_and_no_note_that_softens_them() {
        val both = listOf("pdf_javascript", "office_macro").map { FileFinding(it, null) }
        onBothCards(Case(FileVerdict.KNOWN_MALWARE, findings = both)) {
            rule.reach(say.reasons)
            val lines = both.map { resources.getString(checkNotNull(FileTexts.findingText(it.code))) }
            rule.assertReadNext(say.reasons, *lines.toTypedArray())
            rule.assertSaid(0, say.pdfForms)
            rule.assertSaid(0, say.officeMacros)
        }
    }

    @Test
    fun the_language_is_the_one_of_the_class() {
        assertEquals(say.reasons, resources.getString(R.string.files_detail_reasons))
    }
}

@Config(sdk = [35], qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class FileSentencesSpanishTest : FileSentencesTest(SPANISH)

@Config(sdk = [35], qualifiers = "en-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class FileSentencesEnglishTest : FileSentencesTest(ENGLISH)
