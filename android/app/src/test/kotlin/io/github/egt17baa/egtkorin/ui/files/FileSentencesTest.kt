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
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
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
import io.github.egt17baa.egtkorin.files.StalkerwareFileAnswer
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.assertReadNext
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.reach
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
    val media: String,
    /** Right behind [media], in the honest limit. */
    val shield: String,
    val pdfLimit: String,
    val shownEmpty: String,
    val readEmpty: String,
    val reasons: String,
    val pdfForms: String,
    val officeMacros: String,
    /** Of the list of spy apps: with its source and date, and with neither. */
    val listed: String,
    val listedAlone: String,
    val notMoved: String,
    val notCompared: String,
    /** The warning before moving or deleting such a file, in its order, and its buttons. */
    val warning: List<String>,
    val keep: String,
    val move: String,
    val delete: String,
    /** On the card of such a file that EgtKorin cannot move. */
    val pickedNotice: String,
)

private val SPANISH =
    FileSentences(
        noMatch = "Sin coincidencias",
        unknownFormat = "Si guarda otros archivos dentro en un formato que EgtKorin no conoce, no los ha mirado.",
        noMatchInWhatWasAnalysed = "Sin coincidencias en lo analizado",
        media = "también de los vídeos, fotos, sonidos y fuentes de más de 256 MB. ",
        shield =
            "Tener archivos de esos, o de un formato que EgtKorin no conoce, no cambia por sí solo el estado: el " +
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
        listed =
            "Este archivo, o uno que lleva dentro, es idéntico a una muestra de una lista pública de apps espía " +
                "(stalkerware). Fuente: Ejemplo. Lista de EgtKorin del %s. Lo dice la lista, que puede tener errores.",
        listedAlone =
            "Este archivo, o uno que lleva dentro, es idéntico a una muestra de una lista pública de apps espía " +
                "(stalkerware). Lo dice la lista, que puede tener errores.",
        notMoved = "EgtKorin no lo ha movido.",
        notCompared = "No comparado con la lista de apps espía",
        warning =
            listOf(
                "Antes de seguir",
                "EgtKorin no sabe quién dejó este archivo ni para qué.",
                "Si crees que alguien lo dejó para vigilarte, esa persona puede notar que ya no está. Si temes por " +
                    "tu seguridad, pide ayuda antes, desde un móvil u ordenador que esa persona no haya podido tocar.",
                "Moverlo o borrarlo puede cambiar o destruir pruebas. Si piensas denunciar, pide consejo antes sobre " +
                    "cómo guardarlas.",
                "Quitar este archivo no asegura que la vigilancia acabe: puede haber una app ya instalada u otras " +
                    "vías, como tus cuentas.",
            ),
        keep = "Dejarlo donde está",
        move = "Mover a cuarentena de todos modos",
        delete = "Borrar de todos modos",
        pickedNotice =
            "Si crees que alguien dejó o envió este archivo para vigilarte, esa persona puede notar que " +
                "lo borras. Si temes por tu seguridad, pide ayuda antes de borrarlo, desde un móvil u " +
                "ordenador que esa persona no haya podido tocar.",
    )

private val ENGLISH =
    FileSentences(
        noMatch = "No matches",
        unknownFormat =
            "If it holds other files inside in a format EgtKorin does not know, it has not looked at them.",
        noMatchInWhatWasAnalysed = "No matches in what was analysed",
        media = "the same goes for videos, photos, sound and fonts larger than 256 MB. ",
        shield =
            "Having files like those, or in a format EgtKorin does not know, does not by itself change the status: " +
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
        listed =
            "This file, or one inside it, is identical to a sample in a public list of spy apps (stalkerware). " +
                "Source: Ejemplo. EgtKorin list of %s. This is what the list says, and it may contain errors.",
        listedAlone =
            "This file, or one inside it, is identical to a sample in a public list of spy apps (stalkerware). " +
                "This is what the list says, and it may contain errors.",
        notMoved = "EgtKorin has not moved it.",
        notCompared = "Not compared with the list of spy apps",
        warning =
            listOf(
                "Before you continue",
                "EgtKorin does not know who left this file or what for.",
                "If you think someone left it to watch you, that person may notice that it is gone. If you fear for " +
                    "your safety, ask for help first, from a phone or computer that person could not have had access " +
                    "to.",
                "Moving or deleting it may change or destroy evidence. If you are thinking of reporting it, first " +
                    "ask for advice on how to keep the evidence.",
                "Removing this file does not guarantee that the watching will stop: there may be an app already " +
                    "installed or other ways, such as your accounts.",
            ),
        keep = "Leave it where it is",
        move = "Move to quarantine anyway",
        delete = "Delete anyway",
        pickedNotice =
            "If you think someone left or sent this file to watch you, that person may notice that you " +
                "delete it. If you fear for your safety, ask for help before you delete it, from a phone or " +
                "computer that person could not have had access to.",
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
        rule.assertWhole(say.media + say.shield)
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

    // --- The list of spy apps ---

    private val listedAt = listAt - 3_600
    private val spyApps = HashSources(listedAt, listOf("Ejemplo"))

    /** The sheet and the picked card of [name], which that list ([sources]) said this of at [stamp]. */
    @Suppress("LongParameterList") // One value per thing that changes what is said.
    private fun spyCards(
        name: String,
        findings: List<FileFinding>,
        stamp: Long?,
        sources: HashSources = spyApps,
        verdict: FileVerdict = if (findings.isEmpty()) FileVerdict.NO_MATCH else FileVerdict.RISK,
        check: () -> Unit,
    ) {
        val now = listAt * 1000
        val row =
            storedRow("/sdcard/Download/$name", verdict, FileStatus.COMPLETE)
                .copy(findings = findings, stalkerwareListAtUnix = stamp)
        val sheet =
            FileDetailState(
                row.path,
                true,
                row,
                hashListAt = listAt,
                analyzerVersion = 1,
                nowMs = now,
                stalkerwareSources = sources,
            )
        val hash = FileHash(true, "ab".repeat(32), 1_024, null, true, 0, nameRuleRan = true)
        val said = stamp?.let { StalkerwareFileAnswer(it, findings.isNotEmpty(), emptyList(), whole = true) }
        val scan = FileScanOutcome(hash, null, null, emptyList(), null, said)
        val decision = FileDecision(FileStatus.COMPLETE, verdict, findings, emptyList())
        val result = PickedResult(Uri.parse("content://docs/1"), name, scan, decision, canMove = true)
        val picked =
            PickedResultState(
                total = 1,
                analysed = 1,
                results = listOf(result),
                stalkerwareSources = sources,
                nowMs = now,
            )
        var second by mutableStateOf(false)
        rule.setContent { AuroraTheme { if (second) PickedResultScreen(picked) else FileDetailScreen(sheet) } }
        check()
        second = true
        rule.waitForIdle()
        check()
    }

    private val match = listOf(FileFinding("stalkerware_list_match", null))

    @Test
    fun a_file_of_the_list_says_what_the_list_says_and_where_it_is() =
        spyCards("a.apk", match, listedAt) {
            rule.assertWhole(say.listed.format(Formats.date(listedAt)))
            rule.assertWhole(say.notMoved)
            rule.assertSaid(0, say.notCompared)
            rule.assertSaid(0, resources.getString(R.string.files_risk_note))
        }

    /** Another list is installed now, or the date is not known: neither its sources nor a date are made up. */
    @Test
    fun without_a_known_source_or_date_the_sentence_stands_without_them() =
        spyCards("a.apk", match, null) {
            rule.assertWhole(say.listedAlone)
        }

    @Test
    fun a_known_match_does_not_say_that_it_was_not_moved_for_this_list() =
        spyCards("a.apk", match, listedAt, verdict = FileVerdict.KNOWN_MALWARE) {
            rule.assertWhole(say.listed.format(Formats.date(listedAt)))
            rule.assertSaid(0, say.notMoved)
        }

    @Test
    fun an_installer_not_compared_says_so_under_no_matches() =
        spyCards("a.XAPK", emptyList(), null) {
            rule.assertWhole(say.notCompared)
            rule.assertWhole(say.unknownFormat)
        }

    @Test
    fun an_installer_compared_with_another_list_says_it_too() =
        spyCards("a.apk", emptyList(), listedAt - 1) { rule.assertWhole(say.notCompared) }

    @Test
    fun a_compared_installer_and_any_other_file_say_nothing() {
        spyCards("a.apk", emptyList(), listedAt) { rule.assertSaid(0, say.notCompared) }
        val names = listOf("a.pdf", "a.apk", "a.APKS", "a.xapk", "a.apkm")
        assertEquals(listOf(false, true, true, true, true), names.map { ListedFile.installsApps(it, false) })
        assertTrue("read as one, whatever its name", ListedFile.installsApps("a", true))
        assertNull(ListedFile.note(Compared.NOT_COMPARED, installer = false, inPlace = true))
    }

    @Test
    fun the_warning_before_moving_or_deleting_says_it_all_in_order() {
        var step by mutableStateOf(FileStep.MOVE)
        rule.setContent { AuroraTheme { FileSafetyWarning(step, {}, {}) {} } }
        for ((shown, button) in listOf(FileStep.MOVE to say.move, FileStep.DELETE to say.delete)) {
            step = shown
            rule.waitForIdle()
            val common = { id: Int -> resources.getString(id) }
            val (title, first, notice) = say.warning
            val (evidence, otherWays) = say.warning.drop(3)
            rule.assertReadNext(
                title,
                first,
                common(R.string.apps_safety_emergency),
                notice,
                evidence,
                common(R.string.apps_safety_passwords),
                otherWays,
                common(R.string.apps_safety_company),
            )
            say.warning.forEach { rule.assertWhole(it) }
            for (label in listOf(say.keep, button)) rule.onNodeWithText(label).assertIsDisplayed()
        }
    }

    /** It is still in its place: what is said of one that EgtKorin takes away does not fit it. */
    @Test
    fun a_picked_file_of_the_list_that_cannot_be_moved_warns_before_it_is_deleted_elsewhere() {
        rule.setContent { AuroraTheme { Picked(Case(FileVerdict.RISK, findings = match)) } }
        val (evidence, otherWays) = say.warning.drop(3)
        for (text in listOf(say.pickedNotice, evidence, otherWays)) rule.assertWhole(text)
        rule.assertReadNext(
            say.pickedNotice,
            evidence,
            otherWays,
            resources.getString(R.string.contacts_see),
            resources.getString(R.string.files_picked_delete_from_source),
        )
        rule.assertSaid(0, say.warning[2])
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
