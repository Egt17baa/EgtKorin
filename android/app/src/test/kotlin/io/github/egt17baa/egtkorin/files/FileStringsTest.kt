// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.READ_EMPTY
import io.github.egt17baa.egtkorin.ui.files.FileTexts
import io.github.egt17baa.egtkorin.ui.files.storedRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Spec Plan 5b §2 and §8, and the legal opinion 2026-12-11: the file texts never accuse and never reassure, say
 * what could not be done, and exist in English and Spanish.
 */
class FileStringsTest {
    private val languages = listOf("values", "values-es")

    /** Whole words and phrases; «Sin coincidencias» and «Antimalware» are allowed. */
    private val forbidden =
        Regex(
            """\b(virus|malicios[ao]s?|malicious|limpi[ao]s?|clean|segur[ao]s?|safe""" +
                """|es malware|is malware|sin peligro)\b""",
            setOf(RegexOption.IGNORE_CASE),
        )

    private val prefixes = listOf("files_", "quarantine_", "watch_")

    /** Every string of one `res/values*` directory, by name (the DOM keeps the `\'` of aapt). */
    private fun all(dir: String): Map<String, String> {
        // Gradle runs unit tests in the module directory (android/app).
        val file = File("src/main/res/$dir/strings.xml")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val root = factory.newDocumentBuilder().parse(file).documentElement
        val strings = root.getElementsByTagName("string")
        val single =
            (0 until strings.length)
                .map { strings.item(it) as Element }
                .associate { it.getAttribute("name") to it.textContent.replace("\\'", "'") }
        // A plural is checked item by item: `name` (its `other`) and `name#<quantity>`.
        val plurals = root.getElementsByTagName("plurals")
        val counted =
            (0 until plurals.length).map { plurals.item(it) as Element }.flatMap { plural ->
                val name = plural.getAttribute("name")
                val items = plural.getElementsByTagName("item")
                (0 until items.length).map { items.item(it) as Element }.flatMap { item ->
                    val text = item.textContent.replace("\\'", "'")
                    val quantity = item.getAttribute("quantity")
                    listOfNotNull(
                        "$name#$quantity" to text,
                        (name to text).takeIf { quantity == "other" },
                    )
                }
            }
        return single + counted
    }

    private fun fileStrings(dir: String) = all(dir).filterKeys { name -> prefixes.any { name.startsWith(it) } }

    @Test
    fun file_strings_never_accuse_or_reassure() {
        for (dir in languages) {
            val strings = fileStrings(dir)
            assertTrue("$dir: no file strings", strings.size >= MIN_STRINGS)
            for ((name, text) in strings) {
                val found = forbidden.find(text)
                assertTrue("$dir/$name says «${found?.value}»: $text", found == null)
            }
        }
    }

    @Test
    fun forbidden_words_match_whole_words_only() {
        val allowed = listOf("Sin coincidencias", "Antimalware de archivos", "No matches", "unsafety", "cleaner")
        val refused =
            listOf(
                "Este archivo es seguro",
                "limpio",
                "Clean",
                "it is safe",
                "esto es malware",
                "This is malware",
                "sin peligro",
            )

        allowed.forEach { assertTrue(it, forbidden.find(it) == null) }
        refused.forEach { assertTrue(it, forbidden.find(it) != null) }
    }

    @Test
    fun every_file_string_has_both_languages() {
        val english = fileStrings("values")
        val spanish = fileStrings("values-es")

        // A plural's quantities follow each language's grammar («many» in Spanish): its name must be in both.
        assertEquals(english.keys.filterNot { '#' in it }.sorted(), spanish.keys.filterNot { '#' in it }.sorted())
        val every = english + spanish.mapKeys { "es:${it.key}" }
        every.forEach { (name, text) -> assertTrue("$name is blank", text.isNotBlank()) }
    }

    /** [AnalyzerCodes] is the whole code table of docs/formats.md: a new code without a text fails here. */
    @Test
    fun every_finding_issue_and_move_failure_has_a_text() {
        val expected =
            AnalyzerCodes.FINDINGS.map { "files_finding_$it" } +
                AnalyzerCodes.ISSUES.map { NAMED_APART[it] ?: "files_issue_$it" } +
                MoveFailure.entries.map { moveFailureText(it) } +
                "files_reason_apk_no_store"
        for (dir in languages) {
            val strings = fileStrings(dir)
            expected.forEach { assertTrue("$dir: missing $it", it in strings) }
        }
    }

    /** Every issue code of the table is shown by its text ([FileTexts.issueText]), never as the bare code. */
    @Test
    fun every_issue_code_is_shown_by_its_text() {
        AnalyzerCodes.ISSUES.forEach { assertNotNull(it, FileTexts.issueText(it)) }
        assertEquals(R.string.files_issue_read_empty, FileTexts.issueText(READ_EMPTY))
    }

    /**
     * Rule A: what a file read empty says. It states what EgtKorin read, not that the
     * file is empty or without matches.
     */
    @Test
    fun a_file_read_empty_says_what_was_read() {
        val spanish = all("values-es")
        val english = all("values")
        // D-4, m-5: it says what EgtKorin could not do. Lawyer's F4 addendum I-1: also that EgtKorin knows nothing of
        // the content, so it stays true under «Lo que no se pudo ver» on a partial row. Counsel, 2026-12-26: what to do
        // before losing a file that Android may only be showing as empty.
        assertEquals(
            "EgtKorin leyó este archivo vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de su " +
                "contenido. Si debería tener contenido, reinicia el móvil antes de borrarlo, subirlo o compartirlo.",
            spanish["files_issue_read_empty"],
        )
        assertEquals(
            "EgtKorin read this file as empty (0 bytes), so it could not analyse anything in it and knows nothing " +
                "about its content. If it should have content, restart the phone before you delete, upload or share " +
                "it.",
            english["files_issue_read_empty"],
        )
        assertEquals("Leído vacío", spanish["files_verdict_read_empty"])
        assertEquals("Read as empty", english["files_verdict_read_empty"])
        assertEquals("%1\$d archivo leído vacío", spanish["files_results_read_empty_count#one"])
        assertEquals("%1\$d archivos leídos vacíos", spanish["files_results_read_empty_count#many"])
        assertEquals("%1\$d archivos leídos vacíos", spanish["files_results_read_empty_count#other"])
        assertEquals("%1\$d file read as empty", english["files_results_read_empty_count#one"])
        assertEquals("%1\$d files read as empty", english["files_results_read_empty_count#other"])
        // Nothing in these texts may suggest deleting the file: they only say what to do before.
        val deleting = Regex("""borra|elimina|delete|remove""", RegexOption.IGNORE_CASE)
        val before = Regex("""reinicia el móvil antes de borrarlo|restart the phone before you delete""")
        for (strings in listOf(spanish, english)) {
            strings.filterKeys { "read_empty" in it }.forEach { (name, text) ->
                assertTrue("$name: $text", !deleting.containsMatchIn(text.replace(before, "")))
            }
        }
    }

    /** D-4: a file read empty has its own title and its text for a note; a failure has neither. */
    @Test
    fun a_file_read_empty_has_its_own_title_and_note() {
        val (verdict, status) = FileVerdict.NO_MATCH to FileStatus.PARTIAL
        assertEquals(R.string.files_verdict_read_empty, FileTexts.verdictTitle(verdict, status, readEmpty = true))
        assertEquals(R.string.files_issue_read_empty, FileTexts.verdictNote(verdict, status, readEmpty = true))
        assertEquals(R.string.files_verdict_partial, FileTexts.verdictTitle(verdict, status, readEmpty = false))
        assertNull(FileTexts.verdictNote(verdict, status))
        assertTrue(FileLimits.readEmpty(verdict, status, listOf(READ_EMPTY)))
        // Only a no-match that is not complete: any other verdict or status keeps its own title.
        for (v in FileVerdict.entries) {
            for (s in FileStatus.entries) {
                val is0 = v == FileVerdict.NO_MATCH && s != FileStatus.COMPLETE
                assertEquals("$v $s", is0, FileLimits.readEmpty(v, s, listOf(READ_EMPTY)))
                assertEquals("$v $s", false, FileLimits.readEmpty(v, s, emptyList()))
                assertEquals("$v $s", false, FileLimits.readEmpty(v, s, listOf(READ_EMPTY, "time_limit")))
            }
        }
    }

    /**
     * I-3: the card's line while files read empty are stored says what «Sin coincidencias»
     * covers and counts them, in both languages and every quantity.
     */
    @Test
    fun the_cards_line_with_files_read_empty_says_what_the_word_covers() {
        val spanish = all("values-es")
        assertEquals(
            "Sin coincidencias en lo analizado · %1\$d archivo leído vacío",
            spanish["files_full_no_match_read_empty#one"],
        )
        for (quantity in listOf("many", "other")) {
            assertEquals(
                "Sin coincidencias en lo analizado · %1\$d archivos leídos vacíos",
                spanish["files_full_no_match_read_empty#$quantity"],
            )
        }
        val english = all("values")
        assertEquals(
            "No matches in what was analysed · %1\$d file read as empty",
            english["files_full_no_match_read_empty#one"],
        )
        assertEquals(
            "No matches in what was analysed · %1\$d files read as empty",
            english["files_full_no_match_read_empty#other"],
        )
    }

    /** Legal opinion 2026-12-11, §10 (A6): a failure EgtKorin cannot name has a text that names no cause. */
    @Test
    fun unknown_move_failure_names_no_cause() {
        assertEquals(
            "No se pudo mover. Puede que el archivo siga donde estaba.",
            all("values-es")["files_move_failed_other"],
        )
        assertEquals(
            "It could not be moved. The file may still be where it was.",
            all("values")["files_move_failed_other"],
        )
    }

    /** Legal opinion of 2026-12-24: what a move or a delete did names its file, and never says more than is known. */
    @Test
    fun what_was_done_names_its_file_in_the_opinions_words() {
        for ((key, text) in NAMED) assertEquals(key, text, listOf(all("values-es")[key], all("values")[key]))
    }

    /** Only what the system answered: the storage may be no SD card, and the permission may be there. */
    @Test
    fun why_a_file_was_not_moved_claims_no_cause_that_is_not_known() {
        for ((key, text) in CAUSES) assertEquals(key, text, listOf(all("values-es")[key], all("values")[key]))
    }

    /**
     * Final wave item 7: `result_limit` is set when the engine only shortened entry paths or left some entries out,
     * not only when a list is cut. Lawyer's F4 addendum M-2: what does not fit is left out of the reply, hashes of
     * entries the app then never compares with its list included (docs/formats.md, «El codificador»), so the text
     * says that part of the content may not have been checked, not only that what is shown was summarised. «Puede
     * que» / «may» covers a reply where only a path was shortened.
     */
    @Test
    fun result_limit_says_what_happened() {
        assertEquals(
            "El resultado no cabía entero: se ha resumido y puede que parte del contenido no se haya comprobado",
            all("values-es")["files_issue_result_limit"],
        )
        assertEquals(
            "The result did not fit whole: it was summarised, and part of the content may not have been checked",
            all("values")["files_issue_result_limit"],
        )
    }

    /**
     * Lawyer's F4 addendum M-1: `files_access_unknown` is also the ongoing notification's text, under «Vigilancia de
     * archivos», so it says that the watch may not be running. The «puede que no vigile» variant: the card's
     * `accessUnknown` is also set by a failed read of the UI's own access source (`FilesFault.ACCESS`), which does not
     * stop the coordinator's watchers, and the watchers of a granted access that became unreadable are stopped by a
     * posted revocation, after the notice may already say so; no test can prove that no watcher runs in every state
     * the text is shown.
     */
    @Test
    fun access_unknown_says_the_watch_may_not_be_running() {
        assertEquals(
            "EgtKorin no pudo leer si tiene el permiso «Acceso a todos los archivos»; mientras tanto puede que no " +
                "vigile Descargas en tiempo real. Se vuelve a intentar.",
            all("values-es")["files_access_unknown"],
        )
        assertEquals(
            "EgtKorin could not read whether it has the “All files access” permission; meanwhile it may not be " +
                "watching Downloads in real time. It will try again.",
            all("values")["files_access_unknown"],
        )
    }

    /**
     * Lawyer's F4 addendum M-4: in English «Uninstalled» reads as «removed after being installed»; the Spanish says
     * «sin instalar», and `files_reason_apk_no_store` already says «that is not installed».
     */
    @Test
    fun apk_title_says_not_installed() {
        assertEquals("APK sin instalar: %1\$s", all("values-es")["files_detail_apk_title"])
        assertEquals("APK not installed: %1\$s", all("values")["files_detail_apk_title"])
    }

    /**
     * Legal opinion of 2026-12-12, M7 (carried by the F4 addendum, §7): the filter's notification suffix names the
     * folder it watches, as `watch_notification_text` does.
     */
    @Test
    fun filter_notification_suffix_names_downloads() {
        val key = "watch_filter_notification_suffix"
        assertEquals("También revisa los archivos nuevos de Descargas", all("values-es")[key])
        assertEquals("It also examines new files in Downloads", all("values")[key])
    }

    /** The key of [f]'s text: `files_not_moved_*`, and `files_move_failed_other` for [MoveFailure.OTHER] (§10, A6). */
    private fun moveFailureText(f: MoveFailure): String =
        if (f == MoveFailure.OTHER) "files_move_failed_other" else "files_not_moved_${f.name.lowercase()}"

    /** Spec §5.4 [S14]: a stopped watch names which of the two ways still works. */
    @Test
    fun stopped_card_names_what_still_works() {
        assertTrue("15 minutos" in fileStrings("values-es").getValue("files_watch_stopped_periodic_on"))
        assertTrue("15 minutes" in fileStrings("values").getValue("files_watch_stopped_periodic_on"))
        assertEquals("Revisión de Descargas cada 15 minutos", fileStrings("values-es")["files_watch_periodic"])
        assertEquals("Downloads checked every 15 minutes", fileStrings("values")["files_watch_periodic"])
    }

    /**
     * Legal opinion of the final review, I2: every text of the watch, real time or the
     * 15-minute check, names Downloads, the only folder it covers; the honest limit says so and what covers the rest.
     */
    @Test
    fun watch_texts_name_downloads_only() {
        val keys =
            listOf(
                "files_watch_realtime",
                "files_watch_periodic",
                "files_watch_stopped",
                "files_watch_stopped_periodic_on",
                "files_watch_stopped_periodic_on_no_cause",
                "files_card_realtime",
                "files_card_periodic",
                "files_honest_limit",
            )
        for ((dir, folder) in listOf("values-es" to "Descargas", "values" to "Downloads")) {
            val strings = fileStrings(dir)
            for (key in keys) assertTrue("$dir/$key names $folder", folder in strings.getValue(key))
        }
        assertEquals("Activado: Descargas en tiempo real", fileStrings("values-es")["files_card_realtime"])
        assertEquals("Activado: Descargas cada 15 minutos", fileStrings("values-es")["files_card_periodic"])
        assertEquals("On: Downloads in real time", fileStrings("values")["files_card_realtime"])
        assertEquals("On: Downloads every 15 minutes", fileStrings("values")["files_card_periodic"])
        // The messaging folders are watched when they exist, named by no app.
        assertTrue(
            "solo cubre la carpeta Descargas y, si existen en el móvil, unas pocas carpetas de documentos de " +
                "mensajería;" in
                fileStrings("values-es").getValue("files_honest_limit"),
        )
        assertTrue(
            "only covers the Downloads folder and, if they exist on the phone, a few messaging document folders;" in
                fileStrings("values").getValue("files_honest_limit"),
        )
    }

    /** Word for word: what a large file waits for, and how it ends. */
    @Suppress("LongMethod") // Fixed texts, one after another.
    @Test
    fun the_texts_of_the_large_files_are_these() {
        val spanish = all("values-es")
        val english = all("values")
        val said =
            mapOf(
                "files_large_waiting" to
                    (
                        "Es un archivo grande. Su hash ya se ha comparado con la lista de malware conocido. " +
                            "Falta mirar lo que lleva dentro: EgtKorin lo intentará cuando el móvil esté " +
                            "cargando, mejor si no lo usas." to
                            "This is a large file. Its hash has already been compared with the known-malware " +
                            "list. What is inside has not been examined yet: EgtKorin will try when the phone is " +
                            "charging, ideally while you are not using it."
                    ),
                "files_large_waiting_no_list" to
                    (
                        "Es un archivo grande. Falta mirar lo que lleva dentro: EgtKorin lo intentará cuando " +
                            "el móvil esté cargando, mejor si no lo usas." to
                            "This is a large file. What is inside has not been examined yet: EgtKorin will try " +
                            "when the phone is charging, ideally while you are not using it."
                    ),
                "files_large_not_compared_yet" to
                    (
                        "Este archivo supera los 4 GiB y todavía no se ha comparado con la lista de malware " +
                            "conocido. EgtKorin lo intentará cuando el móvil esté cargando, mejor si no lo usas." to
                            "This file is over 4 GiB and has not been compared with the known-malware list yet. " +
                            "EgtKorin will try when the phone is charging, ideally while you are not using it."
                    ),
                "files_large_media_hash_only" to
                    (
                        "EgtKorin ha reconocido este archivo como vídeo, foto, sonido o fuente. Con este " +
                            "tamaño solo compara su hash: no mira lo que lleva dentro." to
                            "EgtKorin recognised this file as video, a photo, sound or a font. At this size it " +
                            "only compares its hash: it does not look at what is inside."
                    ),
                "files_issue_total" to
                    (
                        "Su contenido descomprimido supera el límite de EgtKorin; la revisión se ha detenido" to
                            "Its unpacked content exceeds EgtKorin's limit; the examination stopped"
                    ),
                "files_issue_changed" to
                    (
                        "El archivo ha cambiado mientras EgtKorin lo miraba; no se ha revisado entero" to
                            "The file changed while EgtKorin was examining it; not all of it was examined"
                    ),
                "files_issue_analyzer_killed_retry" to
                    (
                        "Android ha cerrado el analizador al revisar este archivo, quizá por falta de memoria; " +
                            "EgtKorin lo volverá a intentar" to
                            "Android closed the analyser while it was examining this file, perhaps because memory " +
                            "ran short; EgtKorin will try again"
                    ),
                "files_issue_analyzer_killed" to
                    (
                        "Android ha cerrado el analizador varias veces al revisar este archivo, quizá por falta de " +
                            "memoria; EgtKorin no volverá a intentarlo por su cuenta mientras no cambien el archivo " +
                            "ni el analizador" to
                            "Android closed the analyser several times while it was examining this file, perhaps " +
                            "because memory ran short; EgtKorin will not try again by itself unless the file or the " +
                            "analyser changes"
                    ),
                "files_issue_too_large" to
                    (
                        "El archivo es muy grande y no ha dado tiempo a calcular su hash; no se ha comparado " +
                            "con ninguna lista" to
                            "The file is very large and there was not enough time to calculate its hash; it was " +
                            "not compared with any list"
                    ),
            )
        for ((key, texts) in said) {
            assertEquals("values-es/$key", texts.first, spanish[key])
            assertEquals("values/$key", texts.second, english[key])
        }
        assertEquals("Queda %1\$d archivo grande por revisar", spanish["files_gap_large_pending#one"])
        assertEquals("Quedan %1\$d archivos grandes por revisar", spanish["files_gap_large_pending#many"])
        assertEquals("Quedan %1\$d archivos grandes por revisar", spanish["files_gap_large_pending#other"])
        assertEquals("%1\$d large file is still to be examined", english["files_gap_large_pending#one"])
        assertEquals("%1\$d large files are still to be examined", english["files_gap_large_pending#other"])
    }

    /** Only a file compared with the list of now says so; one known as malware waits for nothing. */
    @Test
    fun what_a_large_file_waits_for_is_said_apart_from_what_was_not_seen() {
        val row = storedRow("/s/a.zip", status = FileStatus.PARTIAL).copy(issues = listOf("large_waiting", "depth"))
        val at = checkNotNull(row.hashesListAtUnix)

        fun notes(
            row: FileScanResultEntity,
            listAt: Long? = at,
        ) = FileTexts.waitingNotes(row, listAt)
        assertEquals(listOf(R.string.files_large_waiting), notes(row))
        val withoutList = listOf(R.string.files_detail_no_hash_list, R.string.files_large_waiting_no_list)
        assertEquals(withoutList, notes(row, listAt = null))
        assertEquals(listOf(R.string.files_large_waiting_no_list), notes(row, listAt = at + 1))
        val huge = row.copy(sha256 = null, issues = listOf("large_not_compared"))
        assertEquals(listOf(R.string.files_large_not_compared_yet), notes(huge))
        assertEquals(emptyList<Int>(), notes(row.copy(verdict = FileVerdict.KNOWN_MALWARE)))
        assertEquals(emptyList<Int>(), notes(row.copy(issues = listOf("depth"))))
        assertEquals(listOf("depth"), FileTexts.notSeen(row.issues))
    }

    /** Word for word: what an access is asked for and what there is without it, and one file spoken of as one. */
    @Test
    fun the_reviewed_texts_are_these() {
        val spanish = all("values-es")
        val english = all("values")
        val said =
            mapOf(
                "files_detail_not_rematched" to
                    (
                        "Este archivo aún no se ha comparado con la lista de malware conocido instalada" to
                            "This file has not yet been compared with the installed known-malware list"
                    ),
                "files_detail_no_hash_list" to
                    (
                        "No hay instalada una lista verificada de malware conocido con la que comparar este archivo" to
                            "No verified known-malware list is installed to compare this file with"
                    ),
                "files_issue_manifest" to
                    (
                        "No se pudo leer entero o de forma fiable el manifiesto del APK (donde declara sus permisos " +
                            "y componentes)" to
                            "The APK's manifest (where it declares its permissions and components) could not be read " +
                            "in full or reliably"
                    ),
                "files_detail_list" to ("Lista de hashes del %1\$s" to "Hash list of %1\$s"),
                "quarantine_restored" to ("Restaurado como «%1\$s»." to "Restored as “%1\$s”."),
                "quarantine_restored_in" to
                    ("Restaurado como «%1\$s» en: %2\$s" to "Restored as “%1\$s” in: %2\$s"),
                "files_no_access_only_analyze" to
                    (
                        "Sin el permiso «Acceso a todos los archivos» solo puedes analizar los archivos que elijas " +
                            "con «Analizar archivo» o que compartas con EgtKorin: no se vigila nada ni se hace el " +
                            "análisis completo." to
                            "Without the “All files access” permission you can only analyse the files you choose " +
                            "with “Analyse file” or share with EgtKorin: nothing is watched and no full scan runs."
                    ),
            )
        for ((name, texts) in said) {
            assertEquals(texts.first, spanish[name])
            assertEquals(texts.second, english[name])
        }
        assertEquals(
            "EgtKorin did not find this file in its known-malware list. It is an APK: below are the " +
                "reasons its rules point out, from what the APK itself declares (such as the permissions it " +
                "asks for) and from the fact that, as it is not installed, it is not known which store it " +
                "came from. It is an estimate: it does not mean that the file causes any harm, and it " +
                "guarantees nothing about it. If it holds other files inside in a format EgtKorin does not " +
                "know, it has not looked at them.",
            english["files_no_match_apk_note"],
        )
        assertTrue(english.getValue("files_analyzer_unstable").startsWith("The file analyser stopped several times"))
        assertTrue(
            "; y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. Puedes restaurar" in
                spanish.getValue("files_access_explainer"),
        )
        assertTrue(
            "; and to put back in its folder what you restore of what it moved from your folders. You can restore" in
                english.getValue("files_access_explainer"),
        )
    }

    @Suppress("LongMethod") // One list of names.
    @Test
    fun every_s23_text_exists() {
        val names =
            listOf(
                "files_picked_count",
                "files_picked_delete_from_source",
                "files_picked_restore_may_not_return",
                "files_picked_not_stored",
                "files_gap_no_access",
                "files_gap_first_full_pending",
                "files_full_channel_name",
                "files_full_progress_title",
                "files_full_progress_text",
                "files_full_cancel",
                "files_card_off",
                "files_card_realtime",
                "files_card_periodic",
                "files_card_no_access",
                "files_card_first_full_pending",
                "files_verdict_known_match",
                "files_known_match_sentence",
                "files_known_match_sentence_no_sources",
                // The shield's red state (Task 22): only rows of a hash match count.
                "files_shield_threat",
                "files_shield_threat_detail",
                "files_verdict_risk",
                "files_verdict_no_match",
                "files_full_no_match",
                "files_verdict_partial",
                "files_verdict_unscanned",
                "files_hash_only_format",
                "files_large_waiting",
                "files_large_waiting_no_list",
                "files_large_not_compared_yet",
                "files_large_media_hash_only",
                "files_issue_too_large",
                "files_alert_moved_title",
                "files_alert_not_moved_title",
                "files_alert_risk_summary",
                "files_alert_public",
                "files_honest_limit",
                "files_shown_empty",
                "files_reasons_pdf_note",
                "files_reasons_macro_note",
                "quarantine_honest_limit",
                "quarantine_confirm_restore_match",
                "quarantine_confirm_restore_match_picked",
                "quarantine_confirm_delete",
                "quarantine_delete_evidence",
                "files_access_explainer",
                "watch_notification_text",
                "watch_filter_notification_suffix",
                "files_watch_realtime",
                "files_watch_periodic",
                "files_watch_stopped",
                "files_watch_stopped_periodic_on",
                "files_restored_name_suffix",
            )
        for (dir in languages) {
            val strings = all(dir)
            names.forEach { assertTrue("$dir: missing $it", it in strings) }
            assertTrue("$dir: missing system_screen_not_found", "system_screen_not_found" in strings)
        }
    }

    /** Legal opinion 2026-12-11, §4: the sentence and the verdict are fixed, in both languages. */
    @Suppress("LongMethod") // Fixed texts, one after another.
    @Test
    fun verdict_sentence_and_limits_are_the_opinions_text() {
        val english = all("values")
        val spanish = all("values-es")
        assertEquals("Matches known malware", english["files_verdict_known_match"])
        assertEquals("Coincide con malware conocido", spanish["files_verdict_known_match"])
        assertEquals("No matches", english["files_verdict_no_match"])
        assertEquals("Sin coincidencias", spanish["files_verdict_no_match"])
        // Task 23b: the sources come from the installed manifest; without them, no parenthesis.
        assertEquals(
            "This file matches a sample in the known-malware list (list sources: %1\$s)",
            english["files_known_match_sentence"],
        )
        assertEquals(
            "Este archivo coincide con una muestra de la lista de malware conocido (fuentes de la lista: %1\$s)",
            spanish["files_known_match_sentence"],
        )
        assertEquals(
            "This file matches a sample in the known-malware list",
            english["files_known_match_sentence_no_sources"],
        )
        assertEquals(
            "Este archivo coincide con una muestra de la lista de malware conocido",
            spanish["files_known_match_sentence_no_sources"],
        )
        assertEquals("Aviso de EgtKorin sobre un archivo", spanish["files_alert_public"])
        assertEquals("¿Restaurar este archivo?", spanish["quarantine_confirm_restore_title"])
        assertEquals("¿Borrar este archivo?", spanish["quarantine_confirm_delete_title"])
        assertEquals(
            "Si puede servirte como prueba, no lo borres todavía: antes pide consejo sobre cómo guardarlo.",
            spanish["quarantine_delete_evidence"],
        )
        assertEquals(
            "If it could be useful to you as evidence, do not delete it yet: first ask for advice on how to keep it.",
            english["quarantine_delete_evidence"],
        )
        assertEquals("restaurado", spanish["files_restored_name_suffix"])
        assertEquals("restored", english["files_restored_name_suffix"])
        val limit = spanish.getValue("files_honest_limit")
        assertTrue("Un archivo nuevo puede ser peligroso aunque aquí no aparezca." in limit)
        // What only the hash and the name are looked at for, and what is not analysed at all.
        assertTrue("también de los vídeos, fotos, sonidos y fuentes de más de 256 MB." in limit)
        assertTrue(
            "casi siempre con el móvil cargando, o cuando tú lo pidas; hasta entonces su análisis está sin terminar." in
                limit,
        )
        assertTrue("De los de más de 4 GB solo se comprueban el hash y el nombre, y el hash también" in limit)
        assertTrue(
            "almost always while the phone is charging, or when you ask for it; until then their analysis is not " +
                "finished. For files larger than 4 GB, only the hash and the name are checked, and the hash may also " +
                "take a while." in
                english.getValue("files_honest_limit"),
        )
        assertTrue(
            "tú solo se compara el hash, salvo que pidas mirar lo que llevan dentro y se pueda." in limit,
        )
        // What the queue skips by its name (`FileScanRules.temporary`), but not what the person chooses.
        for (text in listOf(limit, english.getValue("files_honest_limit"))) {
            val named = Regex("""\.[a-z]+(?=[,) ])""").findAll(text).map { it.value }.toList()
            assertEquals(listOf(".crdownload", ".part", ".partial", ".download", ".tmp"), named)
            named.forEach { assertTrue(it, FileScanRules.temporary("file$it")) }
        }
        assertTrue("La vigilancia no mira los archivos con un nombre temporal de descarga" in limit)
        assertTrue("el análisis completo puede saltárselos si han cambiado en las últimas 24 horas." in limit)
        assertTrue("Ninguno de los dos mira los que están en la papelera de Android." in limit)
        assertTrue(
            "the full scan may skip them if they have changed in the last 24 hours. " +
                "Neither looks at files in Android's trash." in english.getValue("files_honest_limit"),
        )
        assertTrue("si Android cierra EgtKorin, nada vigila hasta que vuelve a arrancar" in limit)
    }

    /** Only the exact hash match and what is built on it may say «malware». */
    @Test
    fun only_the_hash_match_says_malware() {
        for (dir in languages) {
            val saying = fileStrings(dir).filterValues { it.contains("malware", ignoreCase = true) }.keys
            assertEquals(dir, MAY_SAY_MALWARE, saying)
        }
    }

    /** The confirmations ask the question; they never start with «¿Seguro…?». */
    @Test
    fun confirmations_do_not_ask_are_you_sure() {
        for (dir in languages) {
            val strings = fileStrings(dir).filterKeys { it.startsWith("quarantine_confirm_") }
            assertTrue(dir, strings.isNotEmpty())
            val asking = Regex("""seguro|are you sure""", RegexOption.IGNORE_CASE)
            strings.forEach { (name, text) -> assertTrue("$dir/$name: $text", !asking.containsMatchIn(text)) }
        }
    }

    private companion object {
        const val MIN_STRINGS = 100

        /** In Spanish and in English. */
        val CAUSES =
            mapOf(
                "files_not_moved_sd_read_only" to
                    listOf(
                        "No se pudo mover: el almacenamiento es de solo lectura (puede pasar con una tarjeta SD " +
                            "protegida). EgtKorin no lo ha borrado de donde estaba.",
                        "It could not be moved: the storage is read-only (this can happen with a locked SD card). " +
                            "EgtKorin has not deleted it from where it was.",
                    ),
                "files_not_moved_no_permission" to
                    listOf(
                        "No se pudo mover: Android no lo ha permitido. Comprueba que EgtKorin tiene el permiso " +
                            "«Acceso a todos los archivos». EgtKorin no lo ha borrado de donde estaba.",
                        "It could not be moved: Android did not allow it. Check that EgtKorin has the “All files " +
                            "access” permission. EgtKorin has not deleted it from where it was.",
                    ),
                "files_not_moved_no_space" to
                    listOf(
                        "No se pudo mover: no queda espacio suficiente en el móvil. EgtKorin no lo ha borrado de " +
                            "donde estaba.",
                        "It could not be moved: there is not enough space on the phone. EgtKorin has not deleted it " +
                            "from where it was.",
                    ),
            )

        /** In Spanish and in English. */
        val NAMED =
            mapOf(
                "files_moved_named" to
                    listOf(
                        "«%1\$s» está ahora en la cuarentena.",
                        "«%1\$s» is now in the quarantine.",
                    ),
                "files_moved_source_left_named" to
                    listOf(
                        "«%1\$s» está en la cuarentena, pero puede que siga también en la app de la que " +
                            "viene. Si sigue ahí y quieres borrarlo, hazlo desde esa app.",
                        "«%1\$s» is in the quarantine, but it may also still be in the app it comes from. If " +
                            "it is still there and you want to delete it, do it from that app.",
                    ),
                "files_not_moved_sd_read_only_named" to
                    listOf(
                        "No se pudo mover «%1\$s»: el almacenamiento es de solo lectura (puede pasar con una " +
                            "tarjeta SD protegida). EgtKorin no lo ha borrado de donde estaba.",
                        "«%1\$s» could not be moved: the storage is read-only (this can happen with a locked SD " +
                            "card). EgtKorin has not deleted it from where it was.",
                    ),
                "files_not_moved_no_permission_named" to
                    listOf(
                        "No se pudo mover «%1\$s»: Android no lo ha permitido. Comprueba que EgtKorin tiene el " +
                            "permiso «Acceso a todos los archivos». EgtKorin no lo ha borrado de donde estaba.",
                        "«%1\$s» could not be moved: Android did not allow it. Check that EgtKorin has the “All " +
                            "files access” permission. EgtKorin has not deleted it from where it was.",
                    ),
                "files_not_moved_no_space_named" to
                    listOf(
                        "No se pudo mover «%1\$s»: no queda espacio suficiente en el móvil. EgtKorin no lo ha " +
                            "borrado de donde estaba.",
                        "«%1\$s» could not be moved: there is not enough space on the phone. EgtKorin " +
                            "has not deleted it from where it was.",
                    ),
                "files_not_moved_source_named" to
                    listOf(
                        "No se pudo mover «%1\$s»: EgtKorin no puede borrarlo de la app de la que viene. Si " +
                            "quieres borrarlo, hazlo desde esa app.",
                        "«%1\$s» could not be moved: EgtKorin cannot delete it from the app it comes from. " +
                            "If you want to delete it, do it from that app.",
                    ),
                "files_not_moved_other_named" to
                    listOf(
                        "No se pudo mover «%1\$s» a la cuarentena. EgtKorin no lo ha borrado de donde estaba.",
                        "«%1\$s» could not be moved to the quarantine. EgtKorin has not deleted it from " +
                            "where it was.",
                    ),
                "files_not_moved_changed_named" to
                    listOf(
                        "No se ha movido «%1\$s»: puede que el archivo haya cambiado o que ya no esté donde " +
                            "estaba.",
                        "«%1\$s» was not moved: the file may have changed or may no longer be where it was.",
                    ),
                "files_move_unknown_named" to
                    listOf(
                        "EgtKorin no ha podido confirmar si «%1\$s» se ha movido. Mira en la cuarentena; si " +
                            "no está ahí, puede que siga donde estaba.",
                        "EgtKorin could not confirm whether «%1\$s» was moved. Look in the quarantine; if it " +
                            "is not there, it may still be where it was.",
                    ),
                "quarantine_deleted_named" to
                    listOf(
                        "«%1\$s» se ha borrado de la cuarentena.",
                        "«%1\$s» has been deleted from the quarantine.",
                    ),
                "quarantine_delete_failed_named" to
                    listOf(
                        "No se pudo borrar «%1\$s». Si sigue en la cuarentena, inténtalo de nuevo; " +
                            "si al móvil le queda poco espacio, libera algo antes.",
                        "«%1\$s» could not be deleted. If it is still in the quarantine, try again; " +
                            "if the phone is low on space, free some first.",
                    ),
                "quarantine_delete_unknown_named" to
                    listOf(
                        "EgtKorin no ha podido confirmar si «%1\$s» se ha borrado. Si sigue en la " +
                            "cuarentena, inténtalo de nuevo.",
                        "EgtKorin could not confirm whether «%1\$s» was deleted. If it is still in the " +
                            "quarantine, try again.",
                    ),
                "quarantine_restore_unknown_named" to
                    listOf(
                        "EgtKorin no ha podido confirmar si «%1\$s» se ha restaurado. Mira en la cuarentena: " +
                            "si sigue ahí, inténtalo de nuevo; si no aparece, puede que esté en la carpeta de destino.",
                        "EgtKorin could not confirm whether «%1\$s» was restored. Look in the quarantine: if " +
                            "it is still there, try again; if it does not appear, it may be in the destination folder.",
                    ),
                "files_late_move_title" to
                    listOf(
                        "Sobre un archivo que pediste mover antes",
                        "About a file you asked to move earlier",
                    ),
            )

        /** The codes of the large files whose text is not named after them: it is not one of what could not be seen. */
        val NAMED_APART =
            mapOf(
                "large_waiting" to "files_large_waiting",
                "large_not_compared" to "files_large_not_compared_yet",
                "large_media_hash_only" to "files_large_media_hash_only",
            )

        val MAY_SAY_MALWARE =
            setOf(
                // They name the list that a large file was compared with, or not yet; never the file.
                "files_large_waiting",
                "files_large_not_compared_yet",
                "files_large_picked",
                "files_large_picked_hash_only",
                "files_verdict_known_match",
                "files_known_match_sentence",
                "files_known_match_sentence_no_sources",
                // The shield's red state (Task 22): only rows of a hash match count.
                "files_shield_threat",
                "files_shield_threat_detail",
                // The quarantine reason of a hash match (Task 23).
                "quarantine_reason_known_match",
                "files_alert_moved_title",
                "files_alert_not_moved_title",
                "files_honest_limit",
                "files_access_explainer",
                "files_no_match_note",
                // Seam I2: the same «not in the known-malware list» of a «Sin coincidencias» APK.
                "files_no_match_apk_note",
                "files_module_title",
                "quarantine_confirm_restore_match",
                "quarantine_confirm_restore_match_picked",
                // Item 15: names the list itself (none installed), never a file.
                "files_gap_no_hash_list",
                "files_detail_not_rematched",
                "files_detail_no_hash_list",
                "files_gap_not_rematched",
            )
    }
}
