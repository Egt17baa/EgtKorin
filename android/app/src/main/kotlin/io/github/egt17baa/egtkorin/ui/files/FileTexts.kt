// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.res.Resources
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.HASH_ONLY_FORMAT
import io.github.egt17baa.egtkorin.data.LARGE_MEDIA_HASH_ONLY
import io.github.egt17baa.egtkorin.data.LARGE_NOT_COMPARED
import io.github.egt17baa.egtkorin.data.LARGE_WAITING
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.files.ApkFileFacts
import io.github.egt17baa.egtkorin.files.ByteNames
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.isListed
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.knownMatchSentence
import io.github.egt17baa.egtkorin.text.DisplayText
import io.github.egt17baa.egtkorin.ui.ListsAge
import java.io.File

/** What a file's card says of its verdict: the [title] and, under it, the [notes] in order. */
data class VerdictTexts(
    val title: Int,
    val notes: List<Int>,
)

/** The texts of the Files tab, the file details and the quarantine (spec Plan 5b §5.8; legal opinion 2026-12-11). */
@Suppress("TooManyFunctions") // One small lookup per text the file screens show.
object FileTexts {
    /**
     * The one decision of what a stored row may say: a complete «Sin coincidencias» (an
     * APK with reasons too: its level is that analysis') of another analyzer version, or with the [version] now
     * unknown, never says «Sin coincidencias», in the list or on its sheet, by any way in: it waits for a read.
     */
    fun pendingAgain(
        row: FileScanResultEntity,
        version: Int?,
    ): Boolean =
        row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE &&
            (version == null || row.analyzerVersion != version)

    /**
     * GAP-2: a complete «Sin coincidencias» whose hashes were compared with another hash
     * list than the one installed now ([listAt]: its `generated_at`), or with none or an unknown one installed (null),
     * is an old result: it never says «Sin coincidencias», in the list or on its sheet. The module already counts it
     * as NOT_REMATCHED; the screens say it with that existing text (no new text).
     */
    fun notRematched(
        row: FileScanResultEntity,
        listAt: Long?,
    ): Boolean =
        row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE &&
            (listAt == null || row.hashesListAtUnix != listAt)

    /**
     * What is said beside the results compared with the hash list installed now, when it came out incomplete or nobody
     * knows whether it did; null for a whole one. It changes no result.
     */
    fun wholenessText(whole: ListWhole): Int? =
        when (whole) {
            ListWhole.WHOLE -> null
            ListWhole.INCOMPLETE -> R.string.hash_list_incomplete
            ListWhole.NOT_KNOWN -> R.string.hash_list_not_known
        }

    /** What a name that is only hidden characters shows (never the path). */
    private const val NO_NAME = "?"

    /** Legal opinion C1: one clean line of at most 40 characters. */
    private const val MAX_NAME = 40

    /** How much of the end of a long name [messageName] keeps. */
    private const val NAME_END = 15

    /** The quotes of the texts, in both languages, and the characters that look like them, alone or two together. */
    private val QUOTES =
        Regex("[«»‹›≪≫⟪⟫《》⪡⪢“”„‟\"\uFF02]|[<\uFF1C⟨\u2329\u3008❮❬❰]{2,}|[>\uFF1E⟩\u232A\u3009❯❭❱]{2,}")

    /** Characters that are drawn as nothing and are not format characters: the Hangul fillers and the braille blank. */
    private val BLANK = Regex("[\u115F\u1160\u3164\uFFA0\u2800]")

    /** Marks that would be drawn over what comes before the name, and the spaces between them. */
    private val LEADING_MARKS = Regex("^[\\p{M}\\s]+")

    /**
     * The verdict's title. Only a hash match says «Coincide con malware conocido»; an incomplete analysis without a
     * match is «Análisis parcial», never «Sin coincidencias». [readEmpty] ([FileLimits.readEmpty]):
     * a read of 0 bytes and nothing else is «Leído vacío», never among the partial analyses.
     */
    fun verdictTitle(
        verdict: FileVerdict,
        status: FileStatus,
        readEmpty: Boolean,
    ): Int =
        when (verdict) {
            FileVerdict.KNOWN_MALWARE -> R.string.files_verdict_known_match
            FileVerdict.RISK -> R.string.files_verdict_risk
            FileVerdict.UNSCANNED -> R.string.files_verdict_unscanned
            FileVerdict.NO_MATCH -> noMatchTitle(status, readEmpty)
        }

    /** «Sin coincidencias» only when complete; else a read of 0 bytes alone, or a partial analysis. */
    private fun noMatchTitle(
        status: FileStatus,
        readEmpty: Boolean,
    ): Int =
        when {
            status == FileStatus.COMPLETE -> R.string.files_verdict_no_match
            readEmpty -> R.string.files_verdict_read_empty
            else -> PARTIAL
        }

    private val PARTIAL = R.string.files_verdict_partial
    private val NO_MATCH_APK = R.string.files_no_match_apk_note
    private val LISTS_OLD = R.string.check_lists_old

    /**
     * The level text of an APK file's risk (`RiskLevel` name), only for a complete «Sin coincidencias» (spec §5.3:
     * medium or low are seen only on the sheet; review NB-1): on any other verdict or status a level
     * would soften or blur the verdict, so there is none, and the reasons go under «Motivos» with the findings.
     */
    fun apkLevelTitle(
        level: String?,
        verdict: FileVerdict,
        status: FileStatus,
    ): Int? = level?.takeIf { verdict == FileVerdict.NO_MATCH && status == FileStatus.COMPLETE }?.let(::apkRiskText)

    /** The level of an APK file's risk (a `RiskLevel` name), as the app texts say it; null for an unknown name. */
    fun apkRiskText(level: String): Int? =
        when (level) {
            "HIGH" -> R.string.apps_risk_high
            "MEDIUM" -> R.string.apps_risk_medium
            "LOW" -> R.string.apps_risk_low
            else -> null
        }

    /** The text of an APK file's reason (a `RiskReason` name, [ApkFileFacts.reasonText]); null for an unknown one. */
    fun apkReasonText(name: String): Int? {
        val reason = RiskReason.entries.firstOrNull { it.name == name } ?: return null
        return ApkFileFacts.reasonText(reason)
    }

    /**
     * The sentence under the verdict, if it has one. [apkReasons]: the APK scorer found reasons in the file (audit
     * verdict seam I2): «Sin coincidencias» then never says that its rules saw nothing. [readEmpty]
     * ([FileLimits.readEmpty]): what was read, and to restart the phone before deleting it if it should not
     * be empty.
     */
    fun verdictNote(
        verdict: FileVerdict,
        status: FileStatus,
        apkReasons: Boolean = false,
        readEmpty: Boolean = false,
    ): Int? =
        when {
            verdict == FileVerdict.KNOWN_MALWARE -> R.string.files_known_match_sentence
            verdict == FileVerdict.RISK -> R.string.files_risk_note
            verdict == FileVerdict.NO_MATCH && status == FileStatus.COMPLETE && apkReasons -> NO_MATCH_APK
            verdict == FileVerdict.NO_MATCH && status == FileStatus.COMPLETE -> R.string.files_no_match_note
            verdict == FileVerdict.NO_MATCH && readEmpty -> R.string.files_issue_read_empty
            else -> null
        }

    /**
     * The one decision of what the two cards of a file say (a chosen or shared one, and a stored row). [listsOld]: the
     * hash list that the file was compared with is old now, or its date is not known ([ListsAge]). Then a complete
     * analysis with no match is «Análisis parcial», and `check_lists_old` stands where its note was; a risk and an
     * analysis already partial get that line under what they say. Every other verdict stays as it is: bad news is never
     * lowered, and a file not analysed or read empty claims nothing. [onlyListed]: the only risk is a match with the
     * stalkerware list; nothing is then said of EgtKorin's rules, nor that it is an estimate.
     */
    @Suppress("LongParameterList") // One fact per thing that changes what is said.
    fun verdictTexts(
        verdict: FileVerdict,
        status: FileStatus,
        apkReasons: Boolean,
        readEmpty: Boolean,
        listsOld: Boolean,
        onlyListed: Boolean = false,
    ): VerdictTexts {
        val title = verdictTitle(verdict, status, readEmpty)
        val rules = verdictNote(verdict, status, apkReasons, readEmpty)
        val notes = listOfNotNull(rules.takeUnless { onlyListed && verdict == FileVerdict.RISK })
        return when {
            !listsOld -> VerdictTexts(title, notes)
            title == R.string.files_verdict_no_match -> VerdictTexts(PARTIAL, listOf(LISTS_OLD))
            title == PARTIAL || verdict == FileVerdict.RISK -> VerdictTexts(title, notes + LISTS_OLD)
            else -> VerdictTexts(title, notes)
        }
    }

    /**
     * The text of a [verdictNote]. A known match names the sources of the installed hash list, [hashSources]
     * (`knownMatchSources`, Plan 5c Task 23b), or says it without the parenthesis when none are known.
     */
    fun noteText(
        res: Resources,
        note: Int,
        hashSources: List<String>,
    ): String =
        if (note == R.string.files_known_match_sentence) {
            knownMatchSentence(res, note, R.string.files_known_match_sentence_no_sources, hashSources)
        } else {
            res.getString(note)
        }

    /** Whether [findings] say that the file is in the stalkerware list, and nothing else. */
    fun onlyListed(findings: List<FileFinding>): Boolean = findings.isNotEmpty() && findings.all(::isListed)

    /** `files_finding_<code>`; null for a code without a text (shown as the code, never dropped). */
    @Suppress("CyclomaticComplexMethod") // One branch per code of the table (docs/formats.md).
    fun findingText(code: String): Int? =
        when (code) {
            "office_macro" -> R.string.files_finding_office_macro
            "embedded_apk" -> R.string.files_finding_embedded_apk
            "embedded_executable" -> R.string.files_finding_embedded_executable
            "pdf_javascript" -> R.string.files_finding_pdf_javascript
            "double_extension" -> R.string.files_finding_double_extension
            "misleading_name" -> R.string.files_finding_misleading_name
            "apk_high_risk" -> R.string.files_finding_apk_high_risk
            "stalkerware_list_match" -> R.string.files_finding_stalkerware_list_match
            else -> null
        }

    /**
     * The notes under «Motivos», each once however many [codes] ask for it: what many legitimate files have too, and
     * what to do. None for a known match: nothing there may take weight from the verdict.
     */
    fun reasonNotes(
        verdict: FileVerdict,
        codes: List<String>,
    ): List<Int> =
        if (verdict == FileVerdict.KNOWN_MALWARE) {
            emptyList()
        } else {
            listOfNotNull(
                R.string.files_reasons_pdf_note.takeIf { "pdf_javascript" in codes },
                R.string.files_reasons_macro_note.takeIf { "office_macro" in codes },
            )
        }

    /** `files_issue_<code>`: what could not be done; null for a code without a text (shown as the code). */
    @Suppress("CyclomaticComplexMethod", "LongMethod") // One branch per code of the table (docs/formats.md).
    fun issueText(code: String): Int? =
        when (code) {
            "structure_too_large" -> R.string.files_issue_structure_too_large
            "hash_only_format" -> R.string.files_issue_hash_only_format
            "depth" -> R.string.files_issue_depth
            "entries" -> R.string.files_issue_entries
            "total" -> R.string.files_issue_total
            "entry_size" -> R.string.files_issue_entry_size
            "ratio" -> R.string.files_issue_ratio
            "directory" -> R.string.files_issue_directory
            "zip64_locator" -> R.string.files_issue_zip64_locator
            "unicode_path" -> R.string.files_issue_unicode_path
            "duplicate_names" -> R.string.files_issue_duplicate_names
            "name_too_long" -> R.string.files_issue_name_too_long
            "dex_invalid" -> R.string.files_issue_dex_invalid
            "dex_too_large" -> R.string.files_issue_dex_too_large
            "manifest" -> R.string.files_issue_manifest
            "launcher_unknown" -> R.string.files_issue_launcher_unknown
            "unreadable" -> R.string.files_issue_unreadable
            "time_limit" -> R.string.files_issue_time_limit
            "findings_cap" -> R.string.files_issue_findings_cap
            "result_limit" -> R.string.files_issue_result_limit
            "too_large" -> R.string.files_issue_too_large
            "analyzer_died" -> R.string.files_issue_analyzer_died
            "analyzer_timeout" -> R.string.files_issue_analyzer_timeout
            "analyzer_unavailable" -> R.string.files_issue_analyzer_unavailable
            "invalid_reply" -> R.string.files_issue_invalid_reply
            "no_hash_list" -> R.string.files_issue_no_hash_list
            "engine_unavailable" -> R.string.files_issue_engine_unavailable
            "size_unconfirmed" -> R.string.files_issue_size_unconfirmed
            "read_empty" -> R.string.files_issue_read_empty
            LARGE_WAITING -> R.string.files_large_waiting
            LARGE_NOT_COMPARED -> R.string.files_large_not_compared_yet
            LARGE_MEDIA_HASH_ONLY -> R.string.files_large_media_hash_only
            "changed" -> R.string.files_issue_changed
            "analyzer_killed_retry" -> R.string.files_issue_analyzer_killed_retry
            "analyzer_killed" -> R.string.files_issue_analyzer_killed
            else -> null
        }

    /** The format is only compared by its hash (`files_hash_only_format`, spec §5.8). */
    fun hashOnly(issues: List<String>): Boolean = issues.any(::isHashOnly)

    fun isHashOnly(code: String): Boolean = code == HASH_ONLY_FORMAT

    /**
     * What a large file waits for, said under its verdict and never among what could not be seen: nothing failed. None
     * for a known match. [listAt]: the list installed now; only a file compared with it says that it was.
     */
    fun waitingNotes(
        row: FileScanResultEntity,
        listAt: Long?,
    ): List<Int> =
        when {
            !FileLimits.waits(row) -> emptyList()
            LARGE_NOT_COMPARED in row.issues -> listOf(R.string.files_large_not_compared_yet)
            listAt == null -> listOf(R.string.files_detail_no_hash_list, R.string.files_large_waiting_no_list)
            row.hashesListAtUnix != listAt -> listOf(R.string.files_large_waiting_no_list)
            else -> listOf(R.string.files_large_waiting)
        }

    /** The codes of [issues] that are said one by one under «Lo que no se pudo ver». */
    fun notSeen(issues: List<String>): List<String> = issues.filterNot { it in FileLimits.WAITING }

    /** Legal opinion C6: a failed move always says why. */
    fun moveFailureText(f: MoveFailure): Int =
        when (f) {
            MoveFailure.SD_READ_ONLY -> R.string.files_not_moved_sd_read_only
            MoveFailure.NO_PERMISSION -> R.string.files_not_moved_no_permission
            MoveFailure.PROVIDER_REFUSED_DELETE -> R.string.files_not_moved_provider_refused_delete
            MoveFailure.NO_SPACE -> R.string.files_not_moved_no_space
            MoveFailure.OTHER -> R.string.files_move_failed_other
        }

    /** Why a file is in the quarantine. */
    fun quarantineReason(reason: QuarantineReason): Int =
        when (reason) {
            QuarantineReason.KNOWN_MALWARE -> R.string.quarantine_reason_known_match
            QuarantineReason.RISK_BY_USER -> R.string.quarantine_reason_risk_by_user
        }

    /** Why a restore kept the file in the quarantine ([RestoreResult.Kept.why]). */
    fun keptText(why: String): Int =
        when (why) {
            RestoreResult.Kept.FOLDER_UNAVAILABLE -> R.string.quarantine_kept_folder_unavailable
            RestoreResult.Kept.NO_PERMISSION -> R.string.quarantine_kept_no_permission
            RestoreResult.Kept.NAMES_EXHAUSTED -> R.string.quarantine_kept_names_exhausted
            RestoreResult.Kept.HASH_MISMATCH -> R.string.quarantine_kept_hash_mismatch
            RestoreResult.Kept.NOT_HELD -> R.string.quarantine_kept_not_held
            RestoreResult.Kept.DOCUMENT_NOT_EMPTY -> R.string.quarantine_kept_document_not_empty
            else -> R.string.quarantine_kept_other
        }

    /** A name chosen by someone else (legal opinion C1): one clean line of at most 40 characters. */
    fun shownName(name: String): String = DisplayText.clean(visible(name), NO_NAME, MAX_NAME)

    /** [name] on one line without what cannot be seen, nor the marks it starts with; empty if nothing is left. */
    private fun visible(name: String): String {
        val line = DisplayText.clean(name.replace(BLANK, ""), "", Int.MAX_VALUE)
        return line.replace(LEADING_MARKS, "")
    }

    /**
     * [name] as a message says it inside its own sentence: cleaned as [shownName] does; its quotes become `'`, so that
     * it cannot close ours and go on as if EgtKorin spoke; a long one is cut in the middle, because its end (`.apk`) is
     * what matters most; and its direction is isolated from the sentence's.
     */
    fun messageName(name: String): String {
        val clean = visible(name).ifEmpty { NO_NAME }.replace(QUOTES, "'")
        val length = clean.codePointCount(0, clean.length)
        if (length <= MAX_NAME) return isolated(clean)
        val head = clean.substring(0, clean.offsetByCodePoints(0, MAX_NAME - 1 - NAME_END))
        val end = clean.substring(clean.offsetByCodePoints(clean.length, -NAME_END))
        return isolated(head.trimEnd() + "…" + end.trimStart())
    }

    /** Between FIRST STRONG ISOLATE and POP DIRECTIONAL ISOLATE. */
    private fun isolated(text: String) = "\u2068$text\u2069"

    /** What a move did, with the file's name in it (legal opinion of 2026-12-24). */
    fun moveSentence(outcome: FileMoveOutcome): Int =
        when (outcome) {
            is FileMoveOutcome.Moved -> {
                if (outcome.sourceLeft) R.string.files_moved_source_left_named else R.string.files_moved_named
            }

            is FileMoveOutcome.NotMoved -> {
                notMovedSentence(outcome.why)
            }

            FileMoveOutcome.Changed -> {
                R.string.files_not_moved_changed_named
            }

            FileMoveOutcome.Unknown -> {
                R.string.files_move_unknown_named
            }
        }

    private fun notMovedSentence(why: MoveFailure): Int =
        when (why) {
            MoveFailure.SD_READ_ONLY -> R.string.files_not_moved_sd_read_only_named
            MoveFailure.NO_PERMISSION -> R.string.files_not_moved_no_permission_named
            MoveFailure.PROVIDER_REFUSED_DELETE -> R.string.files_not_moved_source_named
            MoveFailure.NO_SPACE -> R.string.files_not_moved_no_space_named
            MoveFailure.OTHER -> R.string.files_not_moved_other_named
        }

    /** The file name of [path], cleaned. */
    fun nameOf(path: String): String = shownName(ByteNames.shown(File(path).name))

    /** The folder of [path] as the screens show it: its last segment, cleaned; null at the root. */
    fun folderOf(path: String): String? = File(path).parent?.let(::folderName)

    /** The last segment of [dir], cleaned; null when there is none. */
    fun folderName(dir: String?): String? {
        val name = dir?.let { File(it).name }?.takeIf { it.isNotBlank() } ?: return null
        return shownName(ByteNames.shown(name))
    }
}
