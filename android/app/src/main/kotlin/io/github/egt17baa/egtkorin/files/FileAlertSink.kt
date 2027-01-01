// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.HASH_ONLY_FORMAT
import io.github.egt17baa.egtkorin.data.LARGE_MEDIA_HASH_ONLY
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineReason

/**
 * The alert a stored file row or quarantine row merits (spec Plan 5b §5.7). Its [name] is the `alertedKind` mark.
 * Task 17's `FileAlerts` and its ledger use this enum (created here, by its first user, Task 16).
 */
enum class FileAlertKind {
    /** A known match moved to the quarantine: the quarantine row's alert. */
    MOVED,

    /** A known match that could not be moved: the file row's alert, with its `moveFailure`. */
    NOT_MOVED,

    /** A risk (rules or an APK of high risk): never moved on its own. */
    RISK,

    /** In the stalkerware list, whatever other risks it has: never moved on its own. Its alert is as any [RISK]'s. */
    STALKERWARE_LIST,
    ;

    /** Of a file that stays where it is: grouped, and only the first of a pass sounds. */
    val isRisk: Boolean get() = this == RISK || this == STALKERWARE_LIST

    /** What a posted alert carries of its kind, which others may read: never which list a file is in. */
    val token: String get() = if (this == STALKERWARE_LIST) RISK.name else name

    companion object {
        /** The verdicts of the rows that may merit an alert: [of] is null for any other. */
        val ALERTED = listOf(FileVerdict.KNOWN_MALWARE, FileVerdict.RISK)

        /**
         * Whether the mark [told] stands for [merits] too: the same kind, or a risk left of a file already alerted for
         * the list. Nobody is told again of a lesser thing of the same file.
         */
        fun told(
            told: String?,
            merits: FileAlertKind,
        ): Boolean = told == merits.name || (merits == RISK && told == STALKERWARE_LIST.name)

        /** What many ordinary documents hold: macros, in templates, and JavaScript, in PDF forms. */
        private val COMMON = setOf("office_macro", "pdf_javascript")

        /**
         * The reasons of a partial result that do not say that the analysis was cut short: there is no list, an entry
         * has a format that is only hashed (the macros of every Office document are in one), or a large file waits for
         * its turn, which will say what else there is. With any other, what was found may not be all there is.
         */
        private val WHOLE = setOf("no_hash_list", HASH_ONLY_FORMAT, LARGE_MEDIA_HASH_ONLY) + FileLimits.WAITING

        /**
         * What a file row merits: [NOT_MOVED] for a known match with a `moveFailure`, [RISK] or
         * [STALKERWARE_LIST] for a risk (null when a whole analysis found one thing, of [COMMON]), else null. A
         * known match without a `moveFailure` merits nothing yet: its move is pending (a pass moves it and the alert
         * goes with the quarantine row) or the user restored it (never alerted again).
         */
        fun of(row: FileScanResultEntity): FileAlertKind? =
            when (row.verdict) {
                FileVerdict.KNOWN_MALWARE -> if (row.moveFailure != null) NOT_MOVED else null
                FileVerdict.RISK -> ofRisk(row.findings, row.issues)
                FileVerdict.NO_MATCH, FileVerdict.UNSCANNED -> null
            }

        private fun ofRisk(
            findings: List<FileFinding>,
            issues: List<String>,
        ): FileAlertKind? =
            when {
                findings.sayListed() -> STALKERWARE_LIST
                WHOLE.containsAll(issues) && findings.singleOrNull()?.code in COMMON -> null
                else -> RISK
            }

        /** What a quarantine row merits: [MOVED] for a known match; a risk the user moved merits none. */
        fun of(row: QuarantineEntity): FileAlertKind? {
            val match = row.reason == QuarantineReason.KNOWN_MALWARE
            return if (match) MOVED else null
        }
    }
}

/**
 * Where the file queue's alerts go (Task 17 posts them; until then the graph's sink posts nothing). The queue calls it
 * after the row is stored and writes the mark after it (spec §5.2 point 3): on [Published.POSTED], the merited kind;
 * on [Published.RETIRED], null.
 *
 * - `publish(row, null)`: the alert [row] merits ([FileAlertKind.of]); if it merits none, its path's alert is
 *   cancelled ([Published.RETIRED]). Its `alertedKind` is what was already told of this content.
 * - `publish(row, quarantined)`: the file of [row] went to the quarantine as [quarantined] (its file row is gone): the
 *   path's alert is cancelled, and the quarantine row's alert is posted if it merits one ([Published.POSTED]), else
 *   [Published.RETIRED].
 * - `publish(null, quarantined)`: the quarantine row's alert only.
 *
 * Called on the queue's thread, never the main one; a sink that throws is logged and the queue goes on.
 */
fun interface FileAlertSink {
    /** Runs [block] as one pass: inside it only the first risk alert sounds (spec §5.7). None by default. */
    suspend fun <T> batch(block: suspend () -> T): T = block()

    fun publish(
        row: FileScanResultEntity?,
        quarantined: QuarantineEntity?,
    ): Published
}
