// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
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
    ;

    companion object {
        /**
         * What a file row merits: [NOT_MOVED] for a known match with a `moveFailure`, [RISK] for a risk, else null. A
         * known match without a `moveFailure` merits nothing yet: its move is pending (a pass moves it and the alert
         * goes with the quarantine row) or the user restored it (never alerted again).
         */
        fun of(row: FileScanResultEntity): FileAlertKind? =
            when (row.verdict) {
                FileVerdict.KNOWN_MALWARE -> if (row.moveFailure != null) NOT_MOVED else null
                FileVerdict.RISK -> RISK
                FileVerdict.NO_MATCH, FileVerdict.UNSCANNED -> null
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
 *   cancelled ([Published.RETIRED]).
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
