// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus

/**
 * The verdict of one app (spec Plan 5a §2.1, §4, §11 bis). Pure. An app that could not be fully analysed is never
 * shown as rated, and an analysis with any failure is never COMPLETE.
 */
object Verdicts {
    /**
     * The verdict, in this order: a known hash in any file (base or split) ⇒ KNOWN_MALWARE, even if another file
     * failed; a [failure], no [scan], no hash list, no file, or a file without a hash or with an issue ⇒ UNSCANNED;
     * not [fullAnalysis] ⇒ NOT_RATED; no [risk] ⇒ UNSCANNED; an undetermined [risk] ([Risk.undetermined]) ⇒ NOT_RATED
     * (no level: decisions-7 §9.2); otherwise the level of [risk].
     *
     * The status: FAILED with UNSCANNED; otherwise [completeness]: PARTIAL when the tracker phase stopped short, when
     * [risk] has an unknown fact (not for KNOWN_MALWARE) or, for KNOWN_MALWARE, when a file lacks its hash or has an
     * issue or a [failure] was given; otherwise COMPLETE. The queue
     * stores a fully analysed app as HASHED until its tracker step ends (Plan 5b, [ScanRows.scanned]).
     */
    fun decide(
        scan: NativeScan?,
        risk: Risk?,
        failure: ScanFailure?,
        fullAnalysis: Boolean,
    ): Pair<ScanStatus, AppVerdict> {
        val whole = failure == null && hashedEveryFile(scan)
        val verdict =
            when {
                scan != null && scan.files.any { it.known } -> AppVerdict.KNOWN_MALWARE

                !whole -> AppVerdict.UNSCANNED

                !fullAnalysis -> AppVerdict.NOT_RATED

                // Decisions-7 §9.2: an undetermined risk has no level.
                risk?.undetermined == true -> AppVerdict.NOT_RATED

                else -> risk?.level?.let(::verdictOf) ?: AppVerdict.UNSCANNED
            }
        // A hash match does not rest on the score: an unknown risk fact leaves it whole.
        val factsUnknown = verdict != AppVerdict.KNOWN_MALWARE && risk?.unknown.orEmpty().isNotEmpty()
        val status =
            if (verdict == AppVerdict.UNSCANNED) ScanStatus.FAILED else completeness(scan, failure, factsUnknown)
        return status to verdict
    }

    /**
     * The status of an analysis whose verdict stands (not UNSCANNED): PARTIAL when the tracker phase stopped short
     * ([NativeScan.trackerIssues]) or not every file was hashed without an issue (or a [failure] was given), otherwise
     * COMPLETE. The tracker step (Plan 5b step 2) sets a HASHED row's status with it, and never its verdict.
     * [factsUnknown]: a risk fact that could raise the level is unknown (general audit A-I3), so PARTIAL as well.
     */
    fun completeness(
        scan: NativeScan?,
        failure: ScanFailure?,
        factsUnknown: Boolean = false,
    ): ScanStatus {
        val whole = failure == null && hashedEveryFile(scan)
        val short = scan?.trackerIssues.orEmpty().isNotEmpty() || !whole || factsUnknown
        return if (short) ScanStatus.PARTIAL else ScanStatus.COMPLETE
    }

    /** A hash list was used and every file, at least one, was hashed without an issue. */
    private fun hashedEveryFile(scan: NativeScan?): Boolean =
        scan != null &&
            scan.hashesLoaded &&
            scan.files.isNotEmpty() &&
            scan.files.all { it.sha256 != null && it.issue == null }

    private fun verdictOf(level: RiskLevel) =
        when (level) {
            RiskLevel.HIGH -> AppVerdict.HIGH
            RiskLevel.MEDIUM -> AppVerdict.MEDIUM
            RiskLevel.LOW -> AppVerdict.LOW
        }
}

/**
 * A fully analysed row with no level because a fact it needed could not be read (decisions-7 §9.2): stored as
 * NOT_RATED on a full analysis, or, before that rule, as a LOW with an unknown mark. Shown «Riesgo sin determinar»,
 * counted as an app that could not be analysed, never rated, its facts read again at the next pass. Never FAILED.
 */
fun undetermined(row: AppScanResultEntity): Boolean {
    val marked = unknownFacts(row.reasons).isNotEmpty()
    val notRated = row.verdict == AppVerdict.NOT_RATED && row.fullAnalysis
    return row.status != ScanStatus.FAILED && (notRated || (row.verdict == AppVerdict.LOW && marked))
}

/**
 * Counts as an app that could not be analysed (decisions-7 §9.2 ruling 2; review I1): FAILED, [undetermined], or a
 * rated row below HIGH that keeps an unknown mark (a MEDIUM held over an undetermined result: its level stands, ruling
 * 3, but a fact could still make it HIGH). A held HIGH is the most any fact could make it: analysed.
 */
fun notAnalysed(row: AppScanResultEntity): Boolean =
    row.status == ScanStatus.FAILED ||
        undetermined(row) ||
        (row.verdict == AppVerdict.MEDIUM && unknownFacts(row.reasons).isNotEmpty())

/**
 * A row whose verdict was not read while its status says it was analysed (spec Plan 5b §5.6, §5.12): an unknown stored
 * verdict reads as UNSCANNED (Plan 5b Task 4), and every valid write pairs UNSCANNED with FAILED only. Such a row is
 * analysed again from its APKs: never skipped, re-matched or re-scored.
 */
internal fun verdictUnread(row: AppScanResultEntity): Boolean {
    val unscanned = row.verdict == AppVerdict.UNSCANNED
    return unscanned && row.status != ScanStatus.FAILED
}

/**
 * The failure a file's `issue` code stands for: `unreadable`, `too_large` and `time_limit` have their own; every other
 * code (`not_zip`, `zip_limit`, `ambiguous`, `dex_*`, `ratio`, or one this version does not know) is ENGINE_ERROR.
 */
fun failureOf(issue: String): ScanFailure =
    when (issue) {
        "unreadable" -> ScanFailure.FILE_UNREADABLE
        "too_large" -> ScanFailure.FILE_TOO_LARGE
        "time_limit" -> ScanFailure.TIME_LIMIT
        else -> ScanFailure.ENGINE_ERROR
    }
