// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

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
     * not [fullAnalysis] ⇒ NOT_RATED; no [risk] ⇒ UNSCANNED; otherwise the level of [risk].
     *
     * The status: FAILED with UNSCANNED; PARTIAL when the tracker phase stopped short or, for KNOWN_MALWARE, when a
     * file lacks its hash or has an issue or a [failure] was given; otherwise COMPLETE.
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
                else -> risk?.level?.let(::verdictOf) ?: AppVerdict.UNSCANNED
            }
        val status =
            when {
                verdict == AppVerdict.UNSCANNED -> ScanStatus.FAILED
                scan?.trackerIssues.orEmpty().isNotEmpty() || !whole -> ScanStatus.PARTIAL
                else -> ScanStatus.COMPLETE
            }
        return status to verdict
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
