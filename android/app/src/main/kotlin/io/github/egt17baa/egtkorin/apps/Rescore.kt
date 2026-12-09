// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus

private const val RANK_LOW = 0
private const val RANK_MEDIUM = 1
private const val RANK_HIGH = 2

/** A rescan holds a downgrade only from these stored verdicts, and only to [LOWER_VERDICTS]. */
private val HELD_VERDICTS = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)
private val LOWER_VERDICTS = setOf(AppVerdict.MEDIUM, AppVerdict.LOW)

/** What re-scoring a row from the facts of now decided. */
internal sealed interface Rescored {
    /** Same verdict and reasons: nothing to write. */
    data object Unchanged : Rescored

    /** A lower verdict that would rest on an unknown fact: the stored one stays. */
    data object Held : Rescored

    /** [row] is the row to write (the scanner writes it). */
    class Changed(
        val row: AppScanResultEntity,
    ) : Rescored
}

/** Unchanged, fully analysed rows that a re-score may touch: not FAILED, not KNOWN_MALWARE. */
internal fun rescorable(row: AppScanResultEntity): Boolean =
    row.status != ScanStatus.FAILED &&
        row.verdict != AppVerdict.KNOWN_MALWARE &&
        row.fullAnalysis &&
        row.files.isNotEmpty()

/** [row] scored again from [facts], on its stored file data. */
internal fun rescored(
    row: AppScanResultEntity,
    facts: AppFacts,
): Rescored {
    val risk = RiskScorer.score(facts)
    val (decided, verdict) = Verdicts.decide(storedScan(row), risk, row.failure, fullAnalysis = true)
    val reasons = risk.reasons.map { it.name }
    return when {
        verdict == row.verdict && reasons == row.reasons -> {
            Rescored.Unchanged
        }

        rank(verdict) < rank(row.verdict) && unknownBehind(row, facts) -> {
            Rescored.Held
        }

        else -> {
            // The stored tracker issues may have been lost to a corrupt cell: a rescore never completes an analysis.
            val status = if (row.status == ScanStatus.PARTIAL) ScanStatus.PARTIAL else decided
            Rescored.Changed(row.copy(status = status, verdict = verdict, reasons = reasons))
        }
    }
}

/**
 * A rescan (an updated app or a forced one) of a valid, fully analysed HIGH or MEDIUM row would lower it while a
 * fact is unknown ([unknownBehind]): the new files and version are stored with the stored verdict and reasons,
 * which the first re-score with every fact known may then lower. KNOWN_MALWARE is never held, on either side.
 */
internal fun holdsDowngrade(
    stored: AppScanResultEntity,
    decided: AppVerdict,
    facts: AppFacts,
): Boolean =
    stored.fullAnalysis &&
        stored.status != ScanStatus.FAILED &&
        stored.verdict in HELD_VERDICTS &&
        decided in LOWER_VERDICTS &&
        rank(decided) < rank(stored.verdict) &&
        unknownBehind(stored, facts)

/**
 * A fact the stored reasons rest on, or any `*_ACTIVE` fact, is unknown now (a failed read, scored as absent):
 * a lower verdict would rest on not knowing, so the stored one stays.
 */
private fun unknownBehind(
    row: AppScanResultEntity,
    facts: AppFacts,
): Boolean {
    val activeUnknown =
        facts.accessibilityEnabled == null ||
            facts.deviceAdminActive == null ||
            facts.notificationListenerEnabled == null
    return activeUnknown ||
        row.reasons.any { reason ->
            when (reason) {
                RiskReason.OVERLAY.name -> facts.overlayAllowed == null
                RiskReason.HIDDEN_FROM_LAUNCHER.name -> facts.hiddenFromLauncher == null
                RiskReason.UNKNOWN_SOURCE.name -> facts.origin == InstallOrigin.UNREADABLE
                else -> false
            }
        }
}

private fun rank(verdict: AppVerdict): Int =
    when (verdict) {
        AppVerdict.HIGH -> RANK_HIGH
        AppVerdict.MEDIUM -> RANK_MEDIUM
        else -> RANK_LOW
    }
