// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus

private const val RANK_LOW = 0
private const val RANK_MEDIUM = 1
private const val RANK_HIGH = 2

/**
 * Only these verdicts enter the hold as stored ones: never KNOWN_MALWARE, UNSCANNED or NOT_RATED. A new one may also be
 * undetermined (NOT_RATED on a full analysis, [keepsOverUndetermined]).
 */
private val RATED_VERDICTS = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW)

/** Statuses a re-score keeps as they are: an incomplete analysis is never completed by re-scoring. */
private val KEPT_STATUSES = setOf(ScanStatus.PARTIAL, ScanStatus.HASHED)

/** What re-scoring a row from the facts of now decided. */
internal sealed interface Rescored {
    /** Same verdict, reasons and level: nothing to write. */
    data object Unchanged : Rescored

    /**
     * A verdict of the same or a lower level that drops a stored reason whose fact is unknown now ([holds]): the
     * stored verdict and reasons stay, and the row already carries the unknown marks of now: nothing is written.
     */
    data object Held : Rescored

    /** [row] is the row to write (the scanner writes it); [onlyWatch]: its risk stays, so no alert can change. */
    class Changed(
        val row: AppScanResultEntity,
        val onlyWatch: Boolean,
    ) : Rescored
}

/** Unchanged, fully analysed rows that a re-score may touch: not FAILED, not KNOWN_MALWARE, verdict read. */
internal fun rescorable(row: AppScanResultEntity): Boolean =
    row.status != ScanStatus.FAILED &&
        !verdictUnread(row) &&
        row.verdict != AppVerdict.KNOWN_MALWARE &&
        row.fullAnalysis &&
        row.files.isNotEmpty()

/** [row] scored again from [facts], on its stored file data, with how far its app can be used to watch. */
internal fun rescored(
    row: AppScanResultEntity,
    facts: AppFacts,
): Rescored {
    val risk = RiskScorer.scoreInstalled(facts)
    val (decided, verdict) = Verdicts.decide(storedScan(row), risk, row.failure, fullAnalysis = true)
    val reasons = storedReasons(risk)
    val same = verdict == row.verdict && reasons == row.reasons
    val holds = !same && holds(row, verdict, reasons, facts)
    // The stored tracker issues may have been lost to a corrupt cell: a rescore never completes an analysis.
    // [S20] Nor does it end a HASHED one: only its tracker step sets COMPLETE or PARTIAL.
    val status = if (row.status in KEPT_STATUSES) row.status else decided
    val scored =
        when {
            same -> row
            holds -> held(row, risk)
            else -> row.copy(status = status, verdict = verdict, reasons = reasons)
        }
    val now = withWatch(scored, facts)
    return when {
        now != row -> Rescored.Changed(now, onlyWatch = scored == row)
        holds -> Rescored.Held
        else -> Rescored.Unchanged
    }
}

/**
 * [row] with the level that [facts], of the same app, give ([watchOf]). What it declares and its pair values only
 * change with its files, so the stored ones stay when they could not be read now.
 */
internal fun withWatch(
    row: AppScanResultEntity,
    facts: AppFacts,
): AppScanResultEntity {
    val watch = watchOf(facts, row.watchLevel)
    return row.copy(
        watchLevel = watch.level,
        watchState = watch.state,
        monitoringMark = facts.monitoring ?: row.monitoringMark,
        pairValues = facts.pairValues ?: row.pairValues,
    )
}

/**
 * [row] kept by the hold, with the unknown marks of now ([withUnknownMarks]). A row with an unknown fact is PARTIAL
 * (HASHED stays HASHED: its tracker step reads the marks and sets PARTIAL): a kept verdict never reads as complete
 * while a fact it would need is unknown.
 */
private fun held(
    row: AppScanResultEntity,
    risk: Risk,
): AppScanResultEntity {
    val reasons = withUnknownMarks(row.reasons, risk.unknown)
    val status = if (risk.unknown.isNotEmpty() && row.status == ScanStatus.COMPLETE) ScanStatus.PARTIAL else row.status
    return row.copy(status = status, reasons = reasons)
}

/**
 * A rescan (an updated app or a forced one) of a valid, fully analysed row whose new verdict and reasons [holds]
 * keeps: the new files and version are stored with the stored verdict and reasons, which the first re-score with every
 * fact known may then change. KNOWN_MALWARE is never held, on either side.
 */
internal fun holdsRescan(
    stored: AppScanResultEntity,
    decided: AppVerdict,
    reasons: List<String>,
    facts: AppFacts,
): Boolean =
    stored.fullAnalysis &&
        stored.status != ScanStatus.FAILED &&
        holds(stored, decided, reasons, facts)

/**
 * The rule of the hold, the same for a re-score and a rescan. A stored reason is lost to an unknown fact when it is not
 * in the new [reasons] and the fact it rests on is unknown now ([factUnknown]: a failed read, scored as absent). Then a
 * new [verdict] of the same or a lower level would rest on not knowing, so the stored verdict and reasons stay; a
 * higher one is written (a higher risk is never held). Only rated verdicts (HIGH, MEDIUM, LOW) enter the hold.
 */
private fun holds(
    stored: AppScanResultEntity,
    verdict: AppVerdict,
    reasons: List<String>,
    facts: AppFacts,
): Boolean =
    stored.verdict in RATED_VERDICTS &&
        (notHigher(stored, verdict) || keepsOverUndetermined(stored, verdict)) &&
        stored.reasons.any { it !in reasons && factUnknown(it, facts) }

/** A rated [verdict] of the same or a lower level than [stored]'s. */
private fun notHigher(
    stored: AppScanResultEntity,
    verdict: AppVerdict,
): Boolean = verdict in RATED_VERDICTS && rank(verdict) <= rank(stored.verdict)

/**
 * A new undetermined verdict (NOT_RATED: [holds] only sees full analyses) never lowers a
 * stored HIGH or MEDIUM. A stored LOW is not kept as a level over it: not knowing never stands as a low risk.
 */
private fun keepsOverUndetermined(
    stored: AppScanResultEntity,
    verdict: AppVerdict,
): Boolean = verdict == AppVerdict.NOT_RATED && stored.verdict != AppVerdict.LOW

/** The fact [reason] rests on is unknown in [facts]; a reason that rests on no such fact never is. */
private fun factUnknown(
    reason: String,
    facts: AppFacts,
): Boolean =
    when (reason) {
        RiskReason.ACCESSIBILITY_ACTIVE.name -> facts.accessibilityEnabled == null

        RiskReason.DEVICE_ADMIN_ACTIVE.name -> facts.deviceAdminActive == null

        RiskReason.NOTIFICATION_ACCESS_ACTIVE.name -> facts.notificationListenerEnabled == null

        RiskReason.OVERLAY.name -> facts.overlayAllowed == null

        RiskReason.HIDDEN_FROM_LAUNCHER.name -> facts.hiddenFromLauncher == null

        RiskReason.UNKNOWN_SOURCE.name -> facts.origin == InstallOrigin.UNREADABLE

        RiskReason.KEYBOARD_SELECTED.name -> facts.keyboardUnknown

        RiskReason.AUTOFILL_SELECTED.name -> facts.autofillUnknown

        RiskReason.SMS.name, RiskReason.DEFAULT_SMS_APP.name -> facts.smsUnknown

        RiskReason.DECLARES_VPN.name -> facts.declaresVpn == null

        // The microphone is a permission, always read; the parental control sign, unread, is not one: H1 stands.
        else -> false
    }

private fun rank(verdict: AppVerdict): Int =
    when (verdict) {
        AppVerdict.HIGH -> RANK_HIGH
        AppVerdict.MEDIUM -> RANK_MEDIUM
        else -> RANK_LOW
    }
