// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.text.DisplayText
import java.security.MessageDigest

/**
 * Why an app has an alert (kept private: no alert says it): a hash match with the known-malware list, a match with the
 * stalkerware list, or a high risk score.
 */
enum class AlertKind { KNOWN_MALWARE, STALKERWARE_LIST, HIGH_RISK }

/**
 * When an app alerts (spec Plan 5a §2.3, Task 12 ruling 2; Plan 5b §5.2). What to do is decided from what is stored
 * ([action]): what the row merits ([standing]) against the kind stored as published (`alertedKind`). A write keeps the
 * stored mark unless [decide] finds a new alert merited ([carriedMark]), so a write that changes nothing (an unchanged
 * verdict, a held downgrade, a re-match that only moves `hashesListAtUnix`) posts nothing and a dismissed alert stays
 * dismissed. Pure: no Android, no I/O.
 */
object AlertPolicy {
    private const val EVIDENCE_BYTES = 8

    /**
     * What [current] merits now, whatever came before: one kind at most, so one alert. Only the verdict, the match with
     * the list and [trusted] are read.
     */
    fun standing(
        current: AppScanResultEntity,
        trusted: Boolean,
    ): AlertKind? =
        when {
            // A hash match alerts even for a trusted app: trust hides scores, never a known sample.
            current.verdict == AppVerdict.KNOWN_MALWARE -> AlertKind.KNOWN_MALWARE

            // Nor a match with the other list: whoever set the app up may be the one who trusted it.
            isListed(current) -> AlertKind.STALKERWARE_LIST

            highRisk(current, trusted) -> AlertKind.HIGH_RISK

            else -> null
        }

    /** [row] is of high risk and not [trusted]: said of it whatever else it is alerted for. */
    fun highRisk(
        row: AppScanResultEntity,
        trusted: Boolean,
    ): Boolean = row.verdict == AppVerdict.HIGH && !trusted

    /**
     * What to post now. Null on every write that changes nothing. A match with known malware alerts when the row
     * becomes one, or when a known hash appears that [previous] did not have (a set that only shrinks is silent). High
     * risk alerts when the row becomes high, or when both signers are known and differ (a repackaged app). A match with
     * the stalkerware list alerts when there was none: neither a new date nor a pair that becomes a file is news. What
     * stands for another reason than before is merited afresh.
     */
    fun decide(
        previous: AppScanResultEntity?,
        current: AppScanResultEntity,
        trusted: Boolean,
    ): AlertKind? {
        val kind = standing(current, trusted) ?: return null
        val news =
            when {
                previous == null || standing(previous, trusted) != kind -> true
                kind == AlertKind.KNOWN_MALWARE -> newKnownHash(previous, current)
                kind == AlertKind.HIGH_RISK -> signerChanged(previous, current)
                else -> false
            }
        return kind.takeIf { news }
    }

    /**
     * The mark a write stores with [current] (spec Plan 5b §5.2 point 3): null when [decide] finds a new alert merited
     * (a first match, a new known hash, a changed signer), so it is posted; otherwise [previous]'s mark, untouched.
     */
    fun carriedMark(
        previous: AppScanResultEntity?,
        current: AppScanResultEntity,
        trusted: Boolean,
    ): String? = if (decide(previous, current, trusted) != null) null else previous?.alertedKind

    /**
     * What to do with [row]'s alert now: post what it merits when that is not the stored mark (the stored kind may be
     * another one, or one this version does not know), retire a stored mark it no longer merits, or nothing.
     */
    fun action(
        row: AppScanResultEntity,
        trusted: Boolean,
    ): AlertAction {
        val merits = standing(row, trusted)?.name
        val marked = row.alertedKind
        return when {
            merits != null && merits != marked -> AlertAction.Post(merits)
            merits == null && marked != null -> AlertAction.Retire
            else -> AlertAction.None
        }
    }

    /**
     * The app's label as a screen may show it (no alert does): it is text the app's author chose. [DisplayText.clean]:
     * one line of at most 40 characters without control or format characters; a blank label becomes [packageName].
     */
    fun label(
        label: String,
        packageName: String,
    ): String = DisplayText.clean(label, packageName)

    /**
     * A short digest of what [row]'s alert of [kind] stands on (re-review andc m2): the known hashes for a match with
     * known malware, the pair values and the hashes of the files for one with the stalkerware list, the signer and the
     * stored reasons for a high risk. An alert stands only for the evidence it was posted for; new
     * evidence is a new alert.
     */
    fun evidence(
        row: AppScanResultEntity,
        kind: AlertKind,
    ): String {
        val basis =
            when (kind) {
                AlertKind.KNOWN_MALWARE -> knownHashes(row).sorted().joinToString(",")
                AlertKind.STALKERWARE_LIST -> lookedUp(row).sorted().joinToString(",")
                AlertKind.HIGH_RISK -> row.signingDigest.orEmpty() + "/" + row.reasons.joinToString(",")
            }
        val digest = MessageDigest.getInstance("SHA-256").digest(basis.toByteArray(Charsets.UTF_8))
        return digest.take(EVIDENCE_BYTES).joinToString("") { "%02x".format(it) }
    }

    /** A known hash in [current] that [previous] did not have (a set that only shrinks is no news). */
    private fun newKnownHash(
        previous: AppScanResultEntity,
        current: AppScanResultEntity,
    ): Boolean = !knownHashes(previous).containsAll(knownHashes(current))

    private fun knownHashes(row: AppScanResultEntity): Set<String> =
        row.files
            .filter { it.known }
            .mapNotNull { it.sha256 }
            .toSet()

    private fun signerChanged(
        previous: AppScanResultEntity,
        current: AppScanResultEntity,
    ): Boolean {
        val before = previous.signingDigest
        val now = current.signingDigest
        return before != null && now != null && before != now
    }
}

/** What of [row] is looked up in the stalkerware list. */
private fun lookedUp(row: AppScanResultEntity): Set<String> {
    val files = row.files.mapNotNull { it.sha256 }
    return files.toSet() + row.pairValues.orEmpty()
}
