// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.text.DisplayText
import java.security.MessageDigest

/** What an app's alert says: a hash match with the known-malware list, or a high risk score. */
enum class AlertKind { KNOWN_MALWARE, HIGH_RISK }

/**
 * When an app alerts (spec Plan 5a §2.3, Task 12 ruling 2; Plan 5b §5.2). What to do is decided from what is stored
 * ([action]): what the row merits ([standing]) against the kind stored as published (`alertedKind`). A write keeps the
 * stored mark unless [decide] finds a new alert merited ([carriedMark]), so a write that changes nothing (an unchanged
 * verdict, a held downgrade, a re-match that only moves `hashesListAtUnix`) posts nothing and a dismissed alert stays
 * dismissed. Pure: no Android, no I/O.
 */
object AlertPolicy {
    private const val MAX_REASONS = 2
    private const val EVIDENCE_BYTES = 8

    /** What [current] merits now, whatever came before. Only the verdict and [trusted] are read. */
    fun standing(
        current: AppScanResultEntity,
        trusted: Boolean,
    ): AlertKind? =
        when {
            // A hash match alerts even for a trusted app: trust hides scores, never a known sample.
            current.verdict == AppVerdict.KNOWN_MALWARE -> AlertKind.KNOWN_MALWARE

            current.verdict == AppVerdict.HIGH && !trusted -> AlertKind.HIGH_RISK

            else -> null
        }

    /**
     * What to post now. Null on every write that changes nothing. A match with known malware alerts when the row
     * becomes one, or when a known hash appears that [previous] did not have (a set that only shrinks is silent). High
     * risk alerts when the row becomes high, or when both signers are known and differ (a repackaged app).
     */
    fun decide(
        previous: AppScanResultEntity?,
        current: AppScanResultEntity,
        trusted: Boolean,
    ): AlertKind? {
        val kind = standing(current, trusted) ?: return null
        val changed =
            when (kind) {
                AlertKind.KNOWN_MALWARE -> {
                    previous?.verdict != AppVerdict.KNOWN_MALWARE || newKnownHash(previous, current)
                }

                AlertKind.HIGH_RISK -> {
                    previous?.verdict != AppVerdict.HIGH || signerChanged(previous, current)
                }
            }
        return kind.takeIf { changed }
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
     * The app's label as an alert title may show it: it is text the app's author chose. [DisplayText.clean]: one line
     * of at most 40 characters without control or format characters; a blank label becomes [packageName].
     */
    fun label(
        label: String,
        packageName: String,
    ): String = DisplayText.clean(label, packageName)

    /**
     * A short digest of what [row]'s alert of [kind] stands on (re-review andc m2): the known hashes for a match, the
     * signer and the stored reasons for a high risk. An alert stands only for the evidence it was posted for; new
     * evidence is a new alert.
     */
    fun evidence(
        row: AppScanResultEntity,
        kind: AlertKind,
    ): String {
        val basis =
            when (kind) {
                AlertKind.KNOWN_MALWARE -> knownHashes(row).sorted().joinToString(",")
                AlertKind.HIGH_RISK -> row.signingDigest.orEmpty() + "/" + row.reasons.joinToString(",")
            }
        val digest = MessageDigest.getInstance("SHA-256").digest(basis.toByteArray(Charsets.UTF_8))
        return digest.take(EVIDENCE_BYTES).joinToString("") { "%02x".format(it) }
    }

    /** The first two stored reasons that are still [RiskReason] names, in their stored order. */
    fun highReasons(reasons: List<String>): List<RiskReason> =
        reasons
            .mapNotNull { name -> RiskReason.entries.firstOrNull { it.name == name } }
            .take(MAX_REASONS)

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
