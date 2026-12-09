// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict

/** What an app's alert says: a hash match with the known-malware list, or a high risk score. */
enum class AlertKind { KNOWN_MALWARE, HIGH_RISK }

/**
 * When an app alerts (spec Plan 5a §2.3, Task 12 ruling 2). An alert is posted only when what the row merits changes,
 * never on a write that changes nothing (an unchanged verdict, a held downgrade, a re-match that only moves
 * `hashesListAtUnix`), so a dismissed alert stays dismissed. Pure: no Android, no I/O.
 */
object AlertPolicy {
    private const val MAX_LABEL = 40
    private const val MAX_REASONS = 2
    private const val ELLIPSIS = "…"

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
     * The app's label as an alert title may show it: it is text the app's author chose. Control and format
     * characters (bidi overrides included) are removed, whitespace becomes one space, the result is one line of at
     * most 40 characters (code points; a longer one ends in «…»), and a blank label becomes [packageName].
     */
    fun label(
        label: String,
        packageName: String,
    ): String {
        val clean = oneLine(label).ifBlank { oneLine(packageName) }
        if (clean.codePointCount(0, clean.length) <= MAX_LABEL) return clean
        val end = clean.offsetByCodePoints(0, MAX_LABEL - 1)
        return clean.substring(0, end).trimEnd() + ELLIPSIS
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

    private fun oneLine(text: String): String {
        val out = StringBuilder(text.length)
        text.codePoints().forEach { cp ->
            if (Character.isWhitespace(cp) || Character.isSpaceChar(cp)) {
                out.append(' ')
            } else if (Character.getType(cp) !in HIDDEN) {
                out.appendCodePoint(cp)
            }
        }
        return out.toString().trim().replace(MULTI_SPACE, " ")
    }

    /** Control characters and format characters (bidi overrides and isolates, zero-width marks). */
    private val HIDDEN = setOf(Character.CONTROL.toInt(), Character.FORMAT.toInt())

    private val MULTI_SPACE = Regex(" {2,}")
}
