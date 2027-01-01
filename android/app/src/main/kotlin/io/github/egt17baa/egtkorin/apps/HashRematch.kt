// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.takesNoMarkBack

/** [stored]'s hashes to match again, decoded; null when the row needs its APKs. */
internal fun storedHashes(stored: AppScanResultEntity): List<ByteArray>? {
    // A valid row without files had a corrupt cell: it is treated as changed (Task 5 minor 2).
    if (stored.files.isEmpty()) return null
    val hashes = stored.files.mapNotNull { it.sha256 }.map { decodeSha256(it) }
    return if (null in hashes) null else hashes.filterNotNull()
}

/**
 * [stored] after [found], the match of its [hashes] against the list of [hashesAt], `known` recomputed for each file.
 * Becoming KNOWN_MALWARE (or staying it) is decided again from the stored files; leaving it needs the APKs. A match
 * that does not answer every hash keeps the row, and so does a list older than the one the row is known by. A HASHED
 * row keeps its status [S20].
 */
internal fun rematched(
    stored: AppScanResultEntity,
    hashes: List<ByteArray>,
    found: BooleanArray,
    hashesAt: Long?,
): Rematch = if (found.size != hashes.size) Rematch.Kept else matched(stored, found, hashesAt)

/** What re-matching a row's stored hashes decided. */
internal sealed interface Rematch {
    /** The row must be scanned from its APKs. */
    data object NeedsScan : Rematch

    /** The row stays as it is, for a later pass. */
    data object Kept : Rematch

    /** [row] is the row to write (the scanner writes it). */
    class Changed(
        val row: AppScanResultEntity,
    ) : Rematch
}

private fun matched(
    stored: AppScanResultEntity,
    found: BooleanArray,
    hashesAt: Long?,
): Rematch {
    var next = 0
    val files = stored.files.map { f -> f.copy(known = f.sha256 != null && found[next++]) }
    val known = files.any { it.known }
    val wasKnown = stored.verdict == AppVerdict.KNOWN_MALWARE
    if (wasKnown && !known) {
        return if (takesNoMarkBack(hashesAt, stored.hashesListAtUnix)) Rematch.Kept else Rematch.NeedsScan
    }
    var row = stored.copy(files = files, hashesListAtUnix = hashesAt)
    if (known) {
        val (status, verdict) = Verdicts.decide(storedScan(row), null, stored.failure, stored.fullAnalysis)
        // [S20] A HASHED row stays HASHED: only its tracker step sets COMPLETE or PARTIAL.
        val kept = if (stored.status == ScanStatus.HASHED) ScanStatus.HASHED else status
        row = row.copy(status = kept, verdict = verdict)
    }
    return Rematch.Changed(row)
}
