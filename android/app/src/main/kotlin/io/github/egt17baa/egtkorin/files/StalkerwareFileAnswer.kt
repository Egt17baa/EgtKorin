// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus

/**
 * What one comparison of a file with the stalkerware list of [listAt] said: whether its own hash is in it ([own]) and
 * which of its [entries], by their inner path. [whole]: its own hash and every entry were looked up, so that «not in
 * it» is an answer; short of that only a match says something.
 */
data class StalkerwareFileAnswer(
    val listAt: Long,
    val own: Boolean,
    val entries: List<String>,
    val whole: Boolean,
) {
    /** The date kept with the result: of a match, or of a whole comparison; null: not compared. */
    val stamp: Long? get() = listAt.takeIf { whole || own || entries.isNotEmpty() }

    /** One per hash in the list: a null path is the file itself. The entries, no more than [MAX_ENTRIES] of them. */
    fun findings(): List<FileFinding> {
        val paths = listOfNotNull("".takeIf { own }) + entries.take(MAX_ENTRIES)
        return paths.map { FileFinding(AnalyzerCodes.STALKERWARE_LIST_MATCH, it.ifEmpty { null }) }
    }

    companion object {
        /** An archive full of copies must not fill its row with their names. */
        const val MAX_ENTRIES = 20

        private const val NO_HASH_LIST = "no_hash_list"

        /**
         * Whether [scan] read all there is to look up: the file's own hash, and an analysis that lists every entry (as
         * `EntryHashes.storable` asks; that the malware list was missing says nothing of the entries).
         */
        fun readWhole(scan: FileScanOutcome): Boolean {
            val analysis = scan.analysis?.takeIf { scan.analyzerFailure == null } ?: return false
            return scan.hash.sha256 != null && listsAll(analysis.issues)
        }

        /** [readWhole] of a stored [row]. Its entry hashes are not stored if it had no malware list. */
        fun readWhole(row: FileScanResultEntity): Boolean {
            val analysed = row.status == FileStatus.COMPLETE || row.status == FileStatus.PARTIAL
            return row.sha256 != null && analysed && listsAll(row.issues)
        }

        private fun listsAll(issues: List<String>): Boolean {
            val left = issues - NO_HASH_LIST
            return left.isEmpty() || FileLimits.comparedWhole(left)
        }
    }
}

/** Whether these findings say that the file, or one inside it, is in the stalkerware list. */
fun List<FileFinding>.sayListed(): Boolean = any(::isListed)

internal fun isListed(finding: FileFinding): Boolean = finding.code == AnalyzerCodes.STALKERWARE_LIST_MATCH

/**
 * What the stored row says of its comparison with the stalkerware list: a match, none after a whole comparison, or
 * null when it was not compared.
 */
fun FileScanResultEntity.stalkerwareMatched(): Boolean? =
    when {
        findings.sayListed() -> true
        stalkerwareListAtUnix != null -> false
        else -> null
    }
