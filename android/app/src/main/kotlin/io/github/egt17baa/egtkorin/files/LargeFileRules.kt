// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LARGE_WAITING

/** The pure rules of [LargeFileLane]: how a row grows with each page, and how it ends. */
internal object LargeFileRules {
    /** One page, and the analyzer is free for whoever else waits for it. */
    const val PAGE_MS = 3_000L

    /** What one file may take, all its pages together. */
    const val FILE_BUDGET_MS = 15 * 60_000L

    /** What a page counts before it is asked for, in case nobody is left to say how long it took. */
    const val CHARGED_MS = 60_000L

    /** A page begun this many times without an end is not begun again. */
    const val DEATHS = 2

    /** The same for the hash of a file of over 4 GiB, which nothing can cut short. */
    const val HASH_STARTS = 3

    /** Cut this many times in a row before its end, that hash is tried once in [DAY_MS] at most. */
    const val HASH_CUTS = 3
    const val DAY_MS = 24 * 60 * 60_000L

    /** How many times a file that changed is begun again. */
    const val RESTARTS = 1

    /** The ones of one reply of the analyzer, which here are the ones of all the pages of a file. */
    const val MAX_FINDINGS = 1_000
    const val MAX_PATHS_CHARS = 256 * 1024

    private const val ENTRIES_LIMIT = "entries"
    private const val FINDINGS_LIMIT = "findings_cap"
    private const val NO_HASH_LIST = "no_hash_list"
    private const val ENGINE_UNAVAILABLE = "engine_unavailable"

    /** What the hash step said, which stays when the file is read from its first page again. */
    private val OF_THE_HASH = setOf(NO_HASH_LIST, "result_limit", ENGINE_UNAVAILABLE)

    /** Nothing against the file in [issues], but that there was no list to compare it with. */
    fun onlyWithoutList(issues: List<String>): Boolean = issues.all { it == NO_HASH_LIST }

    /**
     * [row] with what one more page says, [page]: bad news is there at once, and the row is complete only with the last
     * page ([next] null) and no reason against it in any. [first]: it is the first one, so nothing that other pages
     * counted stays. [listAt]: the list that the page was compared with, if it could be; the row keeps the older of
     * both, so a newer one still has to be matched with all of it.
     *
     * The analyzer keeps the limits of a whole file in its own cursor; here they are kept again, whatever it says. Past
     * [EntryHashes.MAX_LARGE_HASHES] entries or what [bounded] lets through, the file is read no more, and is partial.
     */
    fun joined(
        row: FileScanResultEntity,
        page: FileScanOutcome,
        next: String?,
        first: Boolean,
        listAt: Long?,
    ): FileScanResultEntity {
        val said = FileVerdicts.decide(page)
        val read = if (first) 0 else row.entries
        val inside = page.analysis?.entries?.size ?: 0
        val before = if (first) row.issues.filter { it in OF_THE_HASH } else row.issues - FileLimits.WAITING
        val (listed, found) = (row.findings + said.findings).distinct().partition(::isListed)
        val kept = bounded(found)
        val limits =
            listOfNotNull(
                ENTRIES_LIMIT.takeIf { read + inside > EntryHashes.MAX_LARGE_HASHES },
                FINDINGS_LIMIT.takeIf { kept.size < found.size },
            )
        val waits = LARGE_WAITING.takeIf { next != null && limits.isEmpty() }
        val issues = (before + said.issues + limits + listOfNotNull(waits)).distinct()
        val findings = kept + listed.take(StalkerwareFileAnswer.MAX_ENTRIES)
        val apk = page.apkRisk?.takeIf { it.level.ordinal >= rank(row.apkRisk) }
        return row.copy(
            verdict =
                when {
                    FileVerdict.KNOWN_MALWARE in listOf(row.verdict, said.verdict) -> FileVerdict.KNOWN_MALWARE
                    findings.isNotEmpty() || row.verdict == FileVerdict.RISK -> FileVerdict.RISK
                    else -> FileVerdict.NO_MATCH
                },
            status = if (issues.isEmpty()) FileStatus.COMPLETE else FileStatus.PARTIAL,
            findings = findings,
            issues = issues,
            entries = minOf(read + inside, EntryHashes.MAX_LARGE_HASHES),
            hashesListAtUnix = older(row.hashesListAtUnix, listAt.takeIf { ENGINE_UNAVAILABLE !in said.issues }),
            stalkerwareListAtUnix = row.stalkerwareListAtUnix ?: page.stalkerware?.stamp,
            apkRisk = apk?.level?.name ?: row.apkRisk,
            apkReasons = apk?.reasons?.map { it.name } ?: row.apkReasons,
            apkTrackers =
                (
                    row.apkTrackers +
                        page.analysis
                            ?.apk
                            ?.trackers
                            .orEmpty()
                ).distinct(),
        )
    }

    /**
     * [row] when nothing more of its file will be read, for [issue]: what was found stays, and it is never complete.
     * One that could not even be hashed for a read error is the failure row that it is for any file, its reads used up.
     */
    fun ended(
        row: FileScanResultEntity,
        issue: String,
    ): FileScanResultEntity {
        val end = row.copy(issues = (row.issues - FileLimits.WAITING + issue).distinct())
        return if (FileScanRules.shortRead(end) && end.verdict == FileVerdict.NO_MATCH) {
            end.copy(
                verdict = FileVerdict.UNSCANNED,
                status = FileStatus.FAILED,
                shortReads = FileScanRules.MAX_SHORT_READS,
            )
        } else {
            end.copy(status = FileStatus.PARTIAL)
        }
    }

    /** What fits in a row that the database can read back: its number, and the length of their paths together. */
    private fun bounded(findings: List<FileFinding>): List<FileFinding> {
        var left = MAX_PATHS_CHARS
        return findings.take(MAX_FINDINGS).takeWhile {
            left -= it.path?.length ?: 0
            left >= 0
        }
    }

    private fun rank(level: String?): Int = RiskLevel.entries.firstOrNull { it.name == level }?.ordinal ?: -1

    /** Null is no list at all: older than any. */
    private fun older(
        a: Long?,
        b: Long?,
    ): Long? = if (a == null || b == null) null else minOf(a, b)
}
