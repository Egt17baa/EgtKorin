// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.SystemClock
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LARGE_WAITING

/**
 * What is known of a picked or shared file over 256 MiB, which is hashed while it is read and never copied. [file]:
 * the normal file of the phone that its provider handed over, whose pages can be read; null: it cannot be looked
 * inside. [cursor]: the page that it goes on from; null: there is nothing more to read.
 */
data class PickedLarge(
    val file: PhoneFile?,
    val cursor: String? = null,
    /** How many files inside it have been gone through. */
    val entries: Int = 0,
    val spentMs: Long = 0,
    /** How many times in a row the analyzer died in this page, and whether Android ended it each time. */
    val deaths: Int = 0,
    val killed: Boolean = false,
    /** The stalkerware list that every page so far was compared with; null: not one, or not all of them. */
    val comparedAt: Long? = null,
)

/** Whether it can still be looked inside, if the person asks for it. */
val PickedResult.waits: Boolean
    get() =
        large?.cursor != null && decision?.verdict != FileVerdict.KNOWN_MALWARE &&
            LARGE_WAITING in decision?.issues.orEmpty()

/**
 * «Mirar ahora» of a picked or shared file ([PickedLarge]): its pages, one after another, with the limits and the
 * rules of a stored one ([LargeFileRules]). Nothing is stored: what is read joins its result.
 */
internal class PickedPages(
    private val engine: FileScanEngine,
    private val open: suspend (Uri, String) -> OpenedFile?,
    /** Whether the file at this path cannot change without its dates telling it. */
    private val emulated: (String) -> Boolean,
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    private val watchMs: Long = WATCH_MS,
) {
    /**
     * Reads what is left of [first] while [allowed] says so; [said] gets it with each page. Whether nothing is left;
     * false: it was left, and can go on from there.
     */
    @Suppress("ReturnCount") // Nothing to read, or nothing to read it from.
    suspend fun read(
        first: PickedResult,
        allowed: () -> Boolean,
        said: (PickedResult) -> Unit,
    ): Boolean {
        var now = first
        if (!now.waits) return true
        val file = open(now.uri, now.name) ?: return false
        return file.use {
            val same = FileIdentities.steady(first.large?.file?.identity, file.identity)
            if (!same) said(now.ended(CHANGED))
            var going = same
            while (going && now.waits && allowed()) {
                val next = page(file, now, allowed)
                going = next.going
                now = next.result
                said(now)
            }
            !same || !now.waits
        }
    }

    /** What a page leaves, and whether the one after it may be read at once. */
    private class Next(
        val result: PickedResult,
        val going: Boolean = true,
    )

    @Suppress("ReturnCount") // One exit per way a page ends.
    private suspend fun page(
        file: OpenedFile,
        was: PickedResult,
        allowed: () -> Boolean,
    ): Next {
        val large = checkNotNull(was.large)
        val hash = checkNotNull(was.scan).hash
        val left = LargeFileRules.FILE_BUDGET_MS - large.spentMs
        if (left <= 0) return Next(was.ended(TIME_LIMIT))
        val start = elapsedMs()

        fun spent() = was.copy(large = large.copy(spentMs = large.spentMs + (elapsedMs() - start).coerceIn(0, left)))
        val page =
            whileAllowed(allowed, watchMs) {
                engine.page(file, hash, checkNotNull(large.cursor), LargeFileRules.PAGE_MS, left)
            } ?: return Next(spent(), going = false)
        return when (val failure = page.scan.analyzerFailure) {
            null -> {
                when {
                    page.changed || !FileIdentities.steady(large.file?.identity, engine.identity(file)) -> {
                        Next(was.ended(CHANGED))
                    }

                    else -> {
                        read(file, was, spent().joined(page), allowed)
                    }
                }
            }

            ANALYZER_DIED -> {
                died(spent(), page.scan.death)
            }

            ANALYZER_TIMEOUT, INVALID_REPLY -> {
                Next(was.ended(failure))
            }

            else -> {
                Next(spent(), going = false)
            }
        }
    }

    /**
     * [now] is [was] with one page more. Where the same dates may be of other bytes, a complete one is believed only
     * if the whole file still has its hash.
     */
    @Suppress("ReturnCount") // One exit per way the hash does not come.
    private suspend fun read(
        file: OpenedFile,
        was: PickedResult,
        now: PickedResult,
        allowed: () -> Boolean,
    ): Next {
        val sure =
            now.large
                ?.file
                ?.path
                ?.let(emulated) ?: false
        if (sure || now.decision?.status != FileStatus.COMPLETE) return Next(now)
        val hash = whileAllowed(allowed, watchMs) { engine.hashLarge(file) } ?: return Next(was, going = false)
        return when (hash.sha256) {
            null -> Next(now.ended(checkNotNull(hash.hashIssue)))
            now.scan?.hash?.sha256 -> Next(now)
            else -> Next(was.ended(CHANGED))
        }
    }

    /** It is left; twice in the same page, for good. */
    private fun died(
        now: PickedResult,
        death: AnalyzerDeath?,
    ): Next {
        val large = checkNotNull(now.large)
        val killed = death == AnalyzerDeath.KILLED && (large.deaths == 0 || large.killed)
        val dead = now.copy(large = large.copy(deaths = large.deaths + 1, killed = killed))
        if (large.deaths + 1 < LargeFileRules.DEATHS) return Next(dead, going = false)
        return Next(dead.ended(if (killed) FileScanRules.KILLED else ANALYZER_DIED))
    }

    private companion object {
        const val WATCH_MS = 1_000L
        const val ANALYZER_DIED = "analyzer_died"
        const val ANALYZER_TIMEOUT = "analyzer_timeout"
        const val INVALID_REPLY = "invalid_reply"
        const val TIME_LIMIT = "time_limit"
        const val CHANGED = "changed"
    }
}

/** This result as the row that a stored file would have, for the rules that both share; it is never stored. */
private fun PickedResult.asRow(): FileScanResultEntity {
    val scan = checkNotNull(scan)
    val decision = checkNotNull(decision)
    return FileScanResultEntity(
        path = "",
        size = scan.hash.size,
        mtimeMs = 0,
        sha256 = scan.hash.sha256,
        verdict = decision.verdict,
        status = decision.status,
        findings = decision.findings,
        issues = decision.issues,
        entries = large?.entries ?: 0,
        analyzerVersion = 0,
        hashesListAtUnix = null,
        scannedAtMs = 0,
        moveFailure = null,
        alertedKind = null,
        apkRisk = scan.apkRisk?.level?.name,
        apkTrackers =
            scan.analysis
                ?.apk
                ?.trackers
                .orEmpty(),
    )
}

private fun PickedResult.with(row: FileScanResultEntity): PickedResult {
    val decision = FileDecision(row.status, row.verdict, row.findings, row.issues)
    return copy(decision = decision)
}

/** Nothing more of it is read, for [issue]. */
private fun PickedResult.ended(issue: String): PickedResult =
    with(LargeFileRules.ended(asRow(), issue)).copy(large = large?.copy(cursor = null))

/** This result with what one more [page] says. */
private fun PickedResult.joined(page: FilePage): PickedResult {
    val large = checkNotNull(large)
    val scan = checkNotNull(scan)
    val first = large.cursor.isNullOrEmpty()
    val row = LargeFileRules.joined(asRow(), page.scan, page.next, first, listAt = null)
    val at = page.scan.stalkerware?.listAt
    val comparedAt = if (first) at else large.comparedAt.takeIf { it == at }
    val apk = page.scan.analysis?.apk ?: scan.analysis?.apk
    val risk = page.scan.apkRisk?.takeIf { it.level.name == row.apkRisk } ?: scan.apkRisk
    return with(row).copy(
        scan =
            scan.copy(
                analysis =
                    page.scan.analysis?.copy(
                        findings = emptyList(),
                        entries = emptyList(),
                        apk = apk?.copy(trackers = row.apkTrackers),
                    ),
                apkRisk = risk,
                stalkerware =
                    comparedAt
                        ?.takeIf { page.next == null && StalkerwareFileAnswer.readWhole(row) }
                        ?.let { StalkerwareFileAnswer(it, own = false, entries = emptyList(), whole = true) }
                        ?: matched(scan.stalkerware, page.scan.stalkerware),
            ),
        large =
            large.copy(
                cursor = page.next.takeIf { LARGE_WAITING in row.issues },
                entries = row.entries,
                deaths = 0,
                killed = false,
                comparedAt = comparedAt,
            ),
    )
}

/** The comparison that says more: the last match, if there is one. It is not whole. */
private fun matched(
    before: StalkerwareFileAnswer?,
    now: StalkerwareFileAnswer?,
): StalkerwareFileAnswer? {
    fun StalkerwareFileAnswer.found() = own || entries.isNotEmpty()
    val all = listOfNotNull(now, before)
    return (all.firstOrNull { it.found() } ?: all.firstOrNull())?.copy(whole = false)
}
