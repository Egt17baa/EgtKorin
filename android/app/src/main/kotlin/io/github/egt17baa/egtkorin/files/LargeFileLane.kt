// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Reads inside the files over 256 MiB that wait for it ([FileLimits.waits]), in pages, while [mayRun] says that the
 * phone can take it ([LargeFilePower]): one file at a time, the one begun first, from the page where it was.
 *
 * - **Never in the way.** A page lasts about 3 s and is asked for with no lock of [queue] held; what it says is written
 *   in the queue's turn ([FileScanQueue.largeTurn]), after whatever waits for it, and then the analyzer is let go. So a
 *   new file, or a QR, waits for one page at most; one huge entry may make that page longer.
 * - **Nor against the phone.** [mayRun] is asked while a page or a hash is read too: unplugged, hot or saving battery,
 *   it is left at once, and the file waits for its next turn. It is not a death, nor a start of its hash. So it is
 *   when the person asks for a file ([look]), which goes before all the others.
 * - **Nothing is lost.** Each page's findings, entry hashes and the next cursor are stored together. The time of a page
 *   is counted before it is asked for, so a phone that is switched off half way has counted it too.
 * - **Of one file.** Before and after each page, the file is the one its row was made from (device, number, size and
 *   dates). If not, it is read and hashed again as any file: with the same bytes it goes on where it was; with others,
 *   or if the analyzer itself says that it changed, it begins again, once. The second time it ends, partial.
 * - **It ends.** 15 minutes a file; a page whose analyzer dies twice, a file that cannot be hashed in 10 minutes, or
 *   any page that says it cannot go on, leave it partial with that reason, and it waits no more. Only the last page,
 *   with no reason against it in any, makes it complete ([LargeFileRules.joined]).
 */
@Suppress("TooManyFunctions", "LongParameterList") // Its steps, each named; its collaborators and two clocks.
class LargeFileLane(
    private val queue: FileScanQueue,
    private val engine: FileScanEngine,
    private val results: FileScanDao,
    private val rows: FileRows,
    private val mayRun: () -> Boolean,
    private val hashesListAt: () -> Long?,
    /** Null: not known, and then nothing is read. */
    private val analyzerVersion: () -> Int?,
    private val clock: () -> Long,
    /** A clock that only goes forward. */
    private val elapsedMs: () -> Long,
    /** Whether a path is on a volume whose dates can be believed, as in [FileScanQueue]. */
    private val emulated: (String) -> Boolean,
    /** How often [mayRun] is asked while something is read. */
    private val watchMs: Long = WATCH_MS,
) {
    private val one = Mutex()

    /** How many wait for [look]: the lane gives way to them at once. */
    private val asked = AtomicInteger()

    /** Whether the run of now may go on. */
    private var allowed: () -> Boolean = mayRun

    /** Whether the person asked for the file ([look]). */
    private var wanted = false

    /** Whether this run has read something already. */
    private var busied = false

    /** [FileScanQueue.listsSince] of the step of now, for every write of it. */
    private var since = 0

    private enum class Step { ON, PASS, STOP }

    /** Whether a file waits for the lane. */
    suspend fun waits(): Boolean = rows.halfRead().isNotEmpty()

    /** Reads what it can in [runMs], and stops between two pages. Nothing if it is running already. */
    suspend fun run(runMs: Long = RUN_MS) {
        if (!one.tryLock()) return
        try {
            allowed = { asked.get() == 0 && mayRun() }
            wanted = false
            work(elapsedMs() + runMs)
        } finally {
            one.unlock()
        }
    }

    /**
     * Reads the file at [path] now, and no other, while [mayGoOn] says so, and tells [examined] how many files inside
     * it has read. Whether it waits for nothing more; false: it was left, and goes on in its turn.
     */
    suspend fun look(
        path: String,
        mayGoOn: () -> Boolean,
        examined: (Int) -> Unit,
    ): Boolean {
        asked.incrementAndGet()
        try {
            one.lock()
        } finally {
            asked.decrementAndGet()
        }
        try {
            allowed = mayGoOn
            wanted = true
            busied = false
            var row = waiting(path)
            while (row != null && allowed()) {
                examined(row.entries)
                val before = row.sha256 to rows.progressOf(path)
                val step = step(path)
                row = waiting(path)
                // Nothing can be done with it now.
                if (step == Step.STOP || row?.sha256 to rows.progressOf(path) == before) break
            }
            return row == null
        } finally {
            one.unlock()
        }
    }

    private suspend fun waiting(path: String) = results.get(path)?.takeIf(FileLimits::waits)

    private suspend fun work(until: Long) {
        val passed = HashSet<String>()
        busied = false
        while (elapsedMs() < until && allowed()) {
            currentCoroutineContext().ensureActive()
            val waiting = rows.halfRead().filterNot { it in passed }
            val path = waiting.firstOrNull { !busied && notHashed(it) } ?: waiting.firstOrNull() ?: return
            when (step(path)) {
                Step.ON -> Unit
                Step.PASS -> passed += path
                Step.STOP -> return
            }
        }
    }

    /** The ones of over 4 GiB, which go before the rest: they have no other moment. */
    private suspend fun notHashed(path: String): Boolean = results.get(path)?.let { it.sha256 == null } ?: false

    /** One step of the file at [path]: its hash, a page, or its end. */
    @Suppress("ReturnCount") // One exit per reason to do nothing.
    private suspend fun step(path: String): Step {
        // Before the row is read: lists may be withdrawn between two of its turns.
        since = queue.listsSince
        // Behind whatever the queue is doing.
        val at = turn { At(results.get(path), rows.progressOf(path)) } ?: return Step.STOP
        val row = at.row?.takeIf(FileLimits::waits) ?: return Step.PASS
        val place = at.place ?: return Step.PASS
        val version = analyzerVersion() ?: return Step.STOP
        if (place.analyzerVersion != version) {
            turn { again(path) }
            return Step.PASS
        }
        val ended = endOf(row, place)
        if (ended != null) return end(row, place, ended)
        if (row.sha256 == null && hashWaits(place)) return Step.PASS
        val file = openOrNull(path) ?: return Step.PASS
        busied = true
        return file.use {
            when {
                row.sha256 == null -> hash(it, row, place)
                isOf(row, it.identity) -> page(it, row, place)
                else -> changed(row, place, sure = false)
            }
        }
    }

    /** [FileScanQueue.largeTurn] of the step of now. */
    private suspend fun <T : Any> turn(work: suspend FileScanQueue.LargeTurn.() -> T) = queue.largeTurn(since, work)

    private class At(
        val row: FileScanResultEntity?,
        val place: LargeFileProgressEntity?,
    )

    /** Not now: it is not the run's first step, or it was cut too many times in a row, and then it is once a day. */
    private fun hashWaits(place: LargeFileProgressEntity): Boolean {
        val often = place.cuts >= LargeFileRules.HASH_CUTS && clock() - place.cutAtMs in 0 until LargeFileRules.DAY_MS
        return busied || (often && !wanted)
    }

    /** [place] once its hash was left before its end, which counts if it was not the person who asked. */
    private fun cut(place: LargeFileProgressEntity): LargeFileProgressEntity {
        if (wanted) return place
        return place.copy(cuts = place.cuts + 1, cutAtMs = clock())
    }

    /** Why nothing more of the file at [place] is to be read; null: it goes on. */
    private fun endOf(
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
    ): String? =
        when {
            row.sha256 == null -> TOO_LARGE.takeIf { place.deaths >= LargeFileRules.HASH_STARTS }
            place.deaths >= LargeFileRules.DEATHS -> diedOf(place)
            place.spentMs >= LargeFileRules.FILE_BUDGET_MS -> TIME_LIMIT
            else -> null
        }

    /**
     * The hash of a file of over 4 GiB (10 minutes at most, as a whole run, so it is the first thing in one): each
     * start is counted first, in case nobody is left to say how it ended. Then the queue goes on with it as with any
     * other file. Left before its end ([whileAllowed]), that start does not count, unless it had a whole run for
     * itself: it is one more of its cuts ([cut]).
     */
    @Suppress("ReturnCount") // One exit per way it does not reach its end.
    private suspend fun hash(
        file: OpenedFile,
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
    ): Step {
        val begun = place.copy(deaths = place.deaths + 1, cuts = 0)
        if (!rows.setProgress(place, begun)) return Step.PASS
        val start = elapsedMs()

        suspend fun left() {
            if (elapsedMs() - start < RUN_MS) rows.setProgress(begun, cut(place))
        }
        val hash = whileAllowed(::left) { engine.hashLarge(file) } ?: return Step.STOP
        return withContext(NonCancellable) {
            when {
                hash.sha256 != null && !FileIdentities.steady(file.identity, engine.identity(file)) -> {
                    changed(row, begun, sure = true)
                }

                hash.sha256 != null -> {
                    turn { if (isAt(begun)) hashed(place.path, file, hash) }
                    Step.PASS
                }

                hash.hashIssue == TIME_LIMIT -> {
                    end(row, begun, TOO_LARGE)
                }

                hash.hashIssue == FileScanRules.NOT_READ && begun.deaths >= LargeFileRules.HASH_STARTS -> {
                    end(row, begun, FileScanRules.NOT_READ)
                }

                hash.hashIssue == FileScanRules.NOT_READ -> {
                    Step.PASS
                }

                // The engine, and not the file: this start does not count.
                else -> {
                    rows.setProgress(begun, place)
                    Step.STOP
                }
            }
        }
    }

    /** [work], which is left at once when the run may not go on; then [left]. */
    private suspend fun <T : Any> whileAllowed(
        left: suspend () -> Unit,
        work: suspend () -> T,
    ): T? = whileAllowed(allowed, watchMs, left, work)

    @Suppress("ReturnCount") // One exit per way a page ends.
    private suspend fun page(
        file: OpenedFile,
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
    ): Step {
        val left = LargeFileRules.FILE_BUDGET_MS - place.spentMs
        val begun = place.copy(spentMs = place.spentMs + minOf(LargeFileRules.CHARGED_MS, left))
        if (!rows.setProgress(place, begun)) return Step.PASS
        // Read first: a list that comes meanwhile leaves the page stamped with the older one.
        val listAt = hashesListAt()
        val start = elapsedMs()

        fun spent() = place.copy(spentMs = place.spentMs + (elapsedMs() - start).coerceIn(0, left))
        val page =
            whileAllowed({ rows.setProgress(begun, spent()) }) {
                engine.page(file, hashOf(row), place.cursor, LargeFileRules.PAGE_MS, left)
            } ?: return Step.STOP
        val now = spent()
        if (!rows.setProgress(begun, now)) return Step.PASS
        return when (val failure = page.scan.analyzerFailure) {
            null -> {
                when {
                    page.changed -> changed(row, now, sure = true)
                    isOf(row, engine.identity(file)) -> read(file, row, now, page, listAt)
                    else -> changed(row, now, sure = false)
                }
            }

            ANALYZER_DIED -> {
                died(row, now, page.scan.death)
            }

            ANALYZER_TIMEOUT, INVALID_REPLY -> {
                end(row, now, failure)
            }

            else -> {
                Step.STOP
            }
        }
    }

    /**
     * [page] joins what was read of its file. Off an emulated volume the same dates may be of other bytes, so there the
     * page that would make it complete is believed only if the whole file still has the hash of its [row].
     */
    @Suppress("ReturnCount") // One exit per way the hash does not come.
    private suspend fun read(
        file: OpenedFile,
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
        page: FilePage,
        listAt: Long?,
    ): Step {
        if (emulated(place.path) || !completes(row, place, page)) return joined(file, place, page, listAt)
        val start = elapsedMs()

        fun spent() = place.copy(spentMs = place.spentMs + (elapsedMs() - start).coerceAtLeast(0))
        val hash = whileAllowed({ rows.setProgress(place, spent()) }) { engine.hashLarge(file) } ?: return Step.STOP
        val now = spent()
        if (!rows.setProgress(place, now)) return Step.PASS
        return when (hash.sha256) {
            null -> joined(file, now, page.with(checkNotNull(hash.hashIssue)), listAt)
            row.sha256 -> joined(file, now, page, listAt)
            else -> changed(row, now, sure = true)
        }
    }

    private fun completes(
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
        page: FilePage,
    ): Boolean {
        val end = LargeFileRules.joined(row, page.scan, page.next, place.cursor.isEmpty(), listAt = null)
        // A list that comes later takes that reason away without opening the file.
        return LargeFileRules.onlyWithoutList(end.issues) && end.verdict != FileVerdict.KNOWN_MALWARE
    }

    private fun FilePage.with(issue: String): FilePage {
        val said = scan.analysis?.let { it.copy(issues = it.issues + issue) }
        return copy(scan = scan.copy(analysis = said))
    }

    /** Whether [now] names the file that [row] was made from. Anything not known: no. */
    private fun isOf(
        row: FileScanResultEntity,
        now: FileIdentity?,
    ): Boolean = FileIdentities.sameFile(row.copy(skippable = true), now, emulated(row.path))

    /**
     * The file is not the one of [row] any more, or may not be; [sure]: nothing read of it holds, whatever its bytes.
     * It is read again, which takes of its time too, and then waits for the next run: somebody may be writing it.
     */
    private suspend fun changed(
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
        sure: Boolean,
    ): Step =
        turn {
            if (!isAt(place)) return@turn Step.PASS
            val start = elapsedMs()
            reread(row)
            val took = elapsedMs() - start
            val now = results.get(row.path)?.takeIf(FileLimits::waits)
            val stored = rows.progressOf(row.path)
            if (now == null || stored == null) return@turn Step.PASS
            val at = stored.copy(spentMs = stored.spentMs + took.coerceIn(0, LargeFileRules.FILE_BUDGET_MS))
            if (!rows.setProgress(stored, at)) return@turn Step.PASS
            if (!sure && now.sha256 == row.sha256) return@turn Step.PASS
            if (place.restarts < LargeFileRules.RESTARTS) {
                val again = at.copy(cursor = if (sure) "" else at.cursor, deaths = 0, restarts = place.restarts + 1)
                rows.setProgress(at, again)
            } else {
                store(LargeFileRules.ended(now, CHANGED).copy(scannedAtMs = clock()), kept(now), null)
            }
            Step.PASS
        } ?: Step.STOP

    /** The next window tries the same page again, once. */
    private suspend fun died(
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
        death: AnalyzerDeath?,
    ): Step {
        val killed = death == AnalyzerDeath.KILLED && (place.deaths == 0 || place.killed)
        val dead = place.copy(deaths = place.deaths + 1, killed = killed)
        if (rows.setProgress(place, dead) && dead.deaths >= LargeFileRules.DEATHS) end(row, dead, diedOf(dead))
        return Step.STOP
    }

    /** Who ended the analyzer, if it was the same each time. */
    private fun diedOf(place: LargeFileProgressEntity) = if (place.killed) FileScanRules.KILLED else ANALYZER_DIED

    /** What [page] says joins the row of now, with the next cursor; all in one write. */
    private suspend fun joined(
        file: OpenedFile,
        place: LargeFileProgressEntity,
        page: FilePage,
        listAt: Long?,
    ): Step =
        turn {
            val row = results.get(place.path)?.takeIf { isAt(place) } ?: return@turn Step.PASS
            val next = page.next
            val all = LargeFileRules.joined(row, page.scan, next, place.cursor.isEmpty(), listAt)
            val grown = if (next == null) all.copy(scannedAtMs = clock()) else all
            val said =
                page.scan.analysis
                    ?.entries
                    .orEmpty()
                    .map { it.second }
            // Past the limit the row says so, and these are the first ones.
            val entries = (kept(row) + said).take(EntryHashes.MAX_LARGE_HASHES)
            if (grown.verdict == FileVerdict.KNOWN_MALWARE) {
                known(file, grown, entries)
            } else {
                val after =
                    next
                        ?.takeIf {
                            FileLimits.waits(
                                grown,
                            )
                        }?.let { place.copy(cursor = it, pages = place.pages + 1, deaths = 0, killed = false) }
                store(grown, entries, after)
            }
            Step.ON
        } ?: Step.STOP

    /** The file waits no more, for [issue]; what was found in it stays. */
    private suspend fun end(
        row: FileScanResultEntity,
        place: LargeFileProgressEntity,
        issue: String,
    ): Step =
        turn {
            val now = results.get(row.path)?.takeIf { isAt(place) } ?: return@turn Step.PASS
            store(LargeFileRules.ended(now, issue).copy(scannedAtMs = clock()), kept(now), null)
            Step.ON
        } ?: Step.STOP

    /** Nobody wrote the row meanwhile. */
    private suspend fun isAt(place: LargeFileProgressEntity): Boolean = rows.progressOf(place.path) == place

    private suspend fun kept(row: FileScanResultEntity): Set<String> =
        row.sha256
            ?.let { rows.entriesOf(row.path, it) }
            .orEmpty()
            .mapTo(LinkedHashSet(), EntryHashes::hex)

    /** The hash that the row has, which was compared when it was read. */
    private fun hashOf(row: FileScanResultEntity) =
        FileHash(
            hashesLoaded = true,
            sha256 = row.sha256,
            size = row.size,
            hashIssue = null,
            known = false,
            nameFlags = 0,
            nameRuleRan = true,
        )

    private suspend fun openOrNull(path: String): OpenedFile? =
        try {
            engine.open(FileSource.Path(File(path)))
        } catch (e: IOException) {
            safeLog("large files: a file could not be opened", e)
            null
        } catch (e: SecurityException) {
            safeLog("large files: a file could not be opened", e)
            null
        }

    private companion object {
        /** Android stops a work after 10 minutes. */
        const val RUN_MS = 9 * 60_000L
        const val WATCH_MS = 1_000L
        const val ANALYZER_DIED = "analyzer_died"
        const val ANALYZER_TIMEOUT = "analyzer_timeout"
        const val INVALID_REPLY = "invalid_reply"
        const val TIME_LIMIT = "time_limit"
        const val TOO_LARGE = "too_large"
        const val CHANGED = "changed"
    }
}
