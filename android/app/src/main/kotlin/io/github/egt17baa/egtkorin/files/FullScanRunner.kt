// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import io.github.egt17baa.egtkorin.data.eachPage
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/** Who started a full scan: the weekly work (charging and idle) or the user («Análisis completo»). */
enum class FullScanKind { WEEKLY, MANUAL }

/**
 * What a run of the full scan did: the pass's [examined] files and [found] ones (over all its runs), the rows it
 * [forgot], whether a cap cut its walk ([truncated]), whether the pass is [completed] (it walked everything: no cap, no
 * folder it could not list) and how many files per second this run went through ([filesPerSecond], spec §5.5 [S7]:
 * recorded by the emulator test as a number, never a gate).
 */
data class FullScanOutcome(
    val examined: Int,
    val found: Int,
    val forgotten: Int,
    val truncated: Boolean,
    val completed: Boolean,
    val filesPerSecond: Double,
)

/**
 * The full file scan (spec Plan 5b §5.5): [walker]'s files, in its order, handed to [queue] in batches (the same rules
 * as every other file EgtKorin finds by itself: a known match is moved and alerted, a risk only alerted, an unchanged
 * file is not read again).
 *
 * - **One pass, many runs.** The pass's position ([FullScanCursor.lastPath]) is saved in [cursor] after each file, so a
 *   run that is stopped (WorkManager stops the weekly one when the phone is unplugged or used; the user cancels the
 *   manual one) goes on, in the next run of either kind, after the last file done. Runs never overlap (one lock).
 * - Without «Acceso a todos los archivos» ([access]) nothing is read. A run stops, and the pass waits, when the access
 *   is gone, the queue no longer takes the files (the module was switched off), or the analyzer died three times in a
 *   row; [FullScanOutcome.completed] is then false.
 * - A pass that walked everything (no cap of the walk and no folder it could not list, in any of its runs) is
 *   **complete**: the first one sets [FullScanCursor.initialDoneMs]. **[S22]** Only a complete pass forgets the rows
 *   under its roots whose file is gone, and only those whose absence is established now ([Absence], listing again with
 *   [listDir]): a pass that lost the access or a volume half way, or was cut by a cap, forgets nothing. A row under a
 *   folder the walk never enters, or written since the forgetting started, is never forgotten.
 */
@Suppress("LongParameterList") // The plan's collaborators, and the file system's listing for the tests.
class FullScanRunner(
    private val walker: FullScanWalker,
    private val queue: FileScanQueue,
    private val results: FileScanDao,
    /** The user's restores: one goes with the row of its file once that file's absence is established (audit M1). */
    private val restored: RestoredFileDao,
    private val access: StorageAccess,
    private val cursor: FullScanCursorStore,
    private val clock: () -> Long,
    private val listDir: (File) -> List<String>? = { FullScanWalker.boundedList(it, Int.MAX_VALUE)?.toList() },
    private val batch: Int = BATCH,
    /** The analyzer's version now; null: unreadable. */
    private val analyzerVersion: () -> Int? = { null },
) {
    private val lock = Mutex()
    private val examinedState = MutableStateFlow(0)

    /** The files the pass in progress went through (its foreground notification's count). */
    val examined: StateFlow<Int> = examinedState.asStateFlow()

    suspend fun run(kind: FullScanKind): FullScanOutcome = lock.withLock { pass(kind) }

    /**
     * A run only if [start] holds for the cursor read **under the lock** (re-review-2 m-3): a run that waited for
     * another one to end decides on what that one left, never on what it read before. Null: not run.
     */
    suspend fun runWhen(
        kind: FullScanKind,
        start: suspend (FullScanCursor) -> Boolean,
    ): FullScanOutcome? = lock.withLock { if (start(cursor.read())) pass(kind) else null }

    private suspend fun pass(kind: FullScanKind): FullScanOutcome {
        val began = clock()
        if (!Absence.granted(access)) return FullScanOutcome(0, 0, 0, false, false, 0.0)
        var c = cursor.read()
        if (c.passStartedMs == null) {
            val done = c
            c =
                FullScanCursor(began, null, 0, 0, done.lastDoneMs, done.lastFound, done.initialDoneMs)
                    .copy(
                        lastCompleteMs = done.lastCompleteMs,
                        passVersion = readVersion(),
                        completeVersion = done.completeVersion,
                        endedVersion = done.endedVersion,
                    )
            cursor.write(c)
        }
        examinedState.value = c.examined
        val before = c.examined
        val walked = walkOn(c)
        c =
            walked.cursor.copy(
                truncated = walked.cursor.truncated || walker.truncated,
                unlisted = walked.cursor.unlisted || walker.unlisted,
            )
        val speed = speed(c.examined - before, clock() - began)
        val complete = !walked.stopped && !c.truncated && !c.unlisted
        val forgotten = if (complete) forget() else 0
        if (walked.stopped) {
            safeLog("full scan ($kind): stopped, the pass goes on in the next run")
        } else {
            val now = clock()
            c =
                c.copy(
                    passStartedMs = null,
                    lastPath = null,
                    lastDoneMs = now,
                    lastFound = c.found,
                    initialDoneMs = c.initialDoneMs ?: now.takeIf { complete },
                    // Review I-2: only a pass that went through everything backs the weekly freshness; review N3: as
                    // fresh as its start (a pass resumed over days covered its first part days ago).
                    lastCompleteMs = if (complete) c.passStartedMs ?: now else c.lastCompleteMs,
                    completeVersion = completeVersion(c, complete),
                    endedVersion = endedVersion(c),
                )
        }
        cursor.write(c)
        return FullScanOutcome(c.examined, c.found, forgotten, c.truncated, complete, speed)
    }

    /** Where a run's walk ended: the cursor after its last file, and whether it stopped before the walk's end. */
    private class Walked(
        val cursor: FullScanCursor,
        val stopped: Boolean,
    )

    /**
     * Hands the walk after [start]'s last path to the queue, in batches, saving the cursor after each file. Stops when
     * the access is gone, the queue did not take a whole batch (the module is off) or the analyzer died three times.
     */
    private suspend fun walkOn(start: FullScanCursor): Walked {
        var c = start
        var takeUp = true
        val context = currentCoroutineContext()
        val files = walker.walk(c.lastPath, c.examined) { context.isActive }
        for (paths in files.map { it.path }.chunked(batch)) {
            var done = 0
            val result =
                if (Absence.granted(access)) {
                    queue.scanPaths(paths, ScanCause.FULL, takeUpStored = takeUp) { path, examined, found ->
                        done++
                        val count = if (found) c.found + 1 else c.found
                        // The walk's flags go with every write: a run stopped later never loses them (they are
                        // merged, never cleared within a pass), so a resumed run cannot call the pass complete.
                        c =
                            c.copy(
                                lastPath = later(c.lastPath, path),
                                examined = if (examined) c.examined + 1 else c.examined,
                                found = count,
                                truncated = c.truncated || walker.truncated,
                                unlisted = c.unlisted || walker.unlisted,
                            )
                        cursor.write(c)
                        examinedState.value = c.examined
                    }
                } else {
                    null
                }
            takeUp = false
            if (result == null || result.stoppedForCrashes || done < paths.size) return Walked(c, stopped = true)
        }
        // A walk that ended because the run was stopped is not the end of the walk.
        context.ensureActive()
        return Walked(c, stopped = false)
    }

    /** The later of the two paths in the walk's order (a file put back for the analyzer may end after the next). */
    private fun later(
        last: String?,
        path: String,
    ): String = if (last == null || FullScanWalker.ORDER.compare(path, last) > 0) path else last

    /** The rows under the roots whose file is gone, by an established absence [S22] (see the class). */
    private suspend fun forget(): Int {
        val startedAt = clock()
        val listings = HashMap<File, List<String>?>()
        val fresh: (File) -> List<String>? = { d -> listings.getOrPut(d) { listDir(d) } }
        var forgotten = 0
        for (root in walker.rootsNow()) {
            eachPage({ after, limit -> results.under(root.path, after, limit) }) { rows ->
                val gone =
                    rows
                        .filter { Absence.stampedBefore(it.scannedAtMs, startedAt) && !walker.excludes(it.path) }
                        .map { it.path }
                        .filter { Absence.established(File(it), access, fresh, root) }
                // The access is read again right before the delete: withdrawn meanwhile, nothing is forgotten.
                if (gone.isNotEmpty() && Absence.granted(access)) {
                    results.delete(gone)
                    restored.delete(gone)
                    forgotten += gone.size
                }
                true
            }
        }
        return forgotten
    }

    /** Only a complete pass that ran wholly at one (known) version vouches for that version. */
    private fun completeVersion(
        c: FullScanCursor,
        complete: Boolean,
    ): Int? = c.passVersion.takeIf { complete && it != null && it == readVersion() } ?: c.completeVersion

    /** Re-review-2 m-3: a pass that reached its walk's end wholly at one (known) version, complete or not. */
    private fun endedVersion(c: FullScanCursor): Int? {
        val now = readVersion()
        return if (c.passVersion != null && c.passVersion == now) c.passVersion else c.endedVersion
    }

    @Suppress("TooGenericExceptionCaught") // A native call: whatever it throws is an unknown version.
    private fun readVersion(): Int? =
        try {
            analyzerVersion()
        } catch (e: Exception) {
            safeLog("full scan: analyzer version unreadable", e)
            null
        }

    private fun speed(
        files: Int,
        ms: Long,
    ): Double = if (ms > 0) files * MS_PER_SECOND / ms else 0.0

    private companion object {
        /** Paths per call of the queue: its lock is let go between batches, so the watch's files are not held up. */
        const val BATCH = 256
        const val MS_PER_SECOND = 1_000.0
    }
}

/**
 * Whether the full pass is brought forward to the next charging-and-idle window, instead of
 * waiting for the weekly one.
 */
object FullScanCatchUp {
    /**
     * Due while a stored row that would back a positive is of another version ([oldPositives]) and no pass reached the
     * end of its walk wholly at the [current] version ([FullScanCursor.endedVersion]: complete, or cut by a cap or an
     * unlisted folder, re-review-2 m-3). Never with the version unknown (no pass can read at it), and never again once
     * such a pass ran (V5): what it could not refresh (past a cap, on a volume that is away) keeps the gap shown and
     * waits for the weekly pass, not a pass at every window.
     */
    fun due(
        cursor: FullScanCursor,
        current: Int?,
        oldPositives: Boolean,
    ): Boolean = current != null && oldPositives && cursor.endedVersion != current

    /** Whether a stored row that would back a positive ([FileLimits.backsPositive]) is of another version. */
    suspend fun oldPositives(
        results: FileScanDao,
        current: Int,
    ): Boolean = results.groups().any { it.analyzerVersion != current && FileLimits.backsPositive(it.sample()) }
}

/**
 * As the app runs it: after every 15-minute check ([afterPeriodicCheck]) the full pass is brought
 * forward ([enqueue], `files-catch-up`) while [FullScanCatchUp.due]; the brought-forward work ([run]) runs a pass only
 * while it is still due, or goes on with one in progress. With the module off or without access, nothing.
 */
@Suppress("LongParameterList") // The app's collaborators, each replaced by the tests.
class FullScanCatchUpRun(
    private val runner: FullScanRunner,
    private val results: FileScanDao,
    private val cursor: FullScanCursorStore,
    private val version: () -> Int?,
    private val filesOn: suspend () -> Boolean,
    private val enqueue: () -> Unit,
) {
    /** A failure leaves the decision to the next check. */
    @Suppress("TooGenericExceptionCaught") // A read that fails leaves the decision to the next check.
    suspend fun afterPeriodicCheck() {
        try {
            if (filesOn() && due(cursor.read())) enqueue()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("files: catch-up decision failed", e)
        }
    }

    /** True when finished (as [FileScanWorker] reads it): the pass ended, nothing was due, or the module is off. */
    suspend fun run(): Boolean {
        if (!filesOn()) return true
        // Decided under the runner's lock: after a weekly pass that just ended, nothing is due any more.
        runner.runWhen(FullScanKind.WEEKLY) { c -> c.passStartedMs != null || due(c) }
        return cursor.read().passStartedMs == null || !filesOn()
    }

    private suspend fun due(c: FullScanCursor): Boolean {
        val current = version()
        // The rows are only counted while their answer can change something.
        if (current == null || !FullScanCatchUp.due(c, current, oldPositives = true)) return false
        return FullScanCatchUp.oldPositives(results, current)
    }
}
