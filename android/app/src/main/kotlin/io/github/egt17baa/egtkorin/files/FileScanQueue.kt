// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileRowGroup
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import io.github.egt17baa.egtkorin.data.eachPage
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.takesNoMarkBack
import io.github.egt17baa.egtkorin.lists.without
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.nio.file.Paths

/**
 * The file scan queue (spec Plan 5b §5.1, §5.2, §5.5, §5.6): the one place where files EgtKorin found by itself (the
 * watchers, the recovery and periodic checks, the full scan) are scanned, stored, moved and alerted.
 *
 * - **One file at a time**, under one [Mutex], on [dispatcher]; cancellation is checked between files. With the module
 *   off (`Settings.filesEnabled`, read fail-safe), without «Acceso a todos los archivos» ([access], read at the start
 *   of every call, never «granted» when unknown) every call returns 0 / null and touches nothing.
 * - **Skipped**, never opened: what is in Android's trash (`.trashed-`), anything under EgtKorin's own folders
 *   ([privateDirs]), and a temporary name (`.crdownload`, `.part`, `.partial`, `.download`, `.tmp`, and the
 *   `.pending-` prefix), but for a full scan ([ScanCause.FULL]) once its file has not changed for a day
 *   ([FileScanRules.changedLately]): any file may take such a name. A good result stored for one goes when its file
 *   changes ([skipped]).
 * - **Unchanged** files are not read again: on an emulated volume ([emulated]) only, the same path and the same
 *   inode, size, mtime and ctime in nanoseconds ([FileIdentities.sameFile]; a row may be skipped only when
 *   the file did not change while it was read and was not written just before, [FileIdentities.skippable]), the same
 *   [analyzerVersion], and no inner hash or the same `hashes` list ([hashesListAt]). On any other volume, or one that
 *   cannot be classified, the file is always read and hashed again, and only its analysis is skipped when the hash, the
 *   analyzer version and the list are the stored ones (CRY-024). Never unchanged: a HASHED row (its scan was cut), a
 *   row the reader could not make sense of (an unknown verdict or status, Task 4 M3, [N19]), one whose failure may pass
 *   (`engine_unavailable`, `analyzer_unavailable`, and `no_hash_list` once there is a list) and a pending move [S9]
 *   (a known match with no `moveFailure` that the user did not restore). A FAILED row by `analyzer_died` (or
 *   `analyzer_timeout`), and a RISK row kept through that death (PARTIAL: a re-read of the same bytes that was not
 *   COMPLETE carries the old risk), is not read again until its bytes or the analyzer change,
 *   since it would kill the analyzer again; but like any row it is skipped only when skippable, so a file first read
 *   inside the racy window (written just before) is read once more, and may kill the analyzer once more: at most two
 *   deaths for a fresh file, and no third once its row is skippable.
 * - **A short read** (Tasks 27+28 round 4): a row whose hash step could not read the whole file (no hash and
 *   `unreadable`: «No se pudo analizar») is read again at the same size and date, since a cache that served it short
 *   may serve it whole later, but bounded: on the next pass, then after 15 min, 1 h, 4 h and 16 h
 *   ([FileScanRules.shortReadWait], each read counted in `shortReads`), and never on its own after
 *   [FileScanRules.MAX_SHORT_READS] reads; it stays «No se pudo analizar» until its size or date changes, which starts
 *   the count again. A file hashed whole whose analysis says `unreadable` (an encrypted or unsupported entry, a broken
 *   archive) is a fixed property of that content: it keeps its result and is «unchanged».
 * - **A failed move** of a known match (final review I1: no space, read-only storage, no permission, an I/O error) may
 *   pass: the row is never «unchanged» and is taken up again on its own once it is [RETRY_AFTER_MS] old, at most
 *   [FileScanRules.MOVE_RETRIES] times at the same hash ([FileScanRules.moveRetryDue]); after that it waits for the
 *   user's «Reintentar» ([moveByUser]) or for its content to change. It stays a known match (the shield stays red)
 *   until it is moved, or gone (the recovery scan forgets it). The same reason is never alerted twice; another one is.
 *   A move that throws (review F-M3) is left pending and counted the same way; after [FileScanRules.MOVE_RETRIES]
 *   throws at the same hash it is a failed move ([MoveFailure.OTHER]), alerted.
 * - **Per file** [B3]: open ⇒ [FileScanEngine.hash] ⇒ its HASHED row **stored** (known match or unscanned, the name
 *   rule's findings and the hash step's issues, so a name rule that did not run is kept as `engine_unavailable`) ⇒
 *   [FileScanEngine.analyze] ⇒ [FileVerdicts.decide] ⇒ the final row ⇒ for a known match whose path and hash were not
 *   restored by the user, [Quarantine.move]: moved, the path's row goes and the alert goes with the quarantine row;
 *   not moved, `moveFailure` and an alert; changed, the file is scanned once more (once), and changed again is a
 *   failed move for `OTHER`, alerted and tried again (audit C1: a known match ends moved or alerted). A risk is
 *   alerted and never moved.
 * - **[D5-M6]** a call stopped because the analyzer was released (the app queue's «Pausar») ends as
 *   `analyzer_unavailable`: such a file is put back, once, at the end of the pass, and if the analyzer is still not
 *   there it keeps its HASHED row (the next pass takes it again); it is never stored as «No se pudo analizar». A
 *   known match does not wait for the analyzer: its hash is the verdict, and it is moved.
 * - **The stalkerware list** goes apart: a match is a risk pointed out, never a reason to move a file, and a row not
 *   compared with it is not read again for that, but for an archive whose entry hashes are not stored
 *   ([rematchListed]).
 * - **A read of 0 bytes** is never a result: through the mount an empty file and one
 *   Android hands over empty cannot be told apart, and what the watch heard is in memory only. With a `MODIFY` or a
 *   move known it is the failure row ([readEmptyAfterModify]); else it never replaces a row that knows more
 *   ([emptyReadKeeps], Rule B), and where it may write it is the neutral row `read_empty` (Rule A, the floor,
 *   in [FileVerdicts.decide]): «Leído vacío», a declared limit, never «Sin coincidencias».
 * - **A file over 256 MiB** is hashed and compared here, and only looked at inside: unless that is all there is to see
 *   of it, its row says that it waits ([FileLimits.waits]) and [LargeFileLane] reads the rest, a page at a time and
 *   never while this queue works ([largeTurn]). One over 4 GiB waits even for its hash.
 * - **Three analyzer deaths in a row**, on different files, stop the pass ([PassResult.stoppedForCrashes]) and set
 *   [analyzerUnstable] until the next pass; an answer of the analyzer sets the count back to 0.
 * - Alerts (spec §5.2 point 3): the row is stored, then [alerts] is told, then the mark is written; each of those runs
 *   to its end once started, alone with [sweeper]'s sweeps. [sweeper] sweeps at the start of every pass.
 * - When it goes idle (nothing offered is waiting), the engine's scan context is let go
 *   ([FileScanEngine.releaseContext]), and with it the isolated analyzer if no call uses it (`releaseIfIdle`: a call of
 *   the app queue that shares it is never stopped); the next call binds it again.
 *
 * A Room write that fails ends the call with its exception; what was stored stays.
 */
@Suppress(
    "LongParameterList", // The plan's collaborators.
    "TooManyFunctions", // One function per step of the scan.
    "LargeClass", // The watch's hand-off and lane A's re-match fit alone; merged, a pass's steps stay in one place.
)
class FileScanQueue(
    private val engine: FileScanEngine,
    private val results: FileScanDao,
    private val quarantine: Quarantine,
    private val restored: RestoredFileDao,
    private val alerts: FileAlertSink,
    private val settings: SettingsRepository,
    private val access: StorageAccess,
    private val hashesListAt: () -> Long?,
    /** `KorinNativeApi.nativeAnalyzerVersion` [N8]. */
    private val analyzerVersion: () -> Int,
    private val clock: () -> Long,
    /** Whether the phone is plugged in. False, the default and when it is not known, only means to wait. */
    private val charging: () -> Boolean = { false },
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** EgtKorin's own folders: nothing under them is ever scanned. */
    private val privateDirs: () -> List<File> = { emptyList() },
    /** The process's alert sweep: run at the start of every pass, and the lock each write shares with it. */
    private val sweeper: AlertSweeper? = null,
    /**
     * Whether a path is on an emulated volume ([FileIdentities.emulated]). False (the default, and for an unknown
     * volume) means its files are always read and hashed again: on a large SD card that costs a full read of every
     * file at every pass that offers it (the analysis is still skipped when the hash is the stored one), the price of
     * never trusting metadata that an app can set back there.
     */
    private val emulated: (String) -> Boolean = { false },
    /**
     * Whether the device's number tells another file there ([FileIdentities.anotherFile]): only on a volume known not
     * to be emulated. Android may give the phone's storage another one at each boot, and as the phone starts it may
     * not know yet which volume a path is on: what is known of a file is not lost for that number alone.
     */
    private val numbered: (String) -> Boolean = { !emulated(it) },
    /** The wall clock the racy window is measured against (file times are wall-clock times). */
    private val wallMs: () -> Long = System::currentTimeMillis,
    /** Whether an offered path goes before the bulk ([FilePriority.urgent], audit D-1). */
    private val urgent: (String) -> Boolean = FilePriority::urgent,
    /**
     * Where rows and the entry hashes of containers are written (route S). Rows only by default: then
     * no container is matched with a new list without a read.
     */
    private val rows: FileRows = FileRows.rowsOnly(results),
    /** Lists a folder again (null: it could not be): whether a file that could not be opened is gone. */
    private val listDir: (File) -> List<String>? = { FullScanWalker.boundedList(it, Int.MAX_VALUE)?.toList() },
    /**
     * The shared-storage roots of now (the full scan's): a file's absence is established climbing up to the root it
     * is under, as the full scan's forgetting does (re-review-3 m-1). Under none: its own folder only.
     */
    private val roots: () -> List<File> = { emptyList() },
    /**
     * Detection (b), step 1: whether the gate cannot say «no `MODIFY` was heard» of
     * a path ([LookGate.mayHaveBeenWritten]); one whose read finds 0 bytes is a contradiction, never «complete». The
     * process's gate, which the watch tells.
     */
    private val written: (String) -> Boolean = LookGate.process::mayHaveBeenWritten,
    /** Each whole read ([LookGate.read]), so a close's look that reads bytes with no `MODIFY` is counted. */
    private val looked: (String, Long) -> Unit = LookGate.process::read,
    /** The first look at a path since its arrival ([Arrivals.firstLook]); the process's gate in the app. */
    private val firstLook: (String) -> Boolean = LookGate.process.arrivals::firstLook,
    /**
     * Case 2: whether the gate vouches that a path names a new file, never written
     * ([LookGate.vouchesNew]). The process's gate in the app.
     */
    private val vouched: (String) -> Boolean = LookGate.process::vouchesNew,
    /**
     * Case 3: the wall time this boot started at, to compare with a row's `scannedAtMs`
     * ([clock]). Null (the default, and when it cannot be known): no row counts as stored before this boot.
     */
    private val bootedAtMs: () -> Long? = { null },
    /** Whether a path may be opened now ([LookGate.mayLookAgain]). The process's gate in the app. */
    private val mayLook: (String) -> Boolean = { LookGate.process.mayLookAgain(it, periodic = false) },
    /** A file's `stat` (null: unreadable): when a temporary name last changed. */
    private val stamp: (File) -> FileIdentity? = FileStamps::read,
    /** The lists withdrawn while a call runs: none of its writes brings their date back. */
    private val withdrawals: ListWithdrawals = ListWithdrawals(),
) : FileOffers {
    private val lock = Mutex()

    /** [ListWithdrawals.since] of the call that has [lock]: taken before it reads any row. */
    private var since = 0
    private val progressState = MutableStateFlow(FileScanProgress.IDLE)
    private val unstable = MutableStateFlow(false)

    /** Where the current call stands ([FileScanProgress.IDLE] when none runs). */
    val progress: StateFlow<FileScanProgress> = progressState.asStateFlow()

    /** True after a pass stopped for three analyzer deaths in a row, until the next pass starts. */
    val analyzerUnstable: StateFlow<Boolean> = unstable.asStateFlow()

    // The watchers' paths, waiting for the drain, risky ones first (audit D-1); guarded by [pendingLock].
    private val pendingLock = Any()
    private val pending = PendingPaths(urgent = urgent)
    private val waitingState = MutableStateFlow(0)

    /** How many offered paths wait for the drain (the Files tab shows a backlog, audit D-1). */
    val waiting: StateFlow<Int> = waitingState.asStateFlow()

    private val lossState =
        MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /**
     * A batch taken by [offer] and thrown away unscanned: the running watch counts a loss.
     * No replay: a watch that starts later runs its own start recovery.
     */
    override val losses: Flow<Unit> = lossState.asSharedFlow()

    private val unexplainedState =
        MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /**
     * The twin: a `CREATE` or `MOVED_TO` whose first look found the file the stored
     * row already describes (same inode, and device where it counts, no end heard before it): one file cannot explain
     * that arrival, so the running watch counts a loss and its recovery lists the folder. No replay.
     */
    override val unexplained: Flow<Unit> = unexplainedState.asSharedFlow()
    private var draining = false
    private val drainScope = CoroutineScope(SupervisorJob() + dispatcher)

    /** Whether [retryStored] ran once in this queue (a pending move is then retried only once it is a minute old). */
    private var storedTakenUp = false

    /**
     * Scans [paths] in order, as one pass ([cause]: only a full scan reads old temporary names). Returns what the pass
     * did; with the module off or without access, [PassResult] of zeros. [takeUpStored]: what the queue left for later
     * is taken up too (see [runPass]; the full scan asks it of its first batch only). [onDone] is told each path once
     * the pass is done with it (scanned, skipped, unchanged or not opened): whether it was looked at, or skipped by
     * rule and so not examined, and whether it was found a known match or a risk; a path put back
     * for the analyzer is told when its second try ends. A path the pass never reached is never told. A pass that could
     * not run at all (module off, access unreadable) answers [PassResult.ran] false (review I-1 of lane 2).
     */
    suspend fun scanPaths(
        paths: Collection<String>,
        cause: ScanCause,
        takeUpStored: Boolean = true,
        onDone: (suspend (path: String, examined: Boolean, found: Boolean) -> Unit)? = null,
    ): PassResult =
        serial(NOT_RUN) {
            runPass(paths.distinct().toMutableList(), takeUpStored, cause == ScanCause.FULL, onDone)
        }

    /**
     * One pass over [left], which it empties as it goes: whatever is still in it when the pass stops (three analyzer
     * deaths) or throws was not scanned. With [takeUpStored], what the queue left for later is taken up again: first
     * the stored hashes not compared with the list of now ([rematch]: a new match is moved before anything else), and
     * after [left] the rows to retry ([retryStored]) (review C1, I2), so a new download never waits behind old retries
     * (Task 16 m-N4). Three analyzer deaths in a row stop the whole pass, wherever they happen (m-N2). The pass is one
     * [FileAlertSink.batch]: of its risk alerts only the first sounds.
     */
    private suspend fun runPass(
        left: MutableList<String>,
        takeUpStored: Boolean,
        full: Boolean = false,
        onDone: (suspend (String, Boolean, Boolean) -> Unit)? = null,
    ): PassResult =
        alerts.batch {
            unstable.value = false
            sweeper?.sweep(SweepReason.PASS_START)
            val pass = Pass(readVersion(), readListAt(), ownDirs())
            if (takeUpStored) rematch(pass)
            if (takeUpStored) rematchListed(pass)
            if (!pass.stopped) scanList(pass, left, full, onDone)
            if (takeUpStored && !pass.stopped) retryStored(pass)
            if (takeUpStored && !pass.stopped) readStale(pass)
            if (takeUpStored && !pass.stopped) readUnlisted(pass)
            PassResult(pass.examined, pass.written, pass.found, pass.stopped)
        }

    private suspend fun scanList(
        pass: Pass,
        left: MutableList<String>,
        full: Boolean,
        onDone: (suspend (String, Boolean, Boolean) -> Unit)?,
    ) {
        val queue = ArrayDeque(left.toList())
        val putBack = mutableSetOf<String>()
        var total = queue.size
        var done = 0
        while (queue.isNotEmpty()) {
            currentCoroutineContext().ensureActive()
            val path = queue.removeFirst()
            progressState.value = FileScanProgress(true, done, total, path)
            val foundBefore = pass.found
            val outcome = scanOne(pass, path, full)
            if (outcome == Outcome.PUT_BACK && putBack.add(path)) {
                queue.addLast(path)
                total++
            } else {
                left.remove(path)
                onDone?.invoke(path, outcome != Outcome.SKIPPED, pass.found > foundBefore)
            }
            done++
            if (stopForDeaths(pass)) break
        }
    }

    /** True once three analyzer deaths in a row were counted: the pass stops ([analyzerUnstable] until the next). */
    private fun stopForDeaths(pass: Pass): Boolean {
        if (pass.deaths < DEATHS_TO_STOP) return false
        if (!pass.stopped) {
            pass.stopped = true
            unstable.value = true
            safeLog("file scan: three analyzer deaths in a row, pass stopped")
        }
        return true
    }

    /**
     * A path from a watcher: queued once (a path already waiting is not added again) and scanned in the background, in
     * passes. False when [MAX_PENDING] paths are already waiting: the path was not taken, and the watcher asks for a
     * recovery scan instead.
     */
    @Suppress("ReturnCount") // Already waiting, or too many waiting: each its own answer.
    override fun offer(path: String): Boolean {
        // Read outside the lock: it may open the file (its first bytes, audit D-1).
        val isUrgent = synchronized(pendingLock) { path in pending } || urgent(path)
        val start =
            synchronized(pendingLock) {
                if (path in pending) return true
                if (!pending.add(path, isUrgent)) return false
                waitingState.value = pending.size
                !draining.also { draining = true }
            }
        if (start) drainScope.launch { drain() }
        return true
    }

    /**
     * Scans what [offer] queued, a batch per pass, until nothing waits. A pass stopped for the analyzer's deaths, or
     * one that failed, ends the drain, and the paths of its batch it did not reach wait again (review I1): the next
     * offer's drain scans them. The drain ends in the same lock in which it finds nothing waiting, so no offered path
     * is left behind. A cancelled drain (the process is going) leaves them to the recovery scan. A batch thrown away
     * because the pass could not run (the module off or the access unreadable at that moment) is a loss ([thrownAway]),
     * never dropped in silence.
     */
    @Suppress("TooGenericExceptionCaught") // Contained: a failed pass ends the drain; the paths left wait for the next.
    private suspend fun drain() {
        var ended = false
        var firstPass = true
        var left = mutableListOf<String>()
        try {
            while (true) {
                val batch =
                    synchronized(pendingLock) {
                        val next = pending.take(DRAIN_BATCH)
                        waitingState.value = pending.size
                        if (next.isEmpty()) draining = false
                        next
                    }
                if (batch.isEmpty()) {
                    ended = true
                    return
                }
                left = batch.toMutableList()
                // What the queue left for later is taken up by the drain's first pass only (Task 16 m-N3).
                val stored = firstPass
                firstPass = false
                // Not run (null): the module off or the access unreadable at this moment; the batch is thrown away.
                val result = serial<PassResult?>(null) { runPass(left, takeUpStored = stored) }
                if (result == null) thrownAway(left.size)
                if (result?.stoppedForCrashes == true) return
                left = mutableListOf()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: watched files not scanned", e)
        } finally {
            if (!ended) {
                synchronized(pendingLock) {
                    // What the stopped or failed pass did not reach waits again (review I1): `offer` took it.
                    pending.putBack(left)
                    waitingState.value = pending.size
                    draining = false
                }
            }
        }
    }

    /**
     * A batch [offer] took and the drain threw away unscanned is a loss ([losses]), as a
     * refused offer is: the watch is behind and a recovery offers those files again. Always, whatever stopped the pass
     * (review m-1 of lane 2): no second read of the settings that could disagree with the one that stopped it. With the
     * module switched off nobody claims anything, so the extra bad news is harmless.
     */
    private fun thrownAway(count: Int) {
        safeLog("file scan: $count offered files thrown away unscanned (module off or access unreadable): a loss")
        lossState.tryEmit(Unit)
    }

    /**
     * A new `hashes` list (spec §5.5): [rematch] now. It also runs at the start of every pass, so a list that came
     * while the module was off, a death half way or a match that could not run is taken up by the next pass (review
     * C1). Returns how many rows it wrote.
     */
    suspend fun rematchStored(): Int =
        serial(0) {
            val pass = Pass(readVersion(), readListAt(), ownDirs())
            alerts.batch {
                rematch(pass)
                rematchListed(pass)
                if (!pass.stopped) readStale(pass)
                if (!pass.stopped) readUnlisted(pass)
            }
            pass.written
        }

    // --- The stalkerware list ---

    /** The date of the list that [tried] is about. */
    private var triedListAt: Long? = null

    /**
     * Path and hash of the rows that this process has already compared with the list of [triedListAt] as far as they
     * can be, and that did not become a whole comparison: they are not asked for again at every pass.
     */
    private val tried = HashSet<Pair<String, String>>()

    /** Those of the archives read again for that list ([readUnlisted]). */
    private val readFor = HashSet<Pair<String, String>>()

    /**
     * The stored hashes not compared with the stalkerware list of now are matched with it, whatever the malware list
     * is, without reading any file: each row's own, and the entry hashes its analysis stored. One in the list ⇒ a risk
     * pointed out ([storeListed]): nothing is moved, and nothing else of the row changes. None, once all were looked
     * up ⇒ stamped, and an older match with this list goes ([withdraw]). An archive whose entries are not stored is
     * read once ([readUnlisted]). A row whose analysis did not list every entry is compared by its own hash alone, and
     * stays «not compared». A comparison that did not answer changes nothing: the next pass tries again.
     */
    private suspend fun rematchListed(pass: Pass) {
        val at = engine.stalkerwareListAt() ?: return
        if (triedListAt != at) {
            tried.clear()
            readFor.clear()
        }
        triedListAt = at
        if (!matchListed(pass, at)) safeLog("file scan: stored hashes not matched with the second list, left for later")
    }

    /** What the list says of one stored row. */
    private enum class Listed { MATCH, NONE, READ_IT, OWN_ONLY, NO_ANSWER }

    /** [rematchListed] with the list of [at]; false: it stopped answering, and the rest stays as it is. */
    private suspend fun matchListed(
        pass: Pass,
        at: Long,
    ): Boolean =
        eachPage({ after, limit -> results.notComparedWithStalkerware(at, after, limit) }) { page ->
            matchListed(pass, page.filter { it.key() !in tried && SHA256_HEX.matches(it.sha256!!) }, at)
        }

    private suspend fun matchListed(
        pass: Pass,
        rows: List<FileScanResultEntity>,
        at: Long,
    ): Boolean {
        if (rows.isEmpty()) return true
        val own = listedNow(rows.map { it.sha256!! }, at)
        val none = mutableListOf<Pair<String, String>>()
        var answers = own != null
        for ((row, known) in rows.zip(own.orEmpty())) {
            currentCoroutineContext().ensureActive()
            when (if (known) Listed.MATCH else ofEntries(pass, row, at)) {
                Listed.MATCH -> storeListed(pass, row, at)
                Listed.NONE -> notListed(row, at, none)
                Listed.READ_IT -> askToRead(pass, row)
                Listed.OWN_ONLY -> tried += row.key()
                Listed.NO_ANSWER -> answers = false
            }
            if (none.size >= STAMPS_AT_ONCE) stampListed(none, at)
            if (!answers) break
        }
        stampListed(none, at)
        return answers
    }

    /** The list of [at] does not have [row]: to be stamped ([none]), or its mark goes, unless it is of a newer list. */
    private suspend fun notListed(
        row: FileScanResultEntity,
        at: Long,
        none: MutableList<Pair<String, String>>,
    ) {
        when {
            !row.findings.sayListed() -> none += row.key()
            takesNoMarkBack(at, row.stalkerwareListAtUnix) -> tried += row.key()
            else -> withdraw(row, at)
        }
    }

    /** [row]'s entries are not known: to be read, unless it was for this list, or nobody could analyse it now. */
    private fun askToRead(
        pass: Pass,
        row: FileScanResultEntity,
    ) {
        if (pass.version != null && row.key() !in readFor) pass.unlisted += row.path
    }

    /** Whether each of [hashes] is in the list of [at]; null: no answer, or that of another list. */
    private suspend fun listedNow(
        hashes: List<String>,
        at: Long,
    ): List<Boolean>? =
        engine
            .stalkerwareMatch(hashes)
            ?.takeIf { it.listAt == at }
            ?.known
            ?.takeIf { it.size == hashes.size }

    /** What the list of [at] says of [row] by its entries; its own hash is not in it. */
    private suspend fun ofEntries(
        pass: Pass,
        row: FileScanResultEntity,
        at: Long,
    ): Listed {
        if (!StalkerwareFileAnswer.readWhole(row)) return ofPages(pass, row, at)
        val inside = if (row.entries > 0) storedEntries(pass, row) else emptyList()
        val known = inside?.let { if (it.isEmpty()) emptyList() else listedNow(it, at) }
        return when {
            inside == null -> Listed.READ_IT
            known == null -> Listed.NO_ANSWER
            known.any { it } -> Listed.MATCH
            else -> Listed.NONE
        }
    }

    /** [ofEntries] of a row read in part, by what it has read. None in the list says nothing. */
    private suspend fun ofPages(
        pass: Pass,
        row: FileScanResultEntity,
        at: Long,
    ): Listed {
        val large = EntryHashes.isLarge(row) && row.entries > 0
        val inside = if (large) storedEntries(pass, row).orEmpty() else emptyList()
        val known = if (inside.isEmpty()) emptyList() else listedNow(inside, at)
        return when {
            known == null -> Listed.NO_ANSWER
            known.any { it } -> Listed.MATCH
            else -> Listed.OWN_ONLY
        }
    }

    private fun FileScanResultEntity.key() = path to sha256!!

    /** [row]'s stored entry hashes, of this pass's analyzer version; null: there are none, and it must be read. */
    private suspend fun storedEntries(
        pass: Pass,
        row: FileScanResultEntity,
    ): List<String>? = if (row.analyzerVersion == pass.version) kept(row) else null

    /** Stamps [none], compared wholly with the list of [at] and not in it, and empties it. */
    private suspend fun stampListed(
        none: MutableList<Pair<String, String>>,
        at: Long,
    ) {
        if (none.isNotEmpty()) unlessWithdrawn { results.setStalkerwareListAt(none.toList(), at) }
        none.clear()
    }

    /** [row] as it is stored now, while it is still about the same bytes. */
    private suspend fun same(row: FileScanResultEntity): FileScanResultEntity? {
        val now = results.get(row.path)
        return now?.takeIf { it.sha256 == row.sha256 }
    }

    /** The file of [row], or one inside it, is in the list of [at]: a risk, whose alert says nothing of it. */
    private suspend fun storeListed(
        pass: Pass,
        row: FileScanResultEntity,
        at: Long,
    ) {
        val now = same(row) ?: return
        val finding = FileFinding(AnalyzerCodes.STALKERWARE_LIST_MATCH, null)
        val listed =
            now.copy(
                verdict = if (now.verdict == FileVerdict.KNOWN_MALWARE) now.verdict else FileVerdict.RISK,
                status = if (now.status == FileStatus.FAILED) FileStatus.PARTIAL else now.status,
                findings = if (now.findings.sayListed()) now.findings else now.findings + finding,
                stalkerwareListAtUnix = at,
            )
        store(listed, alert = listed.verdict == FileVerdict.RISK, entries = kept(now))
        if (!now.findings.sayListed()) count(pass, listed)
    }

    /** [row] was in an older list and none of its hashes is in that of [at]: only what that list said goes. */
    private suspend fun withdraw(
        row: FileScanResultEntity,
        at: Long,
    ) {
        val now = same(row) ?: return
        val left = now.findings.filterNot(::isListed)
        val risk = now.verdict == FileVerdict.RISK
        val verdict = if (risk && left.isEmpty()) FileVerdict.NO_MATCH else now.verdict
        val clean = now.copy(verdict = verdict, findings = left, stalkerwareListAtUnix = at)
        store(clean, alert = risk, entries = kept(now))
    }

    /**
     * The archives that [rematchListed] could not compare without their entries, read as [readStale] does and with its
     * same waits; but each once at most while the app runs, for each list, whatever that read leaves.
     */
    private suspend fun readUnlisted(pass: Pass) {
        for (path in pass.unlisted) {
            currentCoroutineContext().ensureActive()
            if (stopForDeaths(pass) || pass.analyzerAway || offersWaiting()) return
            val row = results.get(path)?.takeIf { it.sha256 != null && it.stalkerwareListAtUnix != triedListAt }
            if (row == null || !readFor.add(row.key())) continue
            rescan(pass, path, row)
        }
    }

    /**
     * The stored hashes not compared with the list of now (`hashesListAtUnix`) are matched with it, without reading
     * any file, a page of them at a time. Each, in order: a new match (a row not already a known match, nor restored by
     * the user) is scanned again the normal way, its hash computed again first, so a file that changed since is
     * analysed as it is now and never moved for what it was; a row the list does not know is stamped as compared with
     * it. A container is matched whole through the entry hashes its analysis stored ([rematchEntries], route S): none
     * known ⇒ stamped; one known ⇒ scanned again the normal way; none stored, or the match could not run ⇒ never
     * stamped, and read later in the pass ([readStale]). Resumable: what was not stamped or scanned again is still
     * stale, and a stale row is never «unchanged». Without a list, or when the match cannot run, nothing is stamped.
     */
    private suspend fun rematch(pass: Pass) {
        val at = pass.listAt ?: return
        val total = results.countNotComparedWith(at)
        if (total == 0) return
        var done = 0
        eachPage({ after, limit -> results.notComparedWith(at, after, limit) }) { rows ->
            rematch(pass, rows, at) { row -> FileScanProgress(true, done++, maxOf(total, done), row.path) }
        }
        stampCompared(pass, at)
    }

    /** [rematch] of [rows]; false: the match did not run, or the analyzer keeps dying, and the rest waits. */
    private suspend fun rematch(
        pass: Pass,
        rows: List<FileScanResultEntity>,
        at: Long,
        progress: (FileScanResultEntity) -> FileScanProgress,
    ): Boolean {
        val known = engine.knownHashes(rows.map { it.sha256!! })
        if (known == null || known.size != rows.size) {
            safeLog("file scan: stored hashes not matched with the new list, left for the next pass")
            return false
        }
        for ((i, row) in rows.withIndex()) {
            currentCoroutineContext().ensureActive()
            if (stopForDeaths(pass)) break
            progressState.value = progress(row)
            rematchOne(pass, row, row.sha256!!, known[i], at)
            if (pass.compared.size >= STAMPS_AT_ONCE) stampCompared(pass, at)
        }
        return !pass.stopped
    }

    /** Stamps the rows of [Pass.compared] together: each write waits for the disk, and there may be thousands. */
    private suspend fun stampCompared(
        pass: Pass,
        at: Long,
    ) {
        if (pass.compared.isEmpty()) return
        unlessWithdrawn { results.setHashesListAt(pass.compared.toList(), at) }
        pass.compared.clear()
    }

    /** Stamps rows, unless lists were withdrawn since the call began: then the rows wait, as not compared. */
    private suspend fun unlessWithdrawn(stamp: suspend () -> Unit) =
        withdrawals.write(since) { withdrawnAt -> if (withdrawnAt == null) stamp() }

    /** Scans [row]'s file again, as the list of [at] knows it; what was compared before does not wait for it. */
    private suspend fun rescanKnown(
        pass: Pass,
        row: FileScanResultEntity,
        at: Long,
    ) {
        stampCompared(pass, at)
        rescan(pass, row.path, row, listKnows = true)
    }

    /** [row] with its hash [sha], which the list of [at] knows or not ([known]): see [rematch]. */
    private suspend fun rematchOne(
        pass: Pass,
        row: FileScanResultEntity,
        sha: String,
        known: Boolean,
        at: Long,
    ) {
        val newMatch = known && row.verdict != FileVerdict.KNOWN_MALWARE && !restoredAs(row.path, sha)
        when {
            newMatch -> rescanKnown(pass, row, at)

            // Never analysed (cut, or restored): never stamped. A restored row is read in this
            // pass ([readStale]); a cut one waits for its retry ([retryStored]).
            row.status == FileStatus.HASHED -> if (FileScanRules.unread(row)) pass.stale += row.path

            // A known match the list no longer knows is left as it is (not stamped): never a false claim.
            row.verdict == FileVerdict.KNOWN_MALWARE && !known -> Unit

            known -> pass.compared += row.path to sha

            row.entries == 0 -> compared(pass, row, sha, at)

            else -> rematchEntries(pass, row, sha, at)
        }
    }

    /**
     * A container ([row], with entries) the list of [at] does not know by its own hash [sha]: its stored entry hashes
     * are matched with the list, without reading the file. None known ⇒ stamped; one known ⇒ scanned again the normal
     * way (its hash computed again first, a match moved). No complete list stored for this content, a list walked by
     * another analyzer version than the pass's, or a match that could not run ⇒ not stamped (NOT_REMATCHED
     * holds) and left to [readStale].
     */
    private suspend fun rematchEntries(
        pass: Pass,
        row: FileScanResultEntity,
        sha: String,
        at: Long,
    ) {
        // A list walked by another analyzer (or an unknown one) is not trusted for a new list.
        val current = pass.version != null && row.analyzerVersion == pass.version
        val stored = if (current) rows.entriesOf(row.path, sha) else null
        val known = stored?.let { list -> engine.knownHashes(list.map(EntryHashes::hex)) }
        when {
            stored == null || known == null || known.size != stored.size -> pass.stale += row.path
            known.any { it } -> rescanKnown(pass, row, at)
            else -> compared(pass, row, sha, at)
        }
    }

    /**
     * Nothing of [row] is in the list of [at]: to be stamped. A large file whose row says that there was no list does
     * not wait to be hashed again for that reason to go.
     */
    private suspend fun compared(
        pass: Pass,
        row: FileScanResultEntity,
        sha: String,
        at: Long,
    ) {
        val large = EntryHashes.isLarge(row) && row.status == FileStatus.PARTIAL
        if (!large || FileScanRules.NO_HASH_LIST !in row.issues) {
            pass.compared += row.path to sha
            return
        }
        val now = same(row) ?: return
        val issues = now.issues - FileScanRules.NO_HASH_LIST
        val status = if (issues.isEmpty()) FileStatus.COMPLETE else now.status
        store(now.copy(issues = issues, status = status, hashesListAtUnix = at), alert = false, entries = kept(now))
    }

    /**
     * The containers [rematch] could not match without a read ([Pass.stale]), read now, after the paths offered: a read
     * makes their comparison current (route S). Like [retryStored], they wait while the analyzer is away or a watcher's
     * path waits: then they stay stale, never stamped, and the next pass's [rematch] offers them again.
     */
    private suspend fun readStale(pass: Pass) {
        for (path in pass.stale) {
            currentCoroutineContext().ensureActive()
            if (stopForDeaths(pass) || pass.analyzerAway || offersWaiting()) return
            if (path !in pass.scanned) rescan(pass, path, results.get(path))
        }
    }

    /**
     * What the queue left for later, taken up without anyone offering its path again (review I2): a pending move [S9]
     * (a death before the move, a file that changed twice), at once on this queue's first take-up (a process that died
     * before the move) and otherwise once it is [RETRY_AFTER_MS] old (Task 16 m-N1: never hashed again on every pass),
     * a failed move whose retries are not used up ([FileScanRules.moveRetryDue], final review I1) once it is
     * [RETRY_AFTER_MS] old, and a row to retry ([FileScanRules.mustRetry]: a cut or put-back HASHED row [D5-M6], a
     * failure that may pass, a short read whose wait is over) once it is [RETRY_AFTER_MS] old, so passes that follow
     * each other never loop on a file the analyzer cannot take now. A path this pass already scanned is not scanned
     * again. Once the analyzer was away in this pass, only moves (pending or failed) are taken up (m-N4: they do not
     * need it); the other rows wait for a pass where it is there. While a watcher's path waits ([offer]), only moves
     * are taken up: the other rows are left to the next pass that takes up what is stored, so the lock goes to the new
     * file after the file being read now (round 4 of Tasks 27+28; Task 16 m-N4).
     */
    private suspend fun retryStored(pass: Pass) {
        val now = clock()
        val atOnce = !storedTakenUp
        storedTakenUp = true
        val due =
            results
                .groups()
                .filter { FileScanRules.mayBeDue(it.sample(), pass.listAt != null) }
                .flatMap { group -> results.ofGroup(group) { dueOf(it, pass, now, atOnce) } }
                .sortedBy { it.scannedAtMs }
        for (one in due) {
            currentCoroutineContext().ensureActive()
            if (stopForDeaths(pass)) return
            val skip = one.path in pass.scanned || (!one.move && (pass.analyzerAway || offersWaiting()))
            if (!skip) results.get(one.path)?.let { rescan(pass, it.path, it) }
        }
    }

    /** A row that [retryStored] takes up: there may be as many as files, so nothing else of it is kept meanwhile. */
    private class Due(
        val path: String,
        val scannedAtMs: Long,
        /** A move does not need the analyzer: a known match's hash is its verdict. */
        val move: Boolean,
    )

    private suspend fun dueOf(
        row: FileScanResultEntity,
        pass: Pass,
        now: Long,
        atOnce: Boolean,
    ): Due? {
        if (!due(row, pass, now, atOnce)) return null
        return Due(row.path, row.scannedAtMs, move = pendingMove(row) || retryMove(row))
    }

    /** Whether [retryStored] takes [row] up now ([atOnce]: this queue's first take-up). */
    private suspend fun due(
        row: FileScanResultEntity,
        pass: Pass,
        now: Long,
        atOnce: Boolean,
    ): Boolean {
        val old = now - row.scannedAtMs >= RETRY_AFTER_MS || now < row.scannedAtMs
        return (pendingMove(row) && (atOnce || old)) ||
            // A restored file not read yet, at once (its offer may have been lost).
            FileScanRules.unread(row) ||
            (old && (FileScanRules.mustRetry(row, pass.listAt != null, now, charging()) || retryMove(row)))
    }

    /** Whether a watcher's path waits for the drain ([offer]). */
    private fun offersWaiting(): Boolean = synchronized(pendingLock) { !pending.isEmpty() }

    /**
     * A move the user asked for on a file's sheet [S21]: «Mover a cuarentena» of a risk, or
     * «Reintentar» of a known match whose move failed (final review I1; reason `KNOWN_MALWARE`; never a pending move,
     * which is the queue's, nor a path and hash the user restored). The file is opened and hashed again, and moved only
     * if its row is still that risk or that failed match with [sha256] and the file still has that hash (else null,
     * nothing moves). Moved: its row goes and its alert is retired; no new alert is posted. A known match not moved
     * again keeps its row with the new reason (alerted again only if the reason changed).
     */
    @Suppress("ReturnCount") // One early exit per check that keeps the file where it is.
    suspend fun moveByUser(
        path: String,
        sha256: String,
    ): MoveResult? =
        serial(null) {
            val row = results.get(path) ?: return@serial null
            val reason = userMoveReason(row) ?: return@serial null
            if (!row.sha256.equals(sha256, ignoreCase = true)) return@serial null
            if (neverScanned(path, ownDirs())) return@serial null
            // One without a name of text stays where it is: it could not be put back.
            if (!mayLook(path) || ByteNames.holds(path)) return@serial MoveResult.NotMoved(MoveFailure.OTHER)
            val file = openOrNull(path) ?: return@serial null
            file.use {
                val hash = engine.hash(it)
                val sha = hash.sha256 ?: return@serial null
                if (!sha.equals(sha256, ignoreCase = true)) return@serial null
                val source = FileSource.Path(File(path))
                // Answered even if whoever asked went away meanwhile: its row and its alert follow what was done.
                val result = quarantine.moveAnswered(it, source, sha, reason, row.findings)
                withContext(NonCancellable) {
                    if (result is MoveResult.Moved) {
                        afterMove(row, result.id)
                    } else if (result is MoveResult.NotMoved && reason == QuarantineReason.KNOWN_MALWARE) {
                        val again = result.why != row.moveFailure
                        store(row.copy(moveFailure = result.why), alert = true, newContent = again)
                    }
                }
                result
            }
        }

    /** The reason a by-hand move of [row] would carry: a risk, or a known match whose move failed; else null. */
    private suspend fun userMoveReason(row: FileScanResultEntity): QuarantineReason? =
        when {
            row.verdict == FileVerdict.RISK -> QuarantineReason.RISK_BY_USER
            FileScanRules.failedMove(row) && !restoredAs(row.path, row.sha256) -> QuarantineReason.KNOWN_MALWARE
            else -> null
        }

    // --- The queue ---

    /** What one pass knows from its start, and what it counted. */
    private class Pass(
        /** Null when it could not be read: no row is then unchanged. */
        val version: Int?,
        val listAt: Long?,
        val ownDirs: List<Path>,
    ) {
        var examined = 0
        var written = 0
        var found = 0
        var deaths = 0
        var lastDeath: String? = null

        /** Three deaths in a row stopped the pass. */
        var stopped = false

        /** The analyzer was not there for a file of this pass (a call put back, [D5-M6]). */
        var analyzerAway = false

        /** The paths this pass opened, so that one is never scanned twice in it. */
        val scanned = HashSet<String>()

        /**
         * Containers the new list could not be matched with without a read (no complete entry list stored, or the
         * match could not run): never stamped, read by [readStale] (route S).
         */
        val stale = mutableListOf<String>()

        /** Archives to read because of the stalkerware list ([readUnlisted]): their analysis is never «unchanged». */
        val unlisted = LinkedHashSet<String>()

        /** Path and hash of the rows compared with the new list and not stamped yet ([stampCompared]). */
        val compared = mutableListOf<Pair<String, String>>()
    }

    private enum class Outcome { SKIPPED, UNOPENED, UNCHANGED, WRITTEN, PUT_BACK }

    /**
     * Runs [block] alone on the queue when the module is on with access; [off] otherwise. Idle afterwards. [readSince]:
     * the [ListWithdrawals.since] of whoever read, before this, something that [block] writes.
     */
    private suspend fun <T> serial(
        off: T,
        readSince: Int? = null,
        block: suspend () -> T,
    ): T =
        withContext(dispatcher) {
            lock.withLock {
                if (!enabled()) return@withLock off
                since = readSince ?: withdrawals.since
                try {
                    block()
                } finally {
                    progressState.value = FileScanProgress.IDLE
                    if (synchronized(pendingLock) { pending.isEmpty() }) releaseContext()
                }
            }
        }

    @Suppress("TooGenericExceptionCaught") // Unreadable settings or access: off, nothing touched.
    private suspend fun enabled(): Boolean =
        try {
            settings.settings.first().filesEnabled && access.granted()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: settings or access unreadable", e)
            false
        }

    @Suppress("TooGenericExceptionCaught") // Closing the context must never fail a call.
    private fun releaseContext() {
        try {
            engine.releaseContext()
        } catch (e: Exception) {
            safeLog("file scan: context not released", e)
        }
    }

    // --- One file ---

    @Suppress("ReturnCount") // Skipped, not opened, or scanned.
    private suspend fun scanOne(
        pass: Pass,
        path: String,
        full: Boolean,
    ): Outcome {
        if (skipped(path, pass.ownDirs, old = full)) return Outcome.SKIPPED
        // Somebody may be writing it: it is looked at once the gate says so. The full pass looks once all the same.
        if (!full && !mayLook(path)) {
            if (TestHooks.TRACING) TestHooks.trace("rt8 scan held path=$path")
            return Outcome.SKIPPED
        }
        quarantine.awaitRestore(path)
        pass.examined++
        pass.scanned += path
        val previous = results.get(path)
        val file = openOrNull(path)
        if (file == null) {
            if (TestHooks.TRACING) TestHooks.trace("rt8 scan unopened path=$path")
            return notOpened(pass, path, previous)
        }
        return file.use {
            arrival(path, previous, it.identity)
            if (previous != null && emulated(path) && unchanged(pass, previous, it.identity)) {
                if (TestHooks.TRACING) TestHooks.trace("rt8 scan unchanged id=${it.identity.traced()} path=$path")
                Outcome.UNCHANGED
            } else {
                scanOpened(pass, path, it, previous, retryChanged = true, kept = keptHash(pass, previous, it))
            }
        }
    }

    /**
     * The hash of [file] without reading it, when [previous] is its row and only the analyzer changed since: the bytes
     * of an unchanged file do not depend on who analyses them. Null: it is read.
     */
    @Suppress("ReturnCount") // One exit per doubt about the content.
    private suspend fun keptHash(
        pass: Pass,
        previous: FileScanResultEntity?,
        file: OpenedFile,
    ): FileHash? {
        val sha = previous?.sha256 ?: return null
        if (pass.version == null || previous.analyzerVersion == pass.version) return null
        if (previous.size == 0L || FileScanRules.unread(previous)) return null
        if (!emulated(previous.path) || !FileIdentities.sameFile(previous, file.identity, true)) return null
        return engine.hashKept(file, sha, previous.size)
    }

    /**
     * A file too large for this queue to hash ([read] says so) that the lane hashed before, and that is still the one
     * of [previous]: its hash, so that what is known of it is not lost until the lane reads it again. Off an emulated
     * volume that is not trusted for a good result, only for bad news. Null: it waits for the lane.
     */
    @Suppress("ReturnCount") // One exit per doubt about the content.
    private suspend fun hashedBefore(
        previous: FileScanResultEntity?,
        file: OpenedFile,
        read: FileHash,
    ): FileHash? {
        val sha = previous?.sha256 ?: return null
        if (read.sha256 != null || read.hashIssue != TOO_LARGE) return null
        val badNews = previous.verdict.badNews()
        val emulated = emulated(previous.path)
        val asked = if (badNews) previous.copy(skippable = true) else previous
        if (!FileIdentities.sameFile(asked, file.identity, emulated) || !(badNews || emulated)) return null
        // Without a list to ask, the match of an older one stays as it was ([FileScanRules.carried]).
        val unasked = read.copy(hashesLoaded = false, sha256 = sha, size = previous.size, hashIssue = null)
        return engine.hashKept(file, sha, previous.size) ?: unasked.takeIf { badNews }
    }

    /**
     * [path] scanned again from scratch, whatever is stored for it. [listKnows]: a new list matched its stored hash or
     * one of its stored entry hashes (for a file that cannot be opened now).
     */
    @Suppress("ReturnCount") // Skipped, held back by the gate, not opened, or scanned.
    private suspend fun rescan(
        pass: Pass,
        path: String,
        previous: FileScanResultEntity?,
        listKnows: Boolean = false,
    ) {
        if (skipped(path, pass.ownDirs, old = true)) return
        // Its row stays as it is, and is taken up again by a later pass.
        if (!mayLook(path)) return
        quarantine.awaitRestore(path)
        pass.scanned += path
        val file = openOrNull(path)
        if (file == null) {
            notOpened(pass, path, previous, listKnows)
            return
        }
        file.use { scanOpened(pass, path, it, previous, retryChanged = true) }
    }

    /**
     * A file that could not be opened is silent only when it is gone, its absence established as
     * the full scan's forgetting establishes it (its folder listed again without it, the access still granted): on
     * Android a refused open and a missing file throw the same. Otherwise it is there and was not read: a failure row
     * of the existing unreadable class (no hash, `unreadable`; retried within the short-read bounds, and at every pass
     * that reaches it), which replaces an older «Sin coincidencias» and holds the module. An older row with bad news
     * (a known match, a risk) is kept as it is.
     */
    private suspend fun notOpened(
        pass: Pass,
        path: String,
        previous: FileScanResultEntity?,
        listKnows: Boolean = false,
    ): Outcome {
        val stored = results.get(path)
        val badNews = listOfNotNull(previous, stored).any { it.verdict.badNews() }
        val retried = stored?.takeIf(FileScanRules::failedMove)
        val known = (stored ?: previous)?.takeIf { listKnows && it.sha256 != null }
        val gone = (!badNews || retried != null) && Absence.established(File(path), access, listDir, rootOf(path))
        when {
            gone || (badNews && retried == null) -> return Outcome.UNOPENED

            // A failed move tried again that cannot be opened is one more failed move (the existing bound).
            retried != null -> store(retried.copy(shortReads = retried.shortReads + 1), false, entries = kept(retried))

            known != null -> matchNotOpened(pass, known)

            else -> storeNotRead(pass, path, stored)
        }
        return Outcome.WRITTEN
    }

    /**
     * A new list knows [row]'s stored hash (or a stored entry hash) and the file cannot be opened
     * now. Bad news may be old: a known match not moved ([MoveFailure.OTHER], «No se pudo mover. Puede que el
     * archivo siga donde estaba.»), alerted, its hash and entries kept, tried again within the bound of failed moves;
     * once it opens, the normal read decides.
     */
    private suspend fun matchNotOpened(
        pass: Pass,
        row: FileScanResultEntity,
    ) {
        val match =
            row.copy(
                verdict = FileVerdict.KNOWN_MALWARE,
                moveFailure = null,
                shortReads = 0,
                hashesListAtUnix = pass.listAt ?: row.hashesListAtUnix,
                scannedAtMs = clock(),
            )
        val entries = kept(row)
        storeFailed(match, MoveFailure.OTHER, Known(row.sha256!!, newContent = true, failedBefore = null, entries))
        count(pass, match)
    }

    /** [row]'s stored entry hashes, written again with it (a row write drops them: route S, concern 1). */
    private suspend fun kept(row: FileScanResultEntity): List<String>? =
        row.sha256?.let { rows.entriesOf(row.path, it) }?.map(EntryHashes::hex)

    /**
     * [written], contained: a gate that cannot be read is «may have been written» (review I-2 Q0): an unknown
     * never ends «complete».
     */
    @Suppress("TooGenericExceptionCaught") // The gate is in-process memory; a bug there must never stop the pass.
    private fun heardWritten(path: String): Boolean =
        try {
            written(path)
        } catch (e: RuntimeException) {
            safeLog("file scan: the look gate could not be read", e)
            true
        }

    /** [looked], contained: the gate only counts; a failure there never stops the pass. */
    @Suppress("TooGenericExceptionCaught") // The gate is in-process memory; a bug there must never stop the pass.
    private fun tellGate(
        path: String,
        size: Long,
    ) {
        try {
            looked(path, size)
        } catch (e: RuntimeException) {
            safeLog("file scan: the look gate could not be told", e)
        }
    }

    /**
     * Detection (b), step 1: a `MODIFY` was heard on [path] and this read found 0 bytes. A
     * contradiction (a writer that wrote, a read that saw nothing): never «complete». It ends as the unreadable failure
     * row ([storeNotRead]: no hash, `unreadable`, retried within the short-read bounds), and a later read with bytes
     * settles it; a file truncated to empty gets the same row (bad news that may be wrong, which is allowed). An older
     * row with bad news is kept as it is, as in [notOpened].
     */
    private suspend fun readEmptyAfterModify(
        pass: Pass,
        path: String,
        previous: FileScanResultEntity?,
    ): Outcome {
        if (TestHooks.TRACING) TestHooks.trace("rt8 scan modify-read-empty path=$path")
        val stored = results.get(path)
        if (listOfNotNull(previous, stored).any { it.verdict.badNews() }) return Outcome.UNOPENED
        storeNotRead(pass, path, stored)
        return Outcome.WRITTEN
    }

    /**
     * Rule B: this read of [path] found 0 bytes ([emptySha]) and no `MODIFY` is
     * known (the gate is in-process memory: after a restart it has heard nothing). **An empty read never replaces a
     * row that knows more than an empty read does**: whether the row stored for it stays.
     *
     * A no-match that holds nothing yields as before ([FileLimits.yieldsToEmptyRead]). Any other row with **no bad
     * news** yields in three cases, and only these ([FileScanRules.yieldsToEmptyRead]):
     * 1. its hash is the hash just read, the empty one: it is itself only the record of an empty read (a cut scan, an
     *    analyzer away or dead on an empty file). Step 1's row has no hash; a row made from bytes has another;
     * 2. the gate vouches the name ([vouchedNew]: a `CREATE` it heard, nothing written or moved in since, no bytes
     *    read, no gap, not a doubted name): a new file, which the old row is not about;
     * 3. it was stored before this boot ([bootedAtMs]): a stale view of the mount does not outlive a restart of the
     *    phone, so the file is empty.
     *
     * Bad news always stays. Otherwise the row stays until a read with bytes or a listing that proves the name gone
     * (the recovery's and the full pass's forgetting); a heard `DELETE` alone removes no row. Step 1's own row
     * (there and not read) is then counted as one more such read, so its retries keep the short-read bounds, as when
     * the `MODIFY` is still known ([readEmptyAfterModify]).
     *
     * The rows judged: the one stored now and, on the first try, [previous] (read before the open). On the second try
     * of a file that changed while it was read ([firstTry] false), only the one stored now: it is the first try's cut
     * row, which stays if that try read bytes, and [previous] was judged by the first try if it read none.
     *
     * False: no row, or one that yields; the caller goes on and Rule A (the floor, [FileVerdicts.decide]) makes the
     * read the neutral `read_empty` row, never «complete».
     */
    private suspend fun emptyReadKeeps(
        pass: Pass,
        path: String,
        previous: FileScanResultEntity?,
        empty: EmptyRead,
    ): Boolean {
        val stored = results.get(path)
        val rows = listOfNotNull(previous.takeIf { empty.firstTry }, stored)
        val booted = bootedAt()
        if (rows.all { FileScanRules.yieldsToEmptyRead(it, empty.sha, empty.vouchedNew, booted) }) return false
        if (TestHooks.TRACING) TestHooks.trace("rt8 scan empty-read-keeps-row path=$path")
        val notRead = stored?.takeIf { FileScanRules.shortRead(it) && rows.none { r -> r.verdict.badNews() } }
        if (notRead != null) storeNotRead(pass, path, notRead)
        return true
    }

    /** A read of 0 bytes: its hash, whether the gate vouched the name a new file, and whether it is the first try. */
    private class EmptyRead(
        val sha: String,
        val vouchedNew: Boolean,
        val firstTry: Boolean,
    )

    /** [vouched], contained: a gate that cannot be read vouches nothing (the row stays). */
    @Suppress("TooGenericExceptionCaught") // The gate is in-process memory; a bug there must never stop the pass.
    private fun vouchedNew(path: String): Boolean =
        try {
            vouched(path)
        } catch (e: RuntimeException) {
            safeLog("file scan: the look gate could not be read", e)
            false
        }

    /** [bootedAtMs], contained: a boot time that cannot be read is unknown (no row is older than it). */
    @Suppress("TooGenericExceptionCaught") // A clock that cannot be read must never stop the pass.
    private fun bootedAt(): Long? =
        try {
            bootedAtMs()
        } catch (e: RuntimeException) {
            safeLog("file scan: the boot time could not be read", e)
            null
        }

    /** A file there and not read: a failure row of the existing unreadable class. */
    private suspend fun storeNotRead(
        pass: Pass,
        path: String,
        stored: FileScanResultEntity?,
    ) {
        val failed =
            FileScanResultEntity(
                path = path,
                size = UNKNOWN,
                mtimeMs = UNKNOWN,
                sha256 = null,
                verdict = FileVerdict.UNSCANNED,
                status = FileStatus.FAILED,
                findings = emptyList(),
                issues = listOf(FileScanRules.NOT_READ),
                entries = 0,
                analyzerVersion = pass.version ?: UNKNOWN.toInt(),
                hashesListAtUnix = null,
                scannedAtMs = clock(),
                moveFailure = null,
                alertedKind = null,
            )
        store(failed.copy(shortReads = FileScanRules.shortReads(stored, failed)), alert = false)
    }

    /** The root [path] is under (null: none, or the roots cannot be read: then its own folder only). */
    @Suppress("TooGenericExceptionCaught") // A failed lookup of the volumes climbs nowhere: never «gone» by guess.
    private fun rootOf(path: String): File? =
        try {
            roots().firstOrNull { path.startsWith(it.path.trimEnd('/') + "/") }
        } catch (e: Exception) {
            safeLog("file scan: storage roots unreadable", e)
            null
        }

    private fun FileVerdict.badNews(): Boolean = this == FileVerdict.KNOWN_MALWARE || this == FileVerdict.RISK

    /**
     * The steps of one opened file [B3]; [retryChanged]: a file that changed while it was read, or before its move, is
     * scanned once more. [carried]: [previous]'s entry hashes, read by the first try before its step 1 dropped them
     * (null: read them here). [kept]: its hash, known without reading it ([keptHash]). Suppressed: one exit per way the
     * file's scan ends; the scan state passed on; the last complexity point is the debug-only row-8 trace branch
     * (TestHooks.TRACING is a const, false in release).
     */
    @Suppress("ReturnCount", "LongParameterList", "CyclomaticComplexMethod", "LongMethod")
    private suspend fun scanOpened(
        pass: Pass,
        path: String,
        file: OpenedFile,
        previous: FileScanResultEntity?,
        retryChanged: Boolean,
        carried: List<String>? = null,
        kept: FileHash? = null,
    ): Outcome {
        // The list date is read before the hash is compared with the list (review I-N1): a list that becomes active
        // during the hash leaves the row stamped with the older one, so that list's rematch compares it again.
        val readStart = wallMs()
        val listAt = readListAt()
        val hash = kept ?: engine.hash(file).let { hashedBefore(previous, file, it) ?: it }
        // Case 2: asked before the gate is told of the read, which uses a close's mark up.
        val empty = hash.sha256?.takeIf { hash.size == 0L }?.let { EmptyRead(it, vouchedNew(path), retryChanged) }
        if (kept == null && hash.sha256 != null) tellGate(path, hash.size)
        // A MODIFY heard and 0 bytes read: never «complete».
        if (empty != null && heardWritten(path)) return readEmptyAfterModify(pass, path, previous)
        // Rule B: 0 bytes read, nothing heard: it never replaces a row that knows more.
        if (empty != null && emptyReadKeeps(pass, path, previous, empty)) return Outcome.UNOPENED
        dropStaleRestore(path, file.identity)
        // Another file at the path (audit I3: deleted, then dropped again with the same bytes) is never the stored one.
        val another = FileIdentities.anotherFile(previous, file.identity, !numbered(path))
        // Off an emulated volume the file is always hashed again; the same content needs no new analysis (CRY-024).
        val stored = previous?.takeUnless { another }
        val unchanged = stored != null && !emulated(path) && sameContent(pass, stored, hash)
        if (unchanged && path !in pass.unlisted && !FileLimits.waits(stored)) return Outcome.UNCHANGED
        val newContent = FileScanRules.newContent(previous, hash.sha256, another)
        // Read before step 1 drops them: a final row kept as it was ([keepFinal]) stores its own list again.
        val previousEntries = carried ?: entriesKept(path, previous, hash.sha256)
        // GAP-1: step 1 keeps [previous]'s bad news about these bytes: a death before the final row loses none.
        val stepOne = FileScanRules.carried(previous, hashedRow(pass, path, file, hash, listAt))
        val hashed = stepOne.copy(shortReads = FileScanRules.counted(stored, stepOne))
        if (previous != null && path !in pass.unlisted && FileScanRules.samePages(previous, hash, pass.version)) {
            val read = Same(previous, hashed, hash, another, previousEntries)
            keepPages(pass, file, read, readStart, retryChanged)?.let { return it }
        }
        store(hashed, alert = false)
        val outcome = engine.analyze(file, hash)
        val known = hash.known && hash.sha256 != null
        if (outcome.analyzerFailure == ANALYZER_UNAVAILABLE && !known) {
            pass.analyzerAway = true
            return Outcome.PUT_BACK
        }
        countDeaths(pass, path, outcome)
        val after = engine.identity(file)
        if (TestHooks.TRACING) {
            TestHooks.trace(
                "rt8 scan readStart=$readStart before=${file.identity.traced()} after=${after.traced()} " +
                    "bytes=${hash.size} pathstat=${runCatching { FileStamps.read(File(path)) }.getOrNull().traced()} " +
                    "skippable=${FileIdentities.skippable(file.identity, after, readStart) != null} " +
                    "retry=${!retryChanged} prev=${previous?.size} path=$path",
            )
        }
        // Audit verdict seam I3: the hash and the analysis must be of one content. Changed while it was read (or not
        // verifiable), the analysis may be of other bytes: never stored, read once more; still changing, the HASHED
        // row stays (retried later). A known match goes on: its move copies and checks the analysed hash.
        if (!known && !FileIdentities.steady(file.identity, after)) {
            if (retryChanged) return rescanChanged(pass, path, previous, previousEntries)
            return keepFinal(pass, previous, hashed, another, previousEntries)
        }
        // GAP-1: a read that is not COMPLETE never says less than [previous]'s bad news about the same bytes.
        val clean = FileIdentities.skippable(file.identity, after, readStart)
        // With the list that this read asked, which step 1's row does not say when it kept an older match.
        val asked = hashed.copy(hashesListAtUnix = listAt.takeIf { hash.hashesLoaded })
        val row = FileScanRules.carried(previous, finalRow(asked, outcome, clean))
        val sha = row.sha256
        // Analysed again: what its own hash alone said before is not all that there is to compare now.
        if (sha != null) tried -= path to sha
        // Route S: the entries of this analysis, stored with its row when the list is complete (FileRows.write).
        val entries = outcome.analysis?.entries?.map { it.second }
        val place = outcome.waiting?.let { placeOf(row, it, outcome) }
        if (row.verdict != FileVerdict.KNOWN_MALWARE || sha == null || restoredAs(path, sha)) {
            store(row, alert = true, newContent = newContent, entries = entries, progress = place)
            count(pass, row)
            return Outcome.WRITTEN
        }
        // Kept without the list's word, and its retries are used up: its move waits for the person, as any other.
        val spent = stored?.takeIf { !known && FileScanRules.failedMove(it) && !FileScanRules.moveRetryDue(it) }
        if (spent != null) {
            store(row.copy(moveFailure = spent.moveFailure), alert = true, entries = entries)
            count(pass, row)
            return Outcome.WRITTEN
        }
        // The reason of a failed move at this same content, if any: the same reason is not alerted twice.
        val failedBefore = previous?.takeIf { it.sha256 == sha }?.moveFailure
        return moveKnown(pass, file, row, Known(sha, newContent, failedBefore, entries), retryChanged)
    }

    /** A large file read now with the same bytes as its row [was]: [hashed] is what step 1 says of it. */
    private class Same(
        val was: FileScanResultEntity,
        val hashed: FileScanResultEntity,
        val hash: FileHash,
        val another: Boolean,
        /** The entry hashes stored with [was]; null: none. */
        val entries: List<String>?,
    )

    /**
     * What was already read inside a large file is not read again while its bytes are the same, whatever its dates say:
     * its row stays, now about the file opened, and so does its page. What it has read is compared with the list of
     * now; one in it, and the file is a known match, as any other. Null: it has to be read from its start.
     */
    @Suppress("ReturnCount") // One exit per way it ends.
    private suspend fun keepPages(
        pass: Pass,
        file: OpenedFile,
        read: Same,
        readStart: Long,
        retryChanged: Boolean,
    ): Outcome? {
        val was = read.was
        val entries = if (was.entries > 0) read.entries ?: return null else emptyList()
        val asked = if (read.hash.hashesLoaded && entries.isNotEmpty()) engine.knownHashes(entries) else emptyList()
        val answered = read.hash.hashesLoaded && asked?.size == entries.size
        val match = answered && asked.any { it }
        val after = engine.identity(file)
        if (!match && !FileIdentities.steady(file.identity, after)) {
            if (retryChanged) return rescanChanged(pass, was.path, was, read.entries)
            return keepFinal(pass, was, read.hashed, read.another, read.entries)
        }
        val clean = FileIdentities.skippable(file.identity, after, readStart) != null
        val row = FileScanRules.withPages(was, read.hashed, answered, match, read.hash.nameRuleRan, clean)
        val sha = checkNotNull(row.sha256)
        if (match && !restoredAs(row.path, sha)) {
            return moveKnown(pass, file, row, Known(sha, newContent = true, null, entries), retryChanged)
        }
        store(row, alert = true, newContent = read.another, entries = entries)
        count(pass, row)
        return Outcome.WRITTEN
    }

    /**
     * [previous]'s stored entry hashes (hex) when it is a final row of a container with the content [sha]: what
     * [keepFinal] keeps with it. Null otherwise, or when none is stored.
     */
    private suspend fun entriesKept(
        path: String,
        previous: FileScanResultEntity?,
        sha: String?,
    ): List<String>? {
        val final =
            previous?.takeIf {
                it.entries > 0 && it.status != FileStatus.HASHED && sha != null && sha.equals(it.sha256, true)
            }
        return final?.sha256?.let { rows.entriesOf(path, it) }?.map(EntryHashes::hex)
    }

    /**
     * A read that did not stay steady (review F-I3): with the same bytes as [previous]'s final row (a loop that
     * rewrites the same content), that row and its alert stay, now about the file opened ([hashed]'s identity, never
     * skippable), with [previousEntries], its stored entry hashes; another file there is alerted as new content. Else
     * the HASHED row stays, retried later.
     */
    private suspend fun keepFinal(
        pass: Pass,
        previous: FileScanResultEntity?,
        hashed: FileScanResultEntity,
        another: Boolean,
        previousEntries: List<String>?,
    ): Outcome {
        val kept = FileScanRules.keptFinal(previous, hashed)
        // The kept row holds [previous]'s analysis: its entry list goes back with it (lane D step 0, concern 1).
        if (kept != null) store(kept, alert = another, newContent = another, entries = previousEntries)
        count(pass, kept ?: hashed)
        return Outcome.WRITTEN
    }

    /**
     * [hashed]'s final row: [outcome]'s decision, with the opened file's identity [hashed] keeps; it may be skipped by
     * it later only when the read was [clean] (review F-I1: never null for a racy read, only not skippable).
     */
    private fun finalRow(
        hashed: FileScanResultEntity,
        outcome: FileScanOutcome,
        clean: FileIdentity?,
    ): FileScanResultEntity {
        val decision = FileVerdicts.decide(outcome)
        val row =
            hashed.copy(
                skippable = clean != null,
                verdict = decision.verdict,
                status = decision.status,
                findings = decision.findings,
                issues = decision.issues,
                stalkerwareListAtUnix = outcome.stalkerware?.stamp,
                entries = outcome.analysis?.entries?.size ?: 0,
                scannedAtMs = clock(),
                apkRisk = outcome.apkRisk?.level?.name,
                apkReasons =
                    outcome.apkRisk
                        ?.reasons
                        .orEmpty()
                        .map { it.name },
                apkTrackers =
                    outcome.analysis
                        ?.apk
                        ?.trackers
                        .orEmpty(),
            )
        // The first look at a large file is counted by its place in the lane.
        return FileScanRules.withDeath(row, hashed, outcome.death.takeIf { outcome.waiting == null })
    }

    /**
     * A known match whose path and hash the user did not restore: stored as a pending move [S9] (no alert: the alert
     * goes with the move's result), then moved. Moved ⇒ the alert of the quarantine row; not moved ⇒ `moveFailure`,
     * one more failed move counted at this content ([FileScanRules.counted]) and its alert, posted again only when
     * the reason is not [failedBefore]'s (final review I1); changed ⇒ scanned once more if [retryChanged], else a
     * failed move for `OTHER`, alerted, that the next passes try again (audit C1). Every write of [row] keeps the
     * entries of its analysis ([Known.entries], route S).
     */
    private suspend fun moveKnown(
        pass: Pass,
        file: OpenedFile,
        row: FileScanResultEntity,
        known: Known,
        retryChanged: Boolean,
    ): Outcome {
        store(row, alert = false, entries = known.entries)
        when (val moved = moveMatch(file, row.path, row, known.sha)) {
            is MoveResult.Moved -> {
                afterMove(row, moved.id)
            }

            is MoveResult.NotMoved -> {
                storeFailed(row, moved.why, known)
            }

            MoveResult.Changed -> {
                if (retryChanged) return rescanChanged(pass, row.path, results.get(row.path))
                // Audit C1: changed again when scanned once more. Never left pending without a word (a file that
                // changes at every move would be neither moved nor alerted): a failed move, alerted and retried.
                storeFailed(row, MoveFailure.OTHER, known)
            }

            null -> {
                // Review F-M3: a throw (not a failure the quarantine could name) is left pending and counted at this
                // content; once the count reaches MOVE_RETRIES it is a failed move, alerted, never pending for ever.
                val n = row.shortReads
                if (n < FileScanRules.MOVE_RETRIES) store(row.copy(shortReads = n + 1), false, entries = known.entries)
                if (n >= FileScanRules.MOVE_RETRIES) storeFailed(row, MoveFailure.OTHER, known)
            }
        }
        count(pass, row)
        return Outcome.WRITTEN
    }

    /**
     * A known match's scan state for its move: its hash [sha], whether it is [newContent], the reason of a failed move
     * at this content before ([failedBefore]), and the [entries] of its analysis.
     */
    private class Known(
        val sha: String,
        val newContent: Boolean,
        val failedBefore: MoveFailure?,
        val entries: List<String>?,
    )

    /**
     * A failed move of the known match [row] for [why]: one more failed move counted at this content
     * ([FileScanRules.counted]) and its alert, posted again only for [Known.newContent] or a reason other than
     * [Known.failedBefore]'s.
     */
    private suspend fun storeFailed(
        row: FileScanResultEntity,
        why: MoveFailure,
        known: Known,
    ) {
        val failed = row.copy(moveFailure = why, shortReads = row.shortReads + 1)
        val again = known.newContent || (known.failedBefore != null && known.failedBefore != why)
        store(failed, alert = true, newContent = again, entries = known.entries)
    }

    /**
     * A file that changed while it was read or before its move: opened and scanned once more, never a third time.
     * [carried]: [previous]'s entry hashes, read by the first try (null: read them again).
     */
    private suspend fun rescanChanged(
        pass: Pass,
        path: String,
        previous: FileScanResultEntity?,
        carried: List<String>? = null,
    ): Outcome {
        val again = openOrNull(path) ?: return notOpened(pass, path, previous)
        return again.use { scanOpened(pass, path, it, previous, retryChanged = false, carried = carried) }
    }

    /**
     * The quarantine's move of a known match, never of one without a name of text ([ByteNames]); null if it failed in
     * a way it could not settle (retried later).
     */
    @Suppress("TooGenericExceptionCaught") // The row stays a pending move; the next pass tries again.
    private suspend fun moveMatch(
        file: OpenedFile,
        path: String,
        row: FileScanResultEntity,
        sha: String,
    ): MoveResult? =
        try {
            if (ByteNames.holds(path)) return MoveResult.NotMoved(MoveFailure.OTHER)
            quarantine.move(file, FileSource.Path(File(path)), sha, QuarantineReason.KNOWN_MALWARE, row.findings)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: move failed, left for the next pass", e)
            null
        }

    /**
     * After a move to the quarantine row [id]: the path's row goes, then the sink is told (the path's alert is
     * cancelled, the quarantine row's posted if it merits one), then the quarantine row's mark. To the end once
     * started, alone with the sweeps.
     */
    private suspend fun afterMove(
        row: FileScanResultEntity,
        id: String,
    ) = withContext(NonCancellable) {
        alone {
            results.delete(listOf(row.path))
            val held = quarantine.row(id)
            val merited = held?.let { FileAlertKind.of(it) }
            val published = tell { alerts.publish(row, held) }
            if (merited != null && published == Published.POSTED) quarantine.markAlerted(id, merited.name)
        }
    }

    private fun count(
        pass: Pass,
        row: FileScanResultEntity,
    ) {
        pass.written++
        if (row.verdict == FileVerdict.KNOWN_MALWARE || row.verdict == FileVerdict.RISK) pass.found++
    }

    /**
     * The analyzer's deaths in a row on different files; an answer of the analyzer (a reply, even one refused) sets
     * the count back to 0. A call that never reached it (the engine, a file over 256 MiB) changes nothing.
     */
    private fun countDeaths(
        pass: Pass,
        path: String,
        outcome: FileScanOutcome,
    ) {
        when {
            outcome.analyzerFailure == ANALYZER_DIED -> {
                if (pass.lastDeath != path) pass.deaths++
                pass.lastDeath = path
            }

            outcome.analyzerFailure == INVALID_REPLY || (outcome.analysis != null && !notAnalysed(outcome)) -> {
                pass.deaths = 0
                pass.lastDeath = null
            }
        }
    }

    /** The engine's own answer for a file it does not send to the analyzer (over 256 MiB, or a stream only). */
    private fun notAnalysed(outcome: FileScanOutcome): Boolean {
        val a = outcome.analysis ?: return true
        return a.issues == listOf(STRUCTURE_TOO_LARGE) && a.findings.isEmpty() && a.entries.isEmpty() && a.apk == null
    }

    /**
     * Step 1's row [B3]: the hash verdict (known match or unscanned), the name rule's findings and the hash step's
     * issues (`engine_unavailable` when the name rule did not run, review of Task 14 O-1; `no_hash_list`; why there
     * is no hash). Size and date are the opened descriptor's; -1 when they could not be read (never a made-up value;
     * such a row is never «unchanged»). [listAt]: the list date read before the hash was compared with the list, never
     * after (review I-N1).
     */
    private fun hashedRow(
        pass: Pass,
        path: String,
        file: OpenedFile,
        hash: FileHash,
        listAt: Long?,
    ): FileScanResultEntity {
        val stepOne = FileVerdicts.decide(FileScanOutcome(hash, null, null, emptyList(), null))
        val known = hash.known && hash.sha256 != null
        return FileScanResultEntity(
            path = path,
            size = file.identity?.size ?: UNKNOWN,
            mtimeMs = file.identity?.mtimeMs ?: UNKNOWN,
            // Review F-I1: the opened file's identity on every row, so «another file» never inherits a mark.
            dev = file.identity?.dev,
            ino = file.identity?.ino,
            mtimeNs = file.identity?.mtimeNs,
            ctimeNs = file.identity?.ctimeNs,
            sha256 = hash.sha256,
            verdict = if (known) FileVerdict.KNOWN_MALWARE else FileVerdict.UNSCANNED,
            status = FileStatus.HASHED,
            findings = stepOne.findings,
            issues = stepOne.issues,
            entries = 0,
            analyzerVersion = pass.version ?: UNKNOWN.toInt(),
            hashesListAtUnix = if (hash.hashesLoaded) listAt else null,
            scannedAtMs = clock(),
            moveFailure = null,
            // [store] carries the stored mark of now.
            alertedKind = null,
        )
    }

    /**
     * Stores [row], with [entries] (the hex entry hashes of the analysis [row] holds, null for none: route S; kept only
     * for a complete list, [FileRows.write]), and, if [alert], tells [alerts] what it merits and writes the mark (spec
     * §5.2 point 3). Every write of a row that holds an analysis passes its entries again: a write drops the old list
     * (lane D step 0, concern 1). The row carries the stored mark of now (what is posted for its path), or none
     * when it is about [newContent] and merits an alert (posted again for the new content); the sink is told when what
     * the row merits is not that mark. To the end once started, alone with the sweeps.
     *
     * A large file that waits for its turn ([FileLimits.waits]) is written with where it is: [progress], or else where
     * it was while its content is the same, or its start. Any other row has no place in the lane.
     */
    private suspend fun store(
        row: FileScanResultEntity,
        alert: Boolean,
        newContent: Boolean = false,
        entries: Collection<String>? = null,
        progress: LargeFileProgressEntity? = null,
    ) = withContext(NonCancellable) {
        alone {
            val merited = FileAlertKind.of(row)
            val repost = alert && newContent && merited != null
            val stored = results.get(row.path)
            // Of another content nothing was told yet.
            val marked = row.copy(alertedKind = if (repost) null else stored?.alertedKind)
            val place = progressOf(row, stored, progress)
            withdrawals.write(since) { withdrawnAt -> rows.write(marked.without(withdrawnAt), entries, place) }
            // Emulator fault point (debug only): the verdict is stored and its alert not yet told; the startup
            // sweep must post it when the app comes back (Plan 5b Task 27).
            if (alert) TestHooks.point("after-file-verdict-write")
            val known = merited?.let { FileAlertKind.told(marked.alertedKind, it) } ?: (marked.alertedKind == null)
            if (alert && !known) {
                when (tell { alerts.publish(marked, null) }) {
                    Published.POSTED -> if (merited != null) results.setAlerted(marked.path, merited.name)
                    Published.RETIRED -> if (merited == null) results.setAlerted(marked.path, null)
                    Published.NOT_PERMITTED, Published.NOTHING -> Unit
                }
            }
        }
    }

    /** The place in the lane that [row] is written with over [stored]: [given] first; null: it waits for none. */
    private suspend fun progressOf(
        row: FileScanResultEntity,
        stored: FileScanResultEntity?,
        given: LargeFileProgressEntity?,
    ): LargeFileProgressEntity? {
        if (!FileLimits.waits(row)) return null
        val same = stored != null && stored.sha256 == row.sha256
        return given ?: (if (same) rows.progressOf(row.path) else null) ?: placeOf(row, "")
    }

    /** The start of the lane for [row], at [cursor]; [look]: how the first look ended, which may be one death. */
    private fun placeOf(
        row: FileScanResultEntity,
        cursor: String,
        look: FileScanOutcome? = null,
    ) = LargeFileProgressEntity(
        path = row.path,
        analyzerVersion = row.analyzerVersion,
        cursor = cursor,
        pages = if (cursor.isEmpty()) 0 else 1,
        spentMs = 0,
        deaths = if (look?.analyzerFailure == ANALYZER_DIED) 1 else 0,
        killed = look?.death == AnalyzerDeath.KILLED,
        restarts = 0,
    )

    // --- The lane of the large files ---

    /**
     * Runs [block] alone on the queue, for [LargeFileLane]: it waits for the pass that runs, and what was offered
     * meanwhile goes before its next call. Null: the module is off, or without access. [readSince]: [listsSince] of
     * before the step read anything; its turns are several, and what it holds from one to another may be older.
     */
    internal suspend fun <T : Any> largeTurn(
        readSince: Int,
        block: suspend LargeTurn.() -> T,
    ): T? = serial<T?>(null, readSince) { alerts.batch { LargeTurn().block() } }

    /** [ListWithdrawals.since] of now, for the step of [LargeFileLane] that begins. */
    internal val listsSince: Int get() = withdrawals.since

    /** What [LargeFileLane] does with the queue while it has it. */
    internal inner class LargeTurn {
        /** [row] with the page that it was read to, [progress] (null: it was the last one), and its [entries]. */
        suspend fun store(
            row: FileScanResultEntity,
            entries: Collection<String>?,
            progress: LargeFileProgressEntity?,
        ) = this@FileScanQueue.store(row, alert = true, entries = entries, progress = progress)

        /** A page found a known match in [file]: as any other, moved unless the person restored it. */
        suspend fun known(
            file: OpenedFile,
            row: FileScanResultEntity,
            entries: List<String>?,
        ) {
            val sha = checkNotNull(row.sha256)
            if (restoredAs(row.path, sha)) return store(row, entries, null)
            val known = Known(sha, newContent = true, failedBefore = null, entries)
            moveKnown(newPass(), file, row, known, retryChanged = true)
        }

        /** The file at [path], whose row is of another analyzer, looked at again as any file. */
        suspend fun again(path: String) {
            if (mayLook(path)) scanOne(newPass(), path, full = true)
        }

        /** The file of [row], which may not be what the row says any more, read and hashed again as any file. */
        suspend fun reread(row: FileScanResultEntity) = rescan(newPass(), row.path, row)

        /** The large [file] at [path], with its [hash] just read by the lane, goes on as any file does. */
        suspend fun hashed(
            path: String,
            file: OpenedFile,
            hash: FileHash,
        ) {
            val sha = hash.sha256 ?: return
            // Compared with the list of now: another may have come while it was read.
            val now = engine.hashKept(file, sha, hash.size) ?: hash.takeUnless { it.hashesLoaded } ?: return
            scanOpened(newPass(), path, file, results.get(path), retryChanged = false, kept = now)
        }
    }

    private fun newPass() = Pass(readVersion(), readListAt(), ownDirs())

    /** Runs [block] alone with the alert sweeps (none: as it is). */
    private suspend fun <T> alone(block: suspend () -> T): T = sweeper?.exclusive(block) ?: block()

    /** The only call into the sink: any failure is logged and the queue goes on. */
    @Suppress("TooGenericExceptionCaught") // The alert sink must never stop the queue.
    private inline fun tell(publish: () -> Published): Published =
        try {
            publish()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: alert failed", e)
            Published.NOTHING
        }

    // --- What is not scanned again ---

    /**
     * The first look at [path] since a `CREATE` or `MOVED_TO` with no end heard before it found the file
     * [previous] already describes (same inode, and device where it is [numbered]; the ctime is not required, so a
     * touch of the twin does not hide it): that arrival was of another entry with the same name, a loss
     * ([unexplained]).
     */
    private fun arrival(
        path: String,
        previous: FileScanResultEntity?,
        identity: FileIdentity?,
    ) {
        if (!firstLook(path) || previous == null || identity == null) return
        if (previous.ino != identity.ino || (numbered(path) && previous.dev != identity.dev)) return
        if (TestHooks.TRACING) TestHooks.trace("rt8 scan arrival-of-stored-file path=$path")
        unexplainedState.tryEmit(Unit)
    }

    /** On an emulated volume: [row] still holds for the file opened with [identity] (the class's «Unchanged»). */
    private suspend fun unchanged(
        pass: Pass,
        row: FileScanResultEntity,
        identity: FileIdentity?,
    ): Boolean = FileIdentities.sameFile(row, identity, emulated = true) && stillValid(pass, row)

    /** Off an emulated volume: [hash] is [row]'s whole content again, and [row]'s analysis still holds. */
    private suspend fun sameContent(
        pass: Pass,
        row: FileScanResultEntity,
        hash: FileHash,
    ): Boolean = hash.sha256 != null && row.sha256 == hash.sha256 && row.size == hash.size && stillValid(pass, row)

    /** Whether the analysis stored in [row] still holds now, whatever names the file (the class's «Unchanged»). */
    @Suppress("ReturnCount") // One exit per condition of «sin cambios».
    private suspend fun stillValid(
        pass: Pass,
        row: FileScanResultEntity,
    ): Boolean {
        if (pass.version == null || row.analyzerVersion != pass.version) return false
        if (row.entries != 0 && row.hashesListAtUnix != pass.listAt && !isKnownByNewer(row, pass.listAt)) return false
        // Not compared with the list of now (its rematch did not run or could not): read again, never skipped (C1).
        val compared = pass.listAt == null || row.sha256 == null || row.hashesListAtUnix == pass.listAt
        if (!compared && !isKnownByNewer(row, pass.listAt)) return false
        if (FileScanRules.mustRetry(row, pass.listAt != null, clock(), charging())) return false
        return !pendingMove(row) && !retryMove(row)
    }

    /** A known match by a list newer than the one of [listAt], which then has nothing to say of it: not read for it. */
    private fun isKnownByNewer(
        row: FileScanResultEntity,
        listAt: Long?,
    ): Boolean = row.verdict == FileVerdict.KNOWN_MALWARE && takesNoMarkBack(listAt, row.hashesListAtUnix)

    /** A known match not moved yet [S9]: no `moveFailure`, and not the path and hash the user restored. */
    private suspend fun pendingMove(row: FileScanResultEntity): Boolean =
        row.verdict == FileVerdict.KNOWN_MALWARE && row.moveFailure == null && !restoredAs(row.path, row.sha256)

    /** A failed move the queue tries again on its own ([FileScanRules.moveRetryDue]), not restored by the user. */
    private suspend fun retryMove(row: FileScanResultEntity): Boolean {
        if (!FileScanRules.moveRetryDue(row)) return false
        return !restoredAs(row.path, row.sha256)
    }

    /**
     * AND-P12: a restore exempts only the file it wrote. Another file at [path] (deleted, then dropped again: another
     * inode or ctime than the restored one's, [FileIdentities.anotherFile]) ends it: the restore goes. A restore whose
     * identity was not read cannot be told apart and stays.
     */
    private suspend fun dropStaleRestore(
        path: String,
        now: FileIdentity?,
    ) {
        val back = restored.get(path) ?: return
        val stored = listOf(back.dev, back.ino, back.ctimeNs)
        if (FileIdentities.anotherFile(stored, now, !numbered(path))) restored.delete(path)
    }

    /**
     * Whether the user restored [path] with [sha256] as a known match (never moved again, never alerted again): every
     * use here is about a known match ([FileScanRules.restoredMatch], audit I4).
     */
    private suspend fun restoredAs(
        path: String,
        sha256: String?,
    ): Boolean {
        if (sha256 == null) return false
        return FileScanRules.restoredMatch(restored.get(path), sha256) || quarantine.isCommittedRestore(path, sha256)
    }

    // --- Reading ---

    @Suppress("TooGenericExceptionCaught") // A file that cannot be opened (gone, denied) is left as it is.
    private suspend fun openOrNull(path: String): OpenedFile? =
        try {
            // An open by path is a lookup too; traced before it is made (debug only).
            FileStamps.lookup("open", path)
            engine.open(FileSource.Path(File(path)))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: a file could not be opened", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // An engine that cannot say its version leaves nothing unchanged.
    private fun readVersion(): Int? =
        try {
            analyzerVersion()
        } catch (e: Exception) {
            safeLog("file scan: analyzer version unreadable", e)
            null
        } catch (e: LinkageError) {
            safeLog("file scan: analyzer version unreadable", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // Unreadable: no list date to compare with (containers are scanned again).
    private fun readListAt(): Long? =
        try {
            hashesListAt()
        } catch (e: Exception) {
            safeLog("file scan: list date unreadable", e)
            null
        }

    /** EgtKorin's own folders, as written and through their links. Unreadable: none known (logged). */
    @Suppress("TooGenericExceptionCaught") // Unreadable own folders: nothing under them is known.
    private fun ownDirs(): List<Path> =
        try {
            privateDirs().flatMap { FileScanRules.forms(it.path) }.distinct()
        } catch (e: Exception) {
            safeLog("file scan: own folders unreadable", e)
            emptyList()
        }

    private fun neverScanned(
        path: String,
        ownDirs: List<Path>,
    ): Boolean = FileScanRules.trashed(ByteNames.shown(File(path).name)) || FileScanRules.own(path, ownDirs)

    /**
     * Whether [path] is skipped by rule. A temporary name is, but with [old] only while its file changed lately, and
     * never one that waits for its first read since it was put back: EgtKorin wrote it whole. What is stored of a file
     * skipped by its name speaks for it as it was read: once it changed the row goes, until the full scan reads it
     * again; bad news stays until then.
     */
    @Suppress("ReturnCount") // One exit per rule.
    private suspend fun skipped(
        path: String,
        ownDirs: List<Path>,
        old: Boolean,
    ): Boolean {
        if (neverScanned(path, ownDirs)) return true
        val file = File(path)
        if (!FileScanRules.temporary(ByteNames.shown(file.name))) return false
        val row = results.get(path)
        val waits = row != null && FileScanRules.unread(row)
        if (waits || (old && !FileScanRules.changedLately(stamp(file), wallMs()))) return false
        if (row != null && !row.verdict.badNews() && !FileIdentities.sameFile(row, stamp(file), emulated(path))) {
            results.delete(listOf(path))
        }
        return true
    }

    internal companion object {
        /** `offer` refuses past this many waiting paths (bulk): the watcher asks for a recovery scan. */
        const val MAX_PENDING = PendingPaths.MAX_BULK
        private const val DRAIN_BATCH = 64
        private const val DEATHS_TO_STOP = 3

        /** How many rows are stamped in one write; a death loses at most these, and the next pass compares them. */
        private const val STAMPS_AT_ONCE = 200

        /** How old a row to retry must be before a pass takes it up on its own. */
        private const val RETRY_AFTER_MS = 60_000L
        private const val UNKNOWN = -1L
        private val SHA256_HEX = Regex("[0-9a-f]{64}")
        private const val ANALYZER_DIED = "analyzer_died"
        private const val ANALYZER_UNAVAILABLE = "analyzer_unavailable"
        private const val INVALID_REPLY = "invalid_reply"
        private const val STRUCTURE_TOO_LARGE = "structure_too_large"

        /** A file of over 4 GiB, which only the lane hashes. */
        private const val TOO_LARGE = "too_large"

        /** A pass [scanPaths] could not run (review I-1 of lane 2): never «ran, 0 files». */
        private val NOT_RUN = PassResult(0, 0, 0, stoppedForCrashes = false, ran = false)
    }
}

/** The pure rules of the queue: what is never scanned and which stored rows are scanned again. */
@Suppress("TooManyFunctions") // One pure rule per function, each tested on its own.
internal object FileScanRules {
    /** The analyzer version of a row no known analyzer wrote: a restore's, or a pass that could not read its own. */
    const val NO_ANALYZER = -1

    /**
     * A row never analysed by a known analyzer and only hashed: a restored file not read yet, or a
     * read whose analyzer version was unknown. Read at once by the next pass that takes up what is stored, never
     * stamped by a list, never unchanged.
     */
    fun unread(row: FileScanResultEntity): Boolean {
        val hashedOnly = row.status == FileStatus.HASHED
        return hashedOnly && row.analyzerVersion == NO_ANALYZER
    }

    /**
     * [previous] when it is a final row (not HASHED) of [hashed]'s content, now with [hashed]'s identity and stamp and
     * never skippable: what a read that did not stay steady keeps (review F-I3). Null otherwise. Stamped by this read
     * (re-review m-3): its content was read now, so the row is never «stored before this boot» (Rule B, case
     * 3) nor before the run that read it ([Absence.stampedBefore]).
     */
    fun keptFinal(
        previous: FileScanResultEntity?,
        hashed: FileScanResultEntity,
    ): FileScanResultEntity? {
        val sha = hashed.sha256 ?: return null
        val final = previous?.takeIf { it.status != FileStatus.HASHED && sha.equals(it.sha256, true) }
        return final?.copy(
            dev = hashed.dev,
            ino = hashed.ino,
            mtimeNs = hashed.mtimeNs,
            ctimeNs = hashed.ctimeNs,
            scannedAtMs = hashed.scannedAtMs,
            skippable = false,
        )
    }

    /**
     * Whether [was], the row of a large file, was read by the analyzer of now ([version]) as far as it goes, and [hash]
     * says that the file still has the same bytes, so none of it is read again. Not one that could be read better now,
     * nor one of a known match, which has its own way.
     */
    fun samePages(
        was: FileScanResultEntity,
        hash: FileHash,
        version: Int?,
    ): Boolean {
        val same = hash.sha256 != null && hash.sha256 == was.sha256 && hash.size == was.size && !hash.known
        val final = was.status == FileStatus.COMPLETE || was.status == FileStatus.PARTIAL
        val better = STRUCTURE_TOO_LARGE in was.issues || (was.issues.any { it in ALWAYS_RETRIED } && !waits(was))
        return same && final && !better && EntryHashes.isLarge(was) &&
            was.verdict != FileVerdict.KNOWN_MALWARE && was.analyzerVersion == version
    }

    private fun waits(row: FileScanResultEntity) = FileLimits.waits(row)

    /**
     * [was], of a large file with the same bytes ([samePages]), about the file that was opened now ([hashed]).
     * [compared]: its hash and its entries were all looked up in the list of [hashed], and [match]: one is in it.
     * [named]: the name rule ran. What was missing only for want of that is not missing any more: «engine_unavailable»
     * may have been any of the two, so it takes both.
     */
    @Suppress("LongParameterList") // What the read says, each by its name.
    fun withPages(
        was: FileScanResultEntity,
        hashed: FileScanResultEntity,
        compared: Boolean,
        match: Boolean,
        named: Boolean,
        skippable: Boolean,
    ): FileScanResultEntity {
        val gone = setOfNotNull(NO_HASH_LIST.takeIf { compared }, ENGINE_UNAVAILABLE.takeIf { named && compared })
        val issues = was.issues.filterNot { it in gone }
        val whole = issues.isEmpty() && (was.status == FileStatus.COMPLETE || was.issues.isNotEmpty())
        val findings = (was.findings + hashed.findings).distinct()
        return was.copy(
            dev = hashed.dev,
            ino = hashed.ino,
            mtimeMs = hashed.mtimeMs,
            mtimeNs = hashed.mtimeNs,
            ctimeNs = hashed.ctimeNs,
            skippable = skippable,
            verdict =
                when {
                    match -> FileVerdict.KNOWN_MALWARE
                    findings.isNotEmpty() -> FileVerdict.RISK
                    else -> was.verdict
                },
            status = if (whole) FileStatus.COMPLETE else FileStatus.PARTIAL,
            findings = findings,
            issues = issues,
            hashesListAtUnix = if (compared) hashed.hashesListAtUnix else was.hashesListAtUnix,
            scannedAtMs = hashed.scannedAtMs,
        )
    }

    /**
     * R14 GAP-1: [row], a read of a file that is not COMPLETE (step 1's HASHED row, or a
     * final row of any other status), with the bad news of [previous] (a risk: its verdict or findings) carried over
     * when both are about the same content (sha256): the findings of both, RISK (a known match stays one), the higher
     * APK level with its reasons and trackers, and [row]'s own issues; a final row reads PARTIAL. Step 1's row carries
     * it too, so a process death before the final row loses nothing. Else [row] as it is: a COMPLETE read decides
     * alone (one with nothing found withdraws the risk), and other content, or no hash, carries nothing.
     *
     * Review-ra M-1: a known match is the list's word, and the list speaks only when it was asked. When
     * [row]'s hash step compared the hash with no loaded list, or with one older than [previous]'s ([listAsked]),
     * «not known» is no answer: [previous]'s known match of the same content stays one (the queue then treats it as
     * any known match: its move, its failed moves counted, its `moveFailure` and mark), and a final row reads PARTIAL.
     * A list asked that does not know the hash withdrew it: not carried. The alert mark is the stored one
     * ([FileScanQueue] `store`). Nothing here makes a row more positive: it only adds bad news and lowers COMPLETE.
     *
     * A match with the stalkerware list is that list's word, and goes apart from the other findings: it stays, with
     * the date of its list, while [row] was not wholly compared with one not older ([keepsListed]), whatever its
     * status; a row that was withdraws it.
     */
    fun carried(
        previous: FileScanResultEntity?,
        row: FileScanResultEntity,
    ): FileScanResultEntity {
        val sha = row.sha256
        val same = previous?.takeIf { sha != null && sha.equals(it.sha256, ignoreCase = true) } ?: return row
        val risk = carriesRisk(same, row)
        val match = keepsMatch(same, row)
        val rest =
            if (risk || match) {
                val apk = if (risk && apkRank(same.apkRisk) > apkRank(row.apkRisk)) same else row
                val known = match || row.verdict == FileVerdict.KNOWN_MALWARE
                row.copy(
                    verdict = if (known) FileVerdict.KNOWN_MALWARE else FileVerdict.RISK,
                    status = if (row.status == FileStatus.HASHED) row.status else FileStatus.PARTIAL,
                    findings =
                        if (risk) (row.findings + same.findings.filterNot(::isListed)).distinct() else row.findings,
                    apkRisk = apk.apkRisk,
                    apkReasons = apk.apkReasons,
                    apkTrackers = apk.apkTrackers,
                    // The date of the list that matched: with that of the older one asked now, its next look would
                    // take the match back.
                    hashesListAtUnix = if (match) same.hashesListAtUnix else row.hashesListAtUnix,
                )
            } else {
                row
            }
        return if (keepsListed(same, row)) withListed(rest, same) else rest
    }

    /** [row] with what the stalkerware list said of [same], the same content: its findings, and its list's date. */
    private fun withListed(
        row: FileScanResultEntity,
        same: FileScanResultEntity,
    ) = row.copy(
        verdict = if (row.verdict == FileVerdict.KNOWN_MALWARE) row.verdict else FileVerdict.RISK,
        status = if (row.status == FileStatus.FAILED) FileStatus.PARTIAL else row.status,
        findings = (row.findings + same.findings.filter(::isListed)).distinct(),
        stalkerwareListAtUnix = same.stalkerwareListAtUnix,
    )

    /** [row] is not COMPLETE and [same] (the same content) holds a risk of its own: its verdict or findings. */
    private fun carriesRisk(
        same: FileScanResultEntity,
        row: FileScanResultEntity,
    ): Boolean {
        val rules = same.findings.any { !isListed(it) } || (same.verdict == FileVerdict.RISK && same.findings.isEmpty())
        return row.status != FileStatus.COMPLETE && rules
    }

    /** [same] (the same content) is in the stalkerware list, and [row] was not compared with one as new. */
    private fun keepsListed(
        same: FileScanResultEntity,
        row: FileScanResultEntity,
    ): Boolean {
        val asked = row.stalkerwareListAtUnix
        val answered = asked != null && asked >= (same.stalkerwareListAtUnix ?: asked)
        return same.findings.sayListed() && !answered
    }

    /** [same] (the same content) is a known match that [row] is not, and [row]'s hash step asked no list. */
    private fun keepsMatch(
        same: FileScanResultEntity,
        row: FileScanResultEntity,
    ): Boolean {
        val match = same.verdict == FileVerdict.KNOWN_MALWARE && row.verdict != FileVerdict.KNOWN_MALWARE
        return match && !listAsked(same, row)
    }

    /**
     * Whether [row]'s hash step compared its hash with a loaded list (its list stamp) not older than the one
     * [previous]'s known match came from. A match whose list is not known (a restore's) yields to any loaded list.
     */
    private fun listAsked(
        previous: FileScanResultEntity,
        row: FileScanResultEntity,
    ): Boolean {
        val asked = row.hashesListAtUnix ?: return false
        return previous.hashesListAtUnix?.let { asked >= it } ?: true
    }

    /** A stored APK level's rank (none or unknown: below every level). */
    private fun apkRank(level: String?): Int = RiskLevel.entries.firstOrNull { it.name == level }?.ordinal ?: -1

    private val TEMP_SUFFIXES = listOf(".crdownload", ".part", ".partial", ".download", ".tmp")
    private const val TRASHED = ".trashed-"
    private val TEMP_PREFIXES = listOf(".pending-", TRASHED)

    /**
     * Failures that may pass: retried whatever else holds. Not `unreadable`: only a short hash ([shortRead]) is read
     * again, and bounded ([mustRetry]); an analysis that says it of a file hashed whole keeps its result.
     */
    private val ALWAYS_RETRIED = setOf(ENGINE_UNAVAILABLE, "analyzer_unavailable")
    private const val ENGINE_UNAVAILABLE = "engine_unavailable"
    private const val STRUCTURE_TOO_LARGE = "structure_too_large"
    const val NO_HASH_LIST = "no_hash_list"
    private const val UNREADABLE = "unreadable"

    private const val ANALYZER_DIED = "analyzer_died"
    private const val KILLED_RETRY = "analyzer_killed_retry"

    /** The analyzer was ended by somebody else as many times as it is tried. */
    const val KILLED = "analyzer_killed"

    /** The issues whose rows are read again only so many times. */
    private val COUNTED = setOf(UNREADABLE, ANALYZER_DIED, KILLED_RETRY)

    /** The issue of a file that is there and could not be read: the short-read class. */
    const val NOT_READ = UNREADABLE

    /** Reads of a file at one size and date that may come out short before it is no longer read on its own. */
    const val MAX_SHORT_READS = 6

    /**
     * How many times the queue tries again, on its own, to move a known match whose move failed, at the same content
     * (final review I1). Small on purpose: a failure that passes (space freed, a card mounted again, an I/O error) is
     * usually gone within a few passes (a minute apart at least, normally the 15-minute check), and each try copies the
     * file. After that only the user's «Reintentar», or a change of the file, tries again.
     */
    const val MOVE_RETRIES = 3

    /** The wait after the second short read; each later one waits [SHORT_READ_GROWTH] times longer. */
    private const val FIRST_SHORT_READ_WAIT_MS = 15 * 60_000L
    private const val SHORT_READ_GROWTH = 4
    private const val MAX_SHORT_READ_WAIT_MS = 24 * 60 * 60_000L

    /** How long a file with a temporary name must go without a change for the full scan to read it. */
    private const val TEMPORARY_REST_MS = 24 * 60 * 60_000L
    private const val NS_PER_MS = 1_000_000L

    /**
     * Whether a file with [now]'s dates changed within a day of [wallMs]: a download may still be writing it. Both must
     * say so, its ctime (an app can set the mtime back or ahead) and its mtime (a change of permissions alone moves the
     * ctime); the mtime alone when there is no ctime. Dates that cannot be read, or more than a day ahead, are not
     * «lately»: nothing unknown keeps a file out of the full scan.
     */
    fun changedLately(
        now: FileIdentity?,
        wallMs: Long,
    ): Boolean {
        val dates = now?.let { listOfNotNull(it.ctimeNs?.div(NS_PER_MS), it.mtimeMs) } ?: return false
        return dates.all { kotlin.math.abs(wallMs - it) < TEMPORARY_REST_MS }
    }

    /** What is in Android's trash, by the name MediaProvider gives it. */
    fun trashed(name: String): Boolean = name.lowercase().startsWith(TRASHED)

    /** A browser's or the system's temporary name (spec §5.5, «Qué se salta»): the final name comes with a rename. */
    fun temporary(name: String): Boolean {
        val lower = name.lowercase()
        return TEMP_SUFFIXES.any { lower.endsWith(it) } || TEMP_PREFIXES.any { lower.startsWith(it) }
    }

    /**
     * Whether [path] is under one of [ownDirs] (EgtKorin's own folders), compared by path components after `.` and
     * `..` are resolved, and also through the links of both sides when they can be read. A path that is not absolute
     * or cannot be read as one counts as own: it is never scanned.
     */
    @Suppress("ReturnCount") // Unreadable or relative: own; else by its forms.
    fun own(
        path: String,
        ownDirs: List<Path>,
    ): Boolean {
        // What is not text in it is not the system's to read, and is under the folder before it all the same.
        val text = ByteNames.textFolder(path).path
        val p = normalized(text) ?: return true
        if (!p.isAbsolute) return true
        return forms(text).any { form -> ownDirs.any { form.startsWith(it) } }
    }

    /** [path] with `.` and `..` resolved, and through its links when they can be read. */
    fun forms(path: String): List<Path> = listOfNotNull(normalized(path), canonical(path)).distinct()

    private fun normalized(path: String): Path? =
        try {
            Paths.get(path).normalize()
        } catch (_: InvalidPathException) {
            null
        }

    private fun canonical(path: String): Path? =
        try {
            File(path).canonicalFile.toPath()
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

    /**
     * Whether a stored [row] must be scanned again even if its file did not change: a cut scan (HASHED), a row the
     * reader could not make sense of (an unknown verdict reads UNSCANNED, an unknown status FAILED: Task 4 M3, [N19];
     * a FAILED row always has a reason and is always unscanned), a failure that may pass, a missing list once there
     * is one ([listNow]), or a short read ([shortRead]) read fewer than [MAX_SHORT_READS] times whose wait
     * ([shortReadWait]) is over at [nowMs] (a clock set back counts as over), or one whose analyzer was ended by
     * somebody else ([deathDue]; [charging]: the phone is plugged in).
     */
    fun mustRetry(
        row: FileScanResultEntity,
        listNow: Boolean,
        nowMs: Long,
        charging: Boolean = false,
    ): Boolean = mustRetryKind(row, listNow) || shortReadDue(row, nowMs) || deathDue(row, nowMs, charging)

    /** The part of [mustRetry] that only looks at what a [FileRowGroup] has: the same for every row of one. */
    private fun mustRetryKind(
        row: FileScanResultEntity,
        listNow: Boolean,
    ): Boolean =
        row.status == FileStatus.HASHED ||
            (row.verdict == FileVerdict.UNSCANNED) != (row.status == FileStatus.FAILED) ||
            (row.status == FileStatus.FAILED && row.issues.isEmpty()) ||
            row.issues.any { it in ALWAYS_RETRIED } ||
            (listNow && NO_HASH_LIST in row.issues)

    /**
     * Whether the queue may take up a row of the group that [sample] stands for: one of them may have a move to do, may
     * be [unread], or may be one that [mustRetry] says. False is certain; of a true one, each row is looked at.
     */
    fun mayBeDue(
        sample: FileScanResultEntity,
        listNow: Boolean,
    ): Boolean =
        sample.verdict == FileVerdict.KNOWN_MALWARE || unread(sample) ||
            mustRetryKind(sample, listNow) || sample.issues.any { it in COUNTED }

    /**
     * The count a file's step-1 row [hashed] carries in `shortReads` (one column, three counts that never meet: a short
     * read has no hash, a known match always has one, and any other row with one counts deaths): for a short read,
     * [shortReads]; for a known match, the failed moves of [previous] at the same content; for any other hash, the
     * deaths of the analyzer on that content that were not its fault ([withDeath]), while the analyzer is the same.
     * Kept across a retry and a death half way, so the bounds hold; else 0.
     * [previous] is null when another file is at the path (audit §4.3, [FileIdentities.anotherFile]): it starts again.
     */
    fun counted(
        previous: FileScanResultEntity?,
        hashed: FileScanResultEntity,
    ): Int =
        when {
            shortRead(hashed) -> {
                shortReads(previous, hashed)
            }

            hashed.verdict == FileVerdict.KNOWN_MALWARE && hashed.sha256 != null -> {
                val same = previous?.takeIf { it.verdict == FileVerdict.KNOWN_MALWARE && it.sha256 == hashed.sha256 }
                same?.shortReads ?: 0
            }

            else -> {
                val same =
                    previous?.takeIf {
                        it.verdict != FileVerdict.KNOWN_MALWARE && hashed.sha256 != null &&
                            it.sha256 == hashed.sha256 && it.analyzerVersion == hashed.analyzerVersion
                    }
                same?.shortReads ?: 0
            }
        }

    /**
     * [row], the analysis of the file of [hashed] (its step-1 row), with the deaths counted. One that Android or
     * somebody else caused ([AnalyzerDeath.KILLED]) says so, and that it will be tried again, or not any more once
     * there were [MAX_SHORT_READS]. One of which nothing is known is counted and says what it always said. Any other
     * [death], or none, leaves no count: the file is not tried again for it. The failed moves of a known match are
     * another count, which is not touched.
     */
    @Suppress("ReturnCount") // One exit per kind of count.
    fun withDeath(
        row: FileScanResultEntity,
        hashed: FileScanResultEntity,
        death: AnalyzerDeath?,
    ): FileScanResultEntity {
        if (hashed.sha256 == null || hashed.verdict == FileVerdict.KNOWN_MALWARE) return row
        val counts = death == AnalyzerDeath.KILLED || death == AnalyzerDeath.UNKNOWN
        if (!counts) return row.copy(shortReads = 0)
        val reads = hashed.shortReads + 1
        if (death == AnalyzerDeath.UNKNOWN) return row.copy(shortReads = reads)
        val said = if (reads < MAX_SHORT_READS) KILLED_RETRY else KILLED
        return row.copy(shortReads = reads, issues = row.issues.map { if (it == ANALYZER_DIED) said else it })
    }

    /**
     * Whether a file whose analyzer was ended by somebody else is read again now: with the waits of a short read and as
     * many times; if Android did not say who did it, once a day and only while [charging].
     */
    private fun deathDue(
        row: FileScanResultEntity,
        nowMs: Long,
        charging: Boolean,
    ): Boolean {
        val counted = row.sha256 != null && row.verdict != FileVerdict.KNOWN_MALWARE
        if (!counted || row.shortReads !in 1 until MAX_SHORT_READS) return false
        val waited = nowMs - row.scannedAtMs
        return when {
            KILLED_RETRY in row.issues -> waited < 0 || waited >= shortReadWait(row.shortReads)
            ANALYZER_DIED in row.issues -> charging && (waited < 0 || waited >= MAX_SHORT_READ_WAIT_MS)
            else -> false
        }
    }

    /**
     * A known match whose move failed for a reason that may pass (not a provider that refused the delete: that is a
     * picked document's, never stored) (final review I1).
     */
    fun failedMove(row: FileScanResultEntity): Boolean =
        row.verdict == FileVerdict.KNOWN_MALWARE &&
            row.sha256 != null &&
            row.moveFailure != null &&
            row.moveFailure != MoveFailure.PROVIDER_REFUSED_DELETE

    /**
     * A [failedMove] the queue still tries again on its own: its failed moves at this content (`shortReads` of a known
     * match, see [counted]) are at most [MOVE_RETRIES], so the first failure is followed by [MOVE_RETRIES] tries.
     */
    fun moveRetryDue(row: FileScanResultEntity): Boolean = failedMove(row) && row.shortReads <= MOVE_RETRIES

    /**
     * Whether [restored] exempts a known match with [sha256] at its path (audit I4): the same hash, restored from a
     * quarantine row whose reason was a known match. A risk the user accepted, or a reason not known, exempts none.
     */
    fun restoredMatch(
        restored: RestoredFileEntity?,
        sha256: String,
    ): Boolean = restored?.reason == QuarantineReason.KNOWN_MALWARE && restored.sha256.equals(sha256, ignoreCase = true)

    /**
     * Whether a file read with [sha256] merits its own alert against [previous], even of the same kind: another
     * content than the stored one, or [another] file at the path (audit I3).
     */
    fun newContent(
        previous: FileScanResultEntity?,
        sha256: String?,
        another: Boolean,
    ): Boolean = previous?.sha256 == null || previous.sha256 != sha256 || another

    /**
     * Rule B: whether [row] yields to a read of 0 bytes whose hash is [emptySha]. A
     * no-match that holds nothing does ([FileLimits.yieldsToEmptyRead]). Bad news never does. Any other row does in
     * three cases only: (1) its hash is [emptySha], so it knows nothing more than that read; (2) [vouchedNew], the gate
     * vouches the name a new file never written; (3) it was stored before this boot ([bootedAtMs]; null: unknown, so
     * it was not).
     */
    fun yieldsToEmptyRead(
        row: FileScanResultEntity,
        emptySha: String,
        vouchedNew: Boolean,
        bootedAtMs: Long?,
    ): Boolean {
        val badNews = row.verdict == FileVerdict.KNOWN_MALWARE || row.verdict == FileVerdict.RISK
        val onlyAnEmptyRead = row.sha256 != null && row.sha256.equals(emptySha, ignoreCase = true)
        val beforeThisBoot = bootedAtMs != null && row.scannedAtMs < bootedAtMs
        return FileLimits.yieldsToEmptyRead(row) || (!badNews && (onlyAnEmptyRead || vouchedNew || beforeThisBoot))
    }

    /** A row whose hash step could not read the whole file: no hash, and `unreadable`. */
    fun shortRead(row: FileScanResultEntity): Boolean = row.sha256 == null && UNREADABLE in row.issues

    private fun shortReadDue(
        row: FileScanResultEntity,
        nowMs: Long,
    ): Boolean {
        if (!shortRead(row) || row.shortReads >= MAX_SHORT_READS) return false
        val waited = nowMs - row.scannedAtMs
        return waited < 0 || waited >= shortReadWait(row.shortReads)
    }

    /**
     * How long a short read waits after [reads] short reads in a row: none after the first (the next pass), then
     * 15 min, 1 h, 4 h, 16 h, never more than a day.
     */
    fun shortReadWait(reads: Int): Long {
        if (reads <= 1) return 0
        var wait = FIRST_SHORT_READ_WAIT_MS
        repeat(reads - 2) { wait = minOf(wait * SHORT_READ_GROWTH, MAX_SHORT_READ_WAIT_MS) }
        return minOf(wait, MAX_SHORT_READ_WAIT_MS)
    }

    /**
     * The short-read count of [hashed], a file's step-1 row: 0 if it is not a short read; one more than [previous]'s
     * if that was a short read at the same size and date; else 1.
     */
    fun shortReads(
        previous: FileScanResultEntity?,
        hashed: FileScanResultEntity,
    ): Int {
        if (!shortRead(hashed)) return 0
        val again = previous?.takeIf { shortRead(it) && it.size == hashed.size && it.mtimeMs == hashed.mtimeMs }
        return again?.let { it.shortReads + 1 } ?: 1
    }
}
