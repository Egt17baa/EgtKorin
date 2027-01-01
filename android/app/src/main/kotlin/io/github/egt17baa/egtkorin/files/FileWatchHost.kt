// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.os.Handler
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import java.io.File
import java.nio.file.Files

/**
 * One owner's real-time watch (spec Plan 5b §5.4), started by the [WatchCoordinator] inside the service that owns it
 * (the filter's VPN service or `FileWatchService`): the folders' [watcher] hands written files to the [debouncer],
 * whose stable files go to the [queue]; a change the MediaStore [observer] sees (when [mediaStore] says), or a path
 * the queue cannot take now (too many waiting), asks for a [recovery] scan, which lists the folders. [start] starts
 * the watchers and the MediaStore observer at once and, in the background, [prepare] (the access read again,
 * `StorageAccessMonitor.check`) and then a recovery scan: what came while nobody watched (a handover, a service the
 * system killed) is found. Requests for a recovery are coalesced: one runs at a time, at most one waits,
 * [recoveryQuietMs] after the request (a download raises many MediaStore changes). [stop] stops everything, a waiting
 * file or recovery included. One start per host: the coordinator makes a new host for each owner.
 */
@Suppress("LongParameterList") // The plan's five parts, the host's scope and its two settings.
class FileWatchHost(
    private val watcher: FileWatcher,
    private val observer: DownloadsObserver,
    @Suppress("unused", "UnusedPrivateProperty") private val debouncer: Debouncer,
    private val recovery: RecoveryScan,
    private val queue: FileOffers,
    private val scope: CoroutineScope,
    private val prepare: suspend () -> Unit = {},
    private val recoveryQuietMs: Long = RECOVERY_QUIET_MS,
    private val rewalkMs: Long = FileWatcher.REWALK_PERIOD_MS,
    /** Its names read empty and still open are behind. */
    private val looks: LookGate = LookGate.process,
    /** What MediaStore and the folders given say now ([MediaStoreLook.mark]); null: not known. */
    private val mediaStoreMark: suspend (List<File>) -> MediaStoreMark? = { null },
) : WatchRun {
    private val lock = Any()

    /**
     * Under [lock]: a recovery loop is running or about to ([recoverWhileAsked]), and a request came for another pass
     * ([again]). The loop's end and [requestRecovery]'s test are decided under the same lock (review I-1): a request
     * that comes after the loop's last test starts a new loop, never sets a flag nobody reads.
     */
    private var looping = false
    private var again = false

    /** Under [lock]: what asked for the next recovery scan; [runCauses]: what asked for the one running (F-3 trace). */
    private val asked = sortedSetOf<String>()

    @Volatile
    private var runCauses = ""

    override fun start(): WatchCoverage {
        // Nothing watched before now (a handover, a service the system killed): a loss until the start's recovery ends.
        // The start's loop is owned from here: a loss raised while the watch starts joins it, not a second loop (m-5).
        synchronized(lock) {
            asked += CAUSE_START
            losses++
            behindState.value = true
            looping = true
        }
        // A batch the queue took and threw away unscanned is a loss, as a refused offer is.
        scope.launch { queue.losses.collect { loss(CAUSE_QUEUE_DROPPED) } }
        // An arrival whose first look found the stored row's own file is a loss.
        scope.launch { queue.unexplained.collect { loss(CAUSE_ARRIVAL) } }
        val coverage = watcher.start().copy(behind = true)
        contained("downloads observer") { observer.register() }
        scope.launch {
            contained("prepare") { prepare() }
            recoverWhileAsked()
        }
        // The watcher's own backstop: a tick every minute of awake time re-walks the
        // folders once a period passed since the last walk (by the monotonic clock, which counts deep sleep: the first
        // tick after a night asleep re-walks before it publishes), then publishes the coverage as it reads now, so a
        // re-walk that is not clean for two periods shows (never «Tiempo real»).
        scope.launch {
            while (true) {
                delay(minOf(TICK_MS, rewalkMs))
                if (contained("watch age") { watcher.rewalkDue(rewalkMs) } != false) {
                    contained("watch re-walk") { watcher.refresh() }
                }
                contained("watch publish") { watcher.republish() }
                // Debug builds only (row 8 of the real-time matrix): the zero-size rows and their files as read now.
                if (TestHooks.TRACING) contained("trace") { recovery.traceZeroRows() }
            }
        }
        return coverage
    }

    private val behindState = MutableStateFlow(false)
    private var refusals = 0L
    private var backoffMs = 0L

    /**
     * Under [lock]: every possible loss so far, counted here only (review NR3-2): the
     * debouncer's cap, an unreadable stamp, a refused offer, and whatever the watcher reports (an inotify burst, files
     * of a folder it did not hand on, a folder it watches only now). A recovery pass clears «behind» only if none came
     * after it started: one that came later may have lost files this pass listed before they were there. A folder walk
     * ([FileWatcher.refresh]) never clears it.
     */
    private var losses = 0L

    /** When the changes that MediaStore tells of, which may be in no watched folder, are walked for. */
    val mediaStore =
        MediaStoreChanges(
            scope,
            recoveryQuietMs,
            coverage = { watcher.live.value.let { it.copy(behind = it.behind || behindState.value) } },
            look = mediaStoreMark,
        ) { requestRecovery(CAUSE_MEDIA_STORE, recoveryQuietMs) }

    /** The watchers' coverage, and whether a possible loss waits for a recovery scan (audit D-1). */
    override val changes: Flow<WatchCoverage>
        get() =
            combine(watcher.live, behindState) { c, b -> c.copy(behind = c.behind || b) }

    override fun refresh() {
        contained("watch refresh") { watcher.refresh() }
    }

    override fun stop() {
        contained("watcher") { watcher.stop() }
        contained("downloads observer") { observer.unregister() }
        // The debouncer's waits and the recoveries live in [scope]: all of them end here.
        scope.cancel()
    }

    /** A stable file from the [debouncer]: to the queue, or, if it cannot take it now, a recovery scan later. */
    fun offer(file: File) {
        val taken = queue.offer(file.path)
        // Debug builds only (a no-op elsewhere): which trigger saw the file (matrix F-3).
        TestHooks.trace("watch offer: trigger=inotify accepted=$taken path=${file.path}")
        if (taken) return
        // Not taken: the watch is behind (shown, never «Tiempo real») until a recovery offers it again (audit D-1).
        synchronized(lock) { refusals++ }
        loss(CAUSE_REFUSED)
    }

    /** A path a recovery scan offers to the queue, traced in debug builds with what asked for that scan (F-3). */
    fun recoveryOffer(path: String): Boolean {
        val taken = queue.offer(path)
        TestHooks.trace("watch offer: trigger=recovery:$runCauses accepted=$taken path=$path")
        return taken
    }

    /**
     * Matrix F-1: the [debouncer] kept no more files: a loss ([loss]), so the watch is behind, and not complete, until
     * a recovery scan that started after it offered everything ([recoverWhileAsked]).
     */
    fun debounceOverflow() {
        if (TestHooks.TRACING) TestHooks.trace("rt8 host debounce-overflow")
        contained("watch drop") { watcher.dropped() }
        loss(CAUSE_DEBOUNCE)
    }

    /**
     * A possible loss ([cause]): the watch is behind, so never complete, until a recovery scan that started after it
     * has ended with nothing refused ([recoverWhileAsked]).
     */
    fun loss(cause: String) {
        synchronized(lock) {
            losses++
            behindState.value = true
        }
        requestRecovery(cause)
    }

    /**
     * A recovery scan soon, asked for by [cause], which has waited for [waitedMs] already; one already waiting or
     * running takes this request too.
     */
    fun requestRecovery(
        cause: String = CAUSE_OTHER,
        waitedMs: Long = 0,
    ) {
        synchronized(lock) {
            asked += cause
            if (looping) {
                again = true
                return
            }
            looping = true
            val wait = maxOf(recoveryQuietMs, backoffMs) - waitedMs
            scope.launch {
                delay(wait)
                recoverWhileAsked()
            }
        }
    }

    /**
     * Recovery scans while asked. One that met a refusal (the queue full) is owed: the next runs after a wait that
     * doubles, from [recoveryQuietMs] to [MAX_BACKOFF_MS], never back to back (audit D-3), until one offers everything.
     */
    private suspend fun recoverWhileAsked() {
        do {
            val lossesAsked =
                synchronized(lock) {
                    again = false
                    mediaStore.cover { asked += CAUSE_MEDIA_STORE }
                    runCauses = asked.ifEmpty { setOf(CAUSE_BACKOFF) }.joinToString("+")
                    asked.clear()
                    losses
                }
            if (TestHooks.TRACING) {
                TestHooks.trace("rt8 host recovery start causes=$runCauses overflows=$lossesAsked")
            }
            // A root back, or a folder whose watch ended, is watched again before the folders are listed (C-1).
            contained("watch refresh") { watcher.refresh() }
            val mark = mediaStore.before(onlyThis = runCauses == CAUSE_MEDIA_STORE)
            // Taken right before the scan starts: a loss counted up to here, the walk's included, is covered.
            val (before, lossesBefore) = synchronized(lock) { refusals to losses }
            val result = contained("recovery") { recovery.run() }
            val wait =
                synchronized(lock) {
                    // A pass that failed (null) or could not list a folder (unread) did not compare everything: tried
                    // again like a refusal, never caught up.
                    val refused = result == null || result.refused > 0 || result.unread > 0 || refusals != before
                    if (refused) {
                        backoffMs = (backoffMs * 2).coerceIn(recoveryQuietMs, MAX_BACKOFF_MS)
                        again = true
                    } else {
                        mediaStore.walked(mark)
                        backoffMs = 0
                    }
                    // Caught up only when this pass offered everything, nothing was refused meanwhile, and no loss
                    // came after this pass started (review NR3-2: it may have listed too early).
                    if (!refused && losses == lossesBefore) behindState.value = false
                    if (TestHooks.TRACING) {
                        TestHooks.trace(
                            "rt8 host recovery end result=$result overflows=$losses behind=${behindState.value}",
                        )
                    }
                    // Another pass is owed: never back to back, even when a new loss (not a refusal) asked for it
                    // (review m-2: a source of losses that never stops would keep a walk running without pause).
                    if (again) maxOf(backoffMs, recoveryQuietMs) else 0
                }
            if (wait > 0) delay(wait)
        } while (synchronized(lock) { again.also { if (!it) looping = false } })
        afterLoop()
    }

    /** Tests only (review I-1): runs once a recovery loop has decided to end, outside [lock]. */
    @VisibleForTesting
    internal var afterLoop: () -> Unit = {}

    @Suppress("TooGenericExceptionCaught") // One failing part never stops the watch (global constraints).
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file watch: $what failed", e)
            null
        }

    companion object {
        /** What asks for a recovery scan, as the debug trace names it (matrix F-3). */
        const val CAUSE_START = "start"
        const val CAUSE_MEDIA_STORE = "mediastore"
        const val CAUSE_WATCHER = "watcher"
        const val CAUSE_REFUSED = "refused"
        const val CAUSE_QUEUE_DROPPED = "queue-dropped"
        const val CAUSE_DEBOUNCE = "debounce-overflow"
        const val CAUSE_STAMP = "stamp-unreadable"
        const val CAUSE_ARRIVAL = "arrival"
        const val CAUSE_BACKOFF = "backoff"
        const val CAUSE_OTHER = "other"

        /** The backstop's tick (review NR3-4): what a stale coverage can last after waking when nothing publishes. */
        const val TICK_MS = 60_000L

        /** How long after a request the recovery scan runs: a download raises many MediaStore changes. */
        const val RECOVERY_QUIET_MS = 3_000L

        /** The longest wait between two recovery scans while the queue refuses offers (audit D-3). */
        const val MAX_BACKOFF_MS = 300_000L

        /**
         * A host over [roots] (required) and the [optionalRoots] of each walk (review NR3-1) with its parts wired: the
         * [FileWatcher] ([observerFactory]: `FileObserver` on the device) hands written files to a [Debouncer]
         * ([stamp]), whose stable files go to [queue]; a [DownloadsObserver] on
         * [resolver] (callbacks on [handler]) and a full queue ask for the [RecoveryScan] that [recovery] builds over
         * [queue]. A file is first looked up a quiet time after its last `MODIFY`, or at its close; one created and
         * never written is not looked up. Everything runs in a child of [parent], which
         * [stop] cancels. [fileObserver] and [mediaStore] are true in the app; the emulator tests turn one off to
         * measure the other alone.
         */
        @Suppress("LongParameterList") // Each part's real collaborator, as seams for the tests.
        fun create(
            roots: List<WatchedRoot>,
            access: StorageAccess,
            queue: FileOffers,
            recovery: (FileOffers) -> RecoveryScan,
            resolver: ContentResolver,
            handler: Handler,
            parent: CoroutineScope,
            prepare: suspend () -> Unit = {},
            observerFactory: (File, (Int, String?) -> Unit) -> Stoppable = FileWatcher::androidObserver,
            stamp: (File) -> FileIdentity? = FileStamps::read,
            quietMs: Long = RECOVERY_QUIET_MS,
            fileObserver: Boolean = true,
            mediaStore: Boolean = true,
            elapsedMs: () -> Long = SystemClock::elapsedRealtime,
            optionalRoots: () -> List<WatchedRoot> = { emptyList() },
            looks: LookGate = LookGate.process,
            /** Whether an entry is a folder (a lookup); the tests' model of shared storage records each one. */
            isFolder: (File) -> Boolean = { f -> f.isDirectory && !Files.isSymbolicLink(f.toPath()) },
            /** A listed entry's type by one `lstat`; the tests' model records each one too. */
            typeOf: (File) -> EntryType = FileStamps::entry,
            /**
             * The inodes the process's inotify descriptors watch ([InotifyProbe.processInodes]), the
             * walks' cross-check; used only with [fileObserver] (no observer, nothing to check).
             */
            kernelWatches: (() -> Set<Long>?)? = null,
            /** [MediaStoreLook.mark]; not known, every change that MediaStore tells of is walked for. */
            mediaStoreMark: suspend (List<File>) -> MediaStoreMark? = { null },
        ): FileWatchHost {
            val scope = CoroutineScope(parent.coroutineContext + SupervisorJob(parent.coroutineContext[Job]))
            lateinit var host: FileWatchHost
            // Past its cap the debouncer keeps no more files: a recovery scan finds them (audit D-2, C-5).
            val debouncer =
                Debouncer(
                    scope,
                    quietMs,
                    stamp,
                    emit = { host.offer(it) },
                    onOverflow = { host.debounceOverflow() },
                    onLoss = { host.loss(CAUSE_STAMP) },
                    looks = looks,
                )
            // [fileObserver] or [mediaStore] false (debug test flags only): that trigger is not watched.
            val factory = if (fileObserver) observerFactory else { _, _ -> Stoppable {} }
            val watcher =
                FileWatcher(
                    roots,
                    factory,
                    debouncer::touch,
                    access,
                    handOff = { block -> scope.launch { block() } },
                    onOverflow = { host.loss(CAUSE_WATCHER) },
                    elapsedMs = elapsedMs,
                    optionalRoots = optionalRoots,
                    looks = looks,
                    onCreated = debouncer::created,
                    onDeleted = debouncer::deleted,
                    onModified = debouncer::modified,
                    isFolder = isFolder,
                    typeOf = typeOf,
                    kernelWatches = kernelWatches.takeIf { fileObserver },
                    later = { ms, block ->
                        scope.launch {
                            delay(ms)
                            block()
                        }
                    },
                )
            val observer =
                DownloadsObserver(resolver, handler) {
                    // A MediaStore change names no folder: every folder waits X before a walk looks into it.
                    looks.anyEvent()
                    if (mediaStore) host.mediaStore.heard()
                }
            // The recovery's offers go through the host, which traces them in debug builds (matrix F-3).
            val scan = recovery { host.recoveryOffer(it) }
            host =
                FileWatchHost(
                    watcher,
                    observer,
                    debouncer,
                    scan,
                    queue,
                    scope,
                    prepare,
                    quietMs,
                    looks = looks,
                    mediaStoreMark = mediaStoreMark,
                )
            return host
        }
    }
}
