// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.os.Handler
import android.os.SystemClock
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

/**
 * One owner's real-time watch (spec Plan 5b §5.4), started by the [WatchCoordinator] inside the service that owns it
 * (the filter's VPN service or `FileWatchService`): the folders' [watcher] hands written files to the [debouncer],
 * whose
 * stable files go to the [queue]; a change the MediaStore [observer] sees, or a path the queue cannot take now (too
 * many waiting), asks for a [recovery] scan, which lists the folders. [start] starts the watchers and the
 * MediaStore observer at once and, in the background, [prepare] (the access read again, `StorageAccessMonitor.check`)
 * and then a recovery scan: what came while nobody watched (a handover, a service the system killed) is found. Requests
 * for a recovery are coalesced: one runs at a time, at most one waits, [recoveryQuietMs] after the request (a download
 * raises many MediaStore changes). [stop] stops everything, a waiting file or recovery included. One start per host:
 * the coordinator makes a new host for each owner.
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
) : WatchRun {
    private val lock = Any()
    private var recovering: Job? = null
    private var again = false

    override fun start(): WatchCoverage {
        val coverage = watcher.start()
        contained("downloads observer") { observer.register() }
        synchronized(lock) {
            recovering =
                scope.launch {
                    contained("prepare") { prepare() }
                    recoverWhileAsked()
                }
        }
        // The watcher's own backstop (director decisions-7 §11): every period it re-walks its folders, then publishes
        // the coverage as it reads now, so a re-walk that is not clean for two periods shows (never «Tiempo real»).
        scope.launch {
            while (true) {
                delay(rewalkMs)
                contained("watch re-walk") { watcher.refresh() }
                contained("watch publish") { watcher.republish() }
            }
        }
        return coverage
    }

    private val behindState = MutableStateFlow(false)
    private var refusals = 0L
    private var backoffMs = 0L

    /** The watchers' coverage, and whether an offer the queue refused waits for a recovery scan (audit D-1). */
    override val changes: Flow<WatchCoverage> get() = combine(watcher.live, behindState) { c, b -> c.copy(behind = b) }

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
        if (queue.offer(file.path)) return
        // Not taken: the watch is behind (shown, never «Tiempo real») until a recovery offers it again (audit D-1).
        synchronized(lock) { refusals++ }
        behindState.value = true
        requestRecovery()
    }

    /**
     * Matrix F-1: the [debouncer] kept no more files. The watch is not complete until a clean re-walk
     * ([FileWatcher.dropped]) and is behind until a recovery scan offered everything ([recoverWhileAsked]).
     */
    fun debounceOverflow() {
        contained("watch drop") { watcher.dropped() }
        behindState.value = true
        requestRecovery()
    }

    /** A recovery scan soon; one already waiting or running takes this request too. */
    fun requestRecovery() {
        synchronized(lock) {
            if (recovering?.isActive == true) {
                again = true
                return
            }
            val wait = maxOf(recoveryQuietMs, backoffMs)
            recovering =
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
            synchronized(lock) { again = false }
            // A root back, or a folder whose watch ended, is watched again before the folders are listed (C-1).
            contained("watch refresh") { watcher.refresh() }
            val before = synchronized(lock) { refusals }
            val result = contained("recovery") { recovery.run() }
            val wait =
                synchronized(lock) {
                    val refused = (result?.refused ?: 0) > 0 || refusals != before
                    if (refused) {
                        backoffMs = (backoffMs * 2).coerceIn(recoveryQuietMs, MAX_BACKOFF_MS)
                        again = true
                    } else if (result != null) {
                        backoffMs = 0
                    }
                    // Caught up only when this pass offered everything and nothing was refused meanwhile.
                    if (result != null && !refused) behindState.value = false
                    if (again) backoffMs else 0
                }
            if (wait > 0) delay(wait)
        } while (synchronized(lock) { again })
    }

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
        /** How long after a request the recovery scan runs: a download raises many MediaStore changes. */
        const val RECOVERY_QUIET_MS = 3_000L

        /** The longest wait between two recovery scans while the queue refuses offers (audit D-3). */
        const val MAX_BACKOFF_MS = 300_000L

        /**
         * A host over [roots] with its parts wired: the [FileWatcher] ([observerFactory]: `FileObserver` on the device)
         * hands written files to a [Debouncer] ([stamp]), whose stable files go to [queue]; a [DownloadsObserver] on
         * [resolver] (callbacks on [handler]) and a full queue ask for the [RecoveryScan] that [recovery] builds over
         * [queue]. Everything runs in a child of [parent], which [stop] cancels. [fileObserver] and [mediaStore] are
         * true in the app; the emulator tests turn one off to measure the other alone.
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
        ): FileWatchHost {
            val scope = CoroutineScope(parent.coroutineContext + SupervisorJob(parent.coroutineContext[Job]))
            lateinit var host: FileWatchHost
            // Past its cap the debouncer keeps no more files: a recovery scan finds them (audit D-2, C-5).
            val debouncer =
                Debouncer(scope, quietMs, stamp, emit = { host.offer(it) }, onOverflow = { host.debounceOverflow() })
            // [fileObserver] or [mediaStore] false (debug test flags only): that trigger is not watched.
            val factory = if (fileObserver) observerFactory else { _, _ -> Stoppable {} }
            val watcher =
                FileWatcher(
                    roots,
                    factory,
                    debouncer::touch,
                    access,
                    handOff = { block -> scope.launch { block() } },
                    onOverflow = { host.requestRecovery() },
                    elapsedMs = elapsedMs,
                )
            val observer = DownloadsObserver(resolver, handler) { if (mediaStore) host.requestRecovery() }
            host = FileWatchHost(watcher, observer, debouncer, recovery(queue), queue, scope, prepare, quietMs)
            return host
        }
    }
}
