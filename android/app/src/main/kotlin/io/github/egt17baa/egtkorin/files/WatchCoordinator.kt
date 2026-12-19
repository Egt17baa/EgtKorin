// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean

/** A running watch: the watchers and the recovery scan of one owner ([FileWatchHost] in the app). */
interface WatchRun {
    /** Starts the watchers now, and the recovery scan in the background; says what the watchers cover. */
    fun start(): WatchCoverage

    fun stop()

    /** The coverage as it changes after [start] (a folder lost, added, or sent to the overflow; audit C-1, C-3). */
    val changes: Flow<WatchCoverage> get() = emptyFlow()

    /** Watches again what it can: a root back after it was lost, a folder that was missed. */
    fun refresh() = Unit
}

/** What `FileWatchService`'s ongoing notification says (decisions-7 §30.1): true in every state the service runs. */
enum class ServiceNotice { WATCHING, ACCESS_UNKNOWN, STOPPED_PERIODIC_ON, STOPPED }

/** Starts `FileWatchService`; throws when Android refuses (`ForegroundServiceStartNotAllowedException`). */
fun interface WatchServiceStarter {
    fun start()
}

/** The 15-minute check, `files-periodic` ([FileScanScheduler]): the safety net under every owner. */
interface PeriodicCheck {
    fun enable()

    fun disable()

    /** Enqueues it again with a new schedule (audit K-1: a clock set back may have left it a year ahead). */
    fun reschedule() = enable()
}

/**
 * The one owner of the decision «who watches the files» (spec Plan 5b §5.4; the user's decision 3). It follows the
 * stored settings (`filesEnabled`, `realtimeWatch`), «Acceso a todos los archivos» ([access]: read with
 * [StorageAccessMonitor.check] at [start] and at every [reevaluate]; a granted access that is withdrawn **or can no
 * longer be read** stops the watchers at once through [StorageAccessMonitor.onRevoked] (`StorageAccess.check`; the
 * coverage is then none and the mode no longer real time); while it cannot be read the owner is not decided again
 * ([evaluate] waits for a read, so who owns the watch and whether its service is wanted stay as they were: the
 * service is kept, with no watcher, and its notification says the access could not be read, [serviceNotice],
 * decisions-7 §30.1; the next read that succeeds, at the latest the 15-minute check's, decides again and starts the
 * watchers) and the services that announce themselves, and decides with [WatchPlan.owner]:
 *
 * - **FILTER**: the running VPN service ([filterAttached]) hosts the watch ([newRun]) and its ongoing notification says
 *   so while `Download` is watched ([filterHosting]); `FileWatchService` is not wanted ([serviceWanted] false: it
 *   stops itself). One ongoing notification, never two.
 * - **SERVICE**: [startService] starts `FileWatchService`, which announces itself ([serviceAttached]) and hosts the
 *   watch. A refused start ([startService] throws, or the service reports [serviceRefused]) is [WatchMode.STOPPED]
 *   **[S14]**, entered only while `files-periodic` is enqueued, and the start is tried again at the next [reevaluate]
 *   (the app opens).
 * - **PERIODIC_ONLY**, **NONE**: no watcher and no second notification.
 *
 * Each change of the hosting owner is a new [WatchRun], whose start runs a recovery scan; a change to PERIODIC_ONLY
 * runs one with [recover]: nothing is lost in the gap. `files-periodic` ([periodic]) is enqueued whenever the module is
 * on with access, whoever watches. **M10** (spec §6): a VPN service asked to stop ([filterStopping]) that has not ended
 * ([filterDetached]) within [stuckAfterMs] is stuck: [onFilterStuck] reports the filter's real state and the watch
 * moves to the second service.
 *
 * Every state change runs on [scope], which must run one task at a time (a serial dispatcher); callers on any thread
 * only post to it. Every collaborator call is contained (logged).
 */
@Suppress("LongParameterList", "TooManyFunctions") // The plan's inputs and outputs; one entry point per event.
class WatchCoordinator(
    private val scope: CoroutineScope,
    private val settings: Flow<Settings>,
    private val access: StorageAccessMonitor,
    private val realtimeSupported: Boolean,
    private val newRun: () -> WatchRun,
    private val startService: WatchServiceStarter,
    private val periodic: PeriodicCheck,
    private val recover: suspend () -> Unit,
    private val onFilterStuck: () -> Unit = {},
    private val stuckAfterMs: Long = STUCK_AFTER_MS,
) {
    // Nothing decided yet: the 15-minute check is not known to be enqueued (CRY-025).
    private val modeState = MutableStateFlow(WatchMode.UNSCHEDULED)
    private val reasonState = MutableStateFlow<String?>(null)
    private val ownerState = MutableStateFlow<WatchOwner?>(null)
    private val serviceWantedState = MutableStateFlow<Boolean?>(null)
    private val filterHostingState = MutableStateFlow(false)
    private val coverageState = MutableStateFlow(NO_COVERAGE)
    private val started = AtomicBoolean(false)
    private val decided = CompletableDeferred<Unit>()

    /** What the watch does now (spec §5.4; Task 22 shows it). */
    val mode: StateFlow<WatchMode> = modeState.asStateFlow()

    /** Why the watch is [WatchMode.STOPPED] (Android refused the service), else null. */
    val stoppedReason: StateFlow<String?> = reasonState.asStateFlow()

    /** Who watches, once decided (null until the settings and the access were first read). */
    val owner: StateFlow<WatchOwner?> = ownerState.asStateFlow()

    /** Whether `FileWatchService` should run: false ⇒ it stops itself; null ⇒ not decided yet (it waits). */
    val serviceWanted: StateFlow<Boolean?> = serviceWantedState.asStateFlow()

    /**
     * The VPN service hosts a run that watches `Download` (as [serviceNotice]'s «Revisando…», review m4 of lane B): its
     * ongoing notification adds `watch_filter_notification_suffix`, which names Descargas.
     */
    val filterHosting: StateFlow<Boolean> = filterHostingState.asStateFlow()

    /** The folders watched now and those left to the 15-minute check (the Files tab lists them, Task 23). */
    val coverage: StateFlow<WatchCoverage> = coverageState.asStateFlow()

    private val noticeState = MutableStateFlow(ServiceNotice.STOPPED)

    /**
     * What `FileWatchService`'s ongoing notification says now (decisions-7 §30.1, re-review NI-2): [ServiceNotice.WATCHING]
     * only while the service hosts a run that watches `Download`; [ServiceNotice.ACCESS_UNKNOWN] while the last read of
     * the access failed; otherwise stopped, with the 15-minute check said only while it is known to be enqueued.
     */
    val serviceNotice: StateFlow<ServiceNotice> = noticeState.asStateFlow()

    // Only touched on [scope].
    private var current: Settings? = null
    private var accessNow: Boolean? = null
    private val filters = LinkedHashMap<Any, FilterSlot>()
    private var service: Any? = null
    private var serviceRequested = false
    private var refused: String? = null
    private var run: WatchRun? = null
    private var following: Job? = null
    private var runHolder: WatchOwner? = null
    private var periodicOn: Boolean? = null
    private var lastOwner: WatchOwner? = null

    private class FilterSlot {
        var stuck = false
        var timer: Job? = null
    }

    /** Starts following the inputs (idempotent); the access is read in the background. */
    fun start() {
        if (!started.compareAndSet(false, true)) return
        access.onRevoked { post { stopRun() } }
        scope.launch {
            access.state.collect { granted ->
                accessNow = granted
                contained("evaluation") { evaluate() }
                // An unknown access is not evaluated: the notice is told all the same. Not redundant with the
                // `unreadable` collector below: a missing access that becomes unreadable runs no revocation, and that
                // collector publishes before [accessNow] is null (review m-5 of lane 2; pinned by a test).
                publishNotice()
            }
        }
        scope.launch { access.unreadable.collect { publishNotice() } }
        scope.launch {
            settings.collect {
                current = it
                contained("evaluation") { evaluate() }
            }
        }
        post { access.check() }
    }

    /**
     * The app opens (or a service starts): the access is read again and a refused service start is tried again (spec
     * §5.4: «el servicio se vuelve a arrancar al abrir la app»).
     */
    fun reevaluate() {
        start()
        post {
            refused = null
            serviceRequested = false
            access.check()
            evaluate()
            run?.let { contained("watch refresh") { it.refresh() } }
        }
    }

    /**
     * The clock changed, or the last 15-minute check is in the future or late (audit K-1): the periodic work is
     * enqueued again with a new schedule, only while the module wants it (the last write enabled it).
     */
    fun reschedulePeriodic() =
        post {
            if (periodicOn == true) contained("periodic reschedule") { periodic.reschedule() }
        }

    /** Waits at most [timeoutMs] for the first decision (the boot receiver); false if none came in time. */
    suspend fun awaitDecision(timeoutMs: Long): Boolean = withTimeoutOrNull(timeoutMs) { decided.await() } != null

    // --- The filter's VPN service ---

    /** The VPN service instance [token] runs the filter and can host the watch. */
    fun filterAttached(token: Any) =
        post {
            filters.putIfAbsent(token, FilterSlot())
            evaluate()
        }

    /** The VPN service instance [token] was asked to stop: not ended within [stuckAfterMs], it is stuck (M10). */
    fun filterStopping(token: Any) =
        post {
            val slot = filters[token]
            if (slot != null && slot.timer == null) slot.timer = scope.launch { stuckAfterWait(token, slot) }
        }

    /** The VPN service instance [token] ended (`onDestroy`). */
    fun filterDetached(token: Any) =
        post {
            filters.remove(token)?.timer?.cancel()
            evaluate()
        }

    private suspend fun stuckAfterWait(
        token: Any,
        slot: FilterSlot,
    ) {
        delay(stuckAfterMs)
        if (filters[token] !== slot) return
        slot.stuck = true
        safeLog("file watch: the filter service did not end after its stop; the watch moves to its own service")
        contained("stuck filter report") { onFilterStuck() }
        contained("evaluation") { evaluate() }
    }

    // --- The «Vigilancia de archivos» service ---

    /** `FileWatchService` [token] is in the foreground and can host the watch. */
    fun serviceAttached(token: Any) =
        post {
            service = token
            serviceRequested = false
            refused = null
            evaluate()
        }

    /** `FileWatchService` [token] ended. */
    fun serviceDetached(token: Any) =
        post {
            if (service === token) service = null
            serviceRequested = false
            evaluate()
        }

    /** `FileWatchService` could not enter the foreground ([reason]): the watch is [WatchMode.STOPPED]. */
    fun serviceRefused(reason: String) =
        post {
            refused = reason
            serviceRequested = false
            evaluate()
        }

    // --- The decision ---

    private fun evaluate() {
        val s = current ?: return
        // Unknown: the owner is not decided again until the next read (the watchers were stopped by onRevoked; the
        // service, if it runs, is kept and says the access could not be read: [publishNotice], decisions-7 §30.1).
        val granted = accessNow ?: return
        val stuck = filters.isNotEmpty() && filters.values.all { it.stuck }
        val owner =
            WatchPlan.owner(s.filesEnabled, granted, s.realtimeWatch, realtimeSupported, filters.isNotEmpty(), stuck)
        if (owner != WatchOwner.SERVICE) refused = null // a refusal only stands while the service is the owner
        followPeriodic(wanted = s.filesEnabled && granted)
        host(holderFor(owner))
        serviceWantedState.value = owner == WatchOwner.SERVICE
        if (owner == WatchOwner.SERVICE && needsStart()) requestService()
        if (owner != lastOwner && owner == WatchOwner.PERIODIC_ONLY) {
            scope.launch { contained("recovery") { recover() } }
        }
        lastOwner = owner
        ownerState.value = owner
        publishMode(owner)
        decided.complete(Unit)
    }

    /** Who hosts the run for [owner]: the filter at once, the service once it is in the foreground. */
    private fun holderFor(owner: WatchOwner): WatchOwner? =
        when {
            owner == WatchOwner.FILTER -> WatchOwner.FILTER
            owner == WatchOwner.SERVICE && service != null -> WatchOwner.SERVICE
            else -> null
        }

    /** The service is not there, not refused (until the app opens again) and not asked for already. */
    private fun needsStart(): Boolean = service == null && refused == null && !serviceRequested

    private fun publishMode(owner: WatchOwner) {
        // [S14]: STOPPED only with the 15-minute check enqueued.
        val stopped = owner == WatchOwner.SERVICE && refused != null && periodicOn == true
        val covered = coverageState.value
        val before = modeState.value
        modeState.value =
            when {
                // Audit C-1, C-3: «Tiempo real» only while everything it should cover is watched now.
                runHolder != null && covered.complete -> WatchMode.REALTIME

                runHolder != null && covered.watched.isNotEmpty() -> WatchMode.PARTIAL

                stopped -> WatchMode.STOPPED

                else -> withoutWatcher()
            }
        reasonState.value = if (stopped) refused else null
        if (TestHooks.TRACING && modeState.value != before) {
            TestHooks.trace("rt8 mode ${modeState.value} cov=${covered.traced()}")
        }
        publishNotice()
    }

    /**
     * Decisions-7 §30.1: the service's notification is true in every state the service runs. «Revisando…» only while
     * the service hosts a run that watches `Download` (review m-2 of lane 2); an access whose last read failed says so
     * (the watchers were stopped by [StorageAccessMonitor.onRevoked], and the service is kept: Android may refuse to
     * start it again from the background); any other state (not attached yet, a run that could not start, watches
     * nothing or not `Download`, the filter or nobody owning the watch) is the stopped text.
     */
    private fun publishNotice() {
        // m-2 of lane 2: the text names `Download`; only a required root (`Download`) is ever missing, so a run that
        // watches only a messaging folder while `Download` is missing does not say «Revisando… Descargas».
        fun downloadsWatched(c: WatchCoverage) = c.watched.isNotEmpty() && c.missing.isEmpty()
        // Lane B review m4 (director §52): the filter's suffix names `Download` too, under the same condition.
        filterHostingState.value = runHolder == WatchOwner.FILTER && downloadsWatched(coverageState.value)
        noticeState.value =
            when {
                runHolder == WatchOwner.SERVICE && downloadsWatched(coverageState.value) -> ServiceNotice.WATCHING
                accessNow == null && access.unreadable.value -> ServiceNotice.ACCESS_UNKNOWN
                periodicOn == true -> ServiceNotice.STOPPED_PERIODIC_ON
                else -> ServiceNotice.STOPPED
            }
    }

    /**
     * No watcher runs: [WatchMode.PERIODIC] only while `files-periodic` is known to be enqueued (the last write
     * succeeded), else [WatchMode.UNSCHEDULED] (CRY-025, final review m3: «cada 15 minutos» is never claimed for a
     * check whose enqueue failed; the next evaluation writes it again).
     */
    private fun withoutWatcher(): WatchMode = if (periodicOn == true) WatchMode.PERIODIC else WatchMode.UNSCHEDULED

    /** `files-periodic` on whenever the module is on with access (spec §5.4, the safety net); written on a change. */
    private fun followPeriodic(wanted: Boolean) {
        if (periodicOn == wanted) return
        val done = contained("periodic check") { if (wanted) periodic.enable() else periodic.disable() }
        // Not done: unknown, so the next evaluation writes it again.
        periodicOn = if (done != null) wanted else null
    }

    /** The run of [holder] (null: none). A new holder is a new run, so a new recovery scan (spec §5.4, «traspaso»). */
    private fun host(holder: WatchOwner?) {
        if (holder == runHolder) {
            // The same holder, but not everything watched (audit C-2: nothing at its start, a root lost): again.
            if (!coverageState.value.complete) run?.let { contained("watch refresh") { it.refresh() } }
            return
        }
        // R-111 (director decisions-7 §33.3): the old run's observers are stopped before the new run creates any. The
        // platform shares one inotify descriptor per process; in the other order every folder would go deaf at once.
        stopRun()
        val next = holder?.let { contained("watch start") { newRun() } }
        val covered = next?.let { contained("watch start") { it.start() } }
        if (next == null || covered == null) {
            next?.let { contained("watch stop") { it.stop() } } // started badly: nothing of it stays
            return
        }
        run = next
        runHolder = holder
        coverageState.value = covered
        following = scope.launch { follow(next) }
    }

    /** The run's coverage after its start (audit C-1): every change is shown, and decides «Tiempo real». */
    private suspend fun follow(followed: WatchRun) {
        followed.changes.collect { covered ->
            if (run !== followed) return@collect
            coverageState.value = covered
            lastOwner?.let { publishMode(it) }
        }
    }

    /** Watches again what the run can (a root back, a folder missed): the app opens, or the 15-minute check runs. */
    fun refresh() = post { run?.let { contained("watch refresh") { it.refresh() } } }

    private fun stopRun() {
        following?.cancel()
        following = null
        run?.let { contained("watch stop") { it.stop() } }
        run = null
        runHolder = null
        coverageState.value = NO_COVERAGE
        if (modeState.value == WatchMode.REALTIME || modeState.value == WatchMode.PARTIAL) {
            modeState.value = withoutWatcher()
        }
        publishNotice()
    }

    private fun requestService() {
        serviceRequested = true
        val started = contained("watch service start") { startService.start() }
        if (started == null) {
            refused = START_REFUSED
            serviceRequested = false
        }
    }

    private fun post(block: suspend () -> Unit) {
        scope.launch { contained("event") { block() } }
    }

    @Suppress("TooGenericExceptionCaught") // A collaborator that fails never stops the coordinator.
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
        /** How long a VPN service asked to stop may take to end before the watch leaves it (spec §6 M10). */
        const val STUCK_AFTER_MS = 10_000L

        /** [stoppedReason] when Android refused to start `FileWatchService` (its foreground start). */
        const val START_REFUSED = "foreground start refused"

        private val NO_COVERAGE = WatchCoverage(emptyList(), emptyList())
    }
}
