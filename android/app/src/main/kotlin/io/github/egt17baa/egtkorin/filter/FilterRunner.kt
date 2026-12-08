// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsStore
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.takeWhile
import java.util.concurrent.atomic.AtomicBoolean

/** What [FilterRunner] needs from the VPN service ([EgtKorinVpnService]). */
interface FilterHost {
    /**
     * Opens the tunnel if it is not open yet and returns a detached duplicate of its descriptor
     * (`pfd.dup().detachFd()`): ownership passes to the caller, the service keeps its own. Null if the
     * tunnel cannot be opened (VPN permission missing or revoked).
     */
    fun openTunFd(): Int?

    /** Closes the service's tunnel descriptor. Idempotent. */
    fun closeTunnel()

    /** Closes a descriptor from [openTunFd] that never reached the native side. */
    fun closeFd(fd: Int)

    /** "Block connections without VPN" is on (always false before Android 10). */
    fun isLockdown(): Boolean

    fun scheduleResume(atMs: Long)

    fun cancelResume()

    /** A timed pause ran out while the filter was running: clear it in the settings. */
    fun onPauseExpired()

    fun notifyFallback()

    fun notifyStoppedByError()

    /** The runner gave up and closed the tunnel: stop the service. */
    fun shutdown()
}

/**
 * Drives the native filter for one VPN service (spec Plan 4 §6.3, §6.4). Not thread-safe: the service
 * calls it from one serial dispatcher. Every native failure is contained here: a reload that fails keeps
 * the running filter (and is retried with backoff), a failed thread is restarted by [RestartPolicy], and
 * after that the runner falls back to the pass-through (lockdown) or closes the tunnel, never leaving it
 * open with nobody reading. It writes [status] only while it owns it ([claim]).
 */
@Suppress("TooManyFunctions") // One small step per state transition keeps each of them reviewable.
class FilterRunner(
    private val native: KorinNativeApi,
    private val host: FilterHost,
    private val status: FilterStatus,
    private val clock: () -> Long,
) {
    private val policy = RestartPolicy(clock)
    private val fallbackPolicy = RestartPolicy(clock)

    private var desired: FilterInputs? = null
    private var applied: FilterInputs? = null
    private var appliedJson: String? = null
    private var handle = 0L
    private var passthrough = false
    private var retryPending = false
    private var finished = false
    private var resumeAt = 0L
    private var expiredPause = 0L
    private var reloadRetryAt = 0L // 0: no failed reload waiting
    private var reloadBackoffMs = RELOAD_FIRST_RETRY_MS

    /** The running filter's handle (not the pass-through's), for the event pump; 0 if none. */
    val filterHandle: Long get() = if (passthrough) 0L else handle

    /** This runner (its service instance) becomes the status's only writer, in [FilterState.Starting]. */
    fun claim() = status.claim(this, FilterState.Starting)

    /**
     * Loads the native library if needed (the filter must not depend on another component having loaded
     * it). False if it cannot be loaded: the runner has then closed the tunnel and reported
     * `Error("engine unavailable")`, without restarts or a pass-through, which need the library too.
     */
    fun ensureEngine(): Boolean {
        val available = guard("engine check") { native.isEngineAvailable() } == true
        if (!available) closeWithError(ENGINE_UNAVAILABLE)
        return available
    }

    /** The service could not set the filter up: close everything and report [reason]. */
    fun fail(reason: String) {
        if (!finished) closeWithError(reason)
    }

    /** Starts the filter with [inputs] the first time, reloads it afterwards. */
    fun apply(inputs: FilterInputs) {
        if (finished) return
        desired = inputs
        status.publish(
            this,
            bypass = inputs.network.privateDnsStrict,
            operatorStandIn = inputs.usesOperatorStandIn,
        )
        when {
            passthrough -> Unit // the fallback has no engine to reload
            handle == 0L -> if (!retryPending) startFilter()
            else -> reload(inputs)
        }
    }

    /** Called about once a second: restarts a failed thread, retries a failed reload, ends an expired pause. */
    fun tick() {
        if (finished) return
        val failed = handle != 0L && guard("status") { native.nativeFilterStatus(handle) } != STATUS_RUNNING
        when {
            failed && passthrough -> restartPassthrough()
            failed -> onFilterFailure()
            retryPending -> {
                retryPending = false
                startFilter()
            }
            else -> {
                retryReload()
                endExpiredPause()
            }
        }
    }

    /** Stops everything and closes the tunnel. Idempotent. */
    fun stop() = finish(if (status.state.value is FilterState.Error) null else FilterState.Off)

    /** Another VPN took over (or the user revoked it): stop and report Off. */
    fun revoke() = finish(FilterState.Off)

    private fun finish(final: FilterState?) {
        finished = true
        stopNative()
        host.closeTunnel()
        host.cancelResume()
        status.publish(this, final, bypass = false, operatorStandIn = false)
        status.release(this)
    }

    private fun startFilter() {
        val inputs = desired ?: return
        status.publish(this, FilterState.Starting)
        val json = EngineConfig.json(inputs, clock())
        val fd = host.openTunFd() ?: return closeWithError("vpn unavailable")
        when (val started = startOn(fd, "start") { native.nativeFilterStart(fd, json) }) {
            null -> closeWithError(ENGINE_UNAVAILABLE)
            NOT_STARTED -> onFilterFailure()
            else -> {
                handle = started
                markApplied(inputs, json)
            }
        }
    }

    private fun reload(inputs: FilterInputs) {
        val json = EngineConfig.json(inputs, clock())
        if (json == appliedJson) return markApplied(inputs, json)
        // On failure the engine keeps its previous lists and configuration: the filter goes on as before,
        // and the tick tries again later.
        if (guard("reload") { native.nativeFilterUpdate(handle, json) } != null) {
            markApplied(inputs, json)
        } else {
            reloadRetryAt = clock() + reloadBackoffMs
            reloadBackoffMs = minOf(reloadBackoffMs * 2, RELOAD_MAX_RETRY_MS)
        }
    }

    private fun retryReload() {
        val due = reloadRetryAt != 0L && clock() >= reloadRetryAt
        val inputs = desired
        if (due && inputs != null && filterHandle != 0L) reload(inputs)
    }

    private fun markApplied(
        inputs: FilterInputs,
        json: String,
    ) {
        applied = inputs
        appliedJson = json
        reloadRetryAt = 0L
        reloadBackoffMs = RELOAD_FIRST_RETRY_MS
        val until = inputs.settings.pausedUntilMs
        val paused = inputs.isPaused(clock())
        val state = if (paused) FilterState.Paused(until) else FilterState.Active(EngineConfig.missing(inputs))
        status.publish(this, state)
        val wantAlarm = if (paused && until != Settings.PAUSED_UNTIL_REENABLED) until else 0L
        if (wantAlarm != resumeAt) {
            resumeAt = wantAlarm
            if (wantAlarm == 0L) host.cancelResume() else host.scheduleResume(wantAlarm)
        }
    }

    private fun endExpiredPause() {
        val inputs = applied ?: return
        val until = inputs.settings.pausedUntilMs
        if (until == 0L || until == Settings.PAUSED_UNTIL_REENABLED || until > clock()) return
        if (expiredPause != until) {
            expiredPause = until // tell the settings once per pause
            host.onPauseExpired()
        }
        // Resume at once; the settings update that follows yields the same configuration and is skipped.
        // While a failed reload waits for its retry, retryReload() resumes it with its backoff.
        if (reloadRetryAt == 0L) desired?.let { reload(it) }
    }

    private fun onFilterFailure() {
        stopNative()
        when (policy.onFailure()) {
            RestartPolicy.Decision.RESTART -> {
                retryPending = true
                status.publish(this, FilterState.Starting) // nothing filters until the restart
            }
            RestartPolicy.Decision.GIVE_UP -> giveUp()
        }
    }

    private fun giveUp() {
        retryPending = false
        if (host.isLockdown() && startPassthrough()) {
            host.notifyFallback()
        } else if (!finished) {
            closeWithError("filter failed")
        }
    }

    private fun restartPassthrough() {
        stopNative()
        val again = fallbackPolicy.onFailure() == RestartPolicy.Decision.RESTART && startPassthrough()
        if (!again && !finished) closeWithError("fallback failed")
    }

    private fun startPassthrough(): Boolean {
        val upstream = desired?.let(EngineConfig::upstreamJson)
        val fd = if (upstream != null) host.openTunFd() else null
        val started =
            if (fd != null && upstream != null) {
                startOn(fd, "pass-through") { native.nativePassthroughStart(fd, upstream) }
            } else {
                NOT_STARTED
            }
        if (started == null) closeWithError(ENGINE_UNAVAILABLE)
        if (started == null || started == NOT_STARTED) return false
        handle = started
        passthrough = true
        status.publish(this, FilterState.Fallback)
        host.cancelResume()
        resumeAt = 0L
        return true
    }

    private fun closeWithError(reason: String) {
        finish(FilterState.Error(reason))
        host.notifyStoppedByError()
        host.shutdown()
    }

    private fun stopNative() {
        val h = handle
        handle = 0L
        passthrough = false
        appliedJson = null
        reloadRetryAt = 0L
        if (h != 0L) guard("stop") { native.nativeFilterStop(h) }
    }

    /**
     * A native start on [fd]: the new handle, [NOT_STARTED] if the start failed, or null if the library
     * or one of its symbols is missing ([LinkageError]). The native side owns [fd] as soon as it runs, even
     * when it throws; a [LinkageError] means it never ran, so the descriptor is closed here and no copy
     * of the tunnel is left open with nobody reading it.
     */
    @Suppress("TooGenericExceptionCaught")
    private inline fun startOn(
        fd: Int,
        what: String,
        call: () -> Long,
    ): Long? =
        try {
            call().coerceAtLeast(NOT_STARTED)
        } catch (e: RuntimeException) {
            safeLog("filter $what failed: ${e.message}")
            NOT_STARTED
        } catch (e: LinkageError) {
            safeLog("filter $what failed: ${e.message}")
            host.closeFd(fd)
            null
        }

    /** Runs a native call; any runtime exception is logged and yields null. */
    @Suppress("TooGenericExceptionCaught")
    private inline fun <T> guard(
        what: String,
        call: () -> T,
    ): T? =
        try {
            call()
        } catch (e: RuntimeException) {
            safeLog("filter $what failed: ${e.message}")
            null
        } catch (e: LinkageError) {
            safeLog("filter $what failed: ${e.message}")
            null
        }

    private companion object {
        const val STATUS_RUNNING = 0
        const val NOT_STARTED = 0L
        const val ENGINE_UNAVAILABLE = ENGINE_UNAVAILABLE_REASON
        const val RELOAD_FIRST_RETRY_MS = 1_000L
        const val RELOAD_MAX_RETRY_MS = 60_000L
    }
}

/**
 * Applies every [inputs] to the runner while the filter is enabled. When the user turns it off it stops the
 * runner (engine stopped, tunnel closed, Off) and returns; the caller then stops the service. The tunnel
 * must be closed here, not in `onDestroy`: Android keeps a `VpnService` bound, so `stopSelf()` never
 * destroys it, for as long as its VPN interface exists. Runs on the service's serial dispatcher.
 */
suspend fun FilterRunner.follow(inputs: Flow<FilterInputs>) {
    inputs.takeWhile { it.settings.filterEnabled }.collect { apply(it) }
    stop()
}

/** The inputs from their sources; equal successive inputs are dropped. */
fun filterInputs(
    settings: Flow<Settings>,
    allowed: Flow<List<String>>,
    lists: Flow<ActiveLists?>,
    network: Flow<DefaultNetwork>,
    neverBlock: List<String>,
): Flow<FilterInputs> =
    combine(settings, allowed, lists, network) { s, a, l, n ->
        FilterInputs(s, a, l, n, neverBlock)
    }.distinctUntilChanged()

/**
 * The end of one VPN service instance: [EgtKorinVpnService.onRevoke] and `onDestroy` each queue one step
 * on the service's serial dispatcher. A revoke (another VPN took over, the user disconnected it) leaves
 * the filter off: its settings write can suspend and let the destroy step run first, so the destroy step
 * must never restart the service after a revoke.
 */
class FilterTeardown(
    private val runner: FilterRunner,
    private val settings: SettingsRepository,
    private val status: FilterStatus,
    private val restart: () -> Unit,
) {
    private val revoked = AtomicBoolean(false)
    private val systemStart = AtomicBoolean(false)

    /**
     * «VPN siempre activa» started the service while this instance was shutting down
     * ([ServiceStarts.Start.STOP_AFTER_TEARDOWN]): [destroyed] turns the filter setting on before it
     * decides, so the relaunch follows the system's request.
     */
    fun systemStartedWhileShuttingDown() = systemStart.set(true)

    /** Called in `onRevoke` itself, before any step is queued. */
    fun markRevoked() = revoked.set(true)

    /** `onRevoke`: the filter stops, reports Off and stays off ([Settings.filterEnabled] false). */
    suspend fun revoke() {
        markRevoked()
        runner.revoke()
        settings.update { it.copy(filterEnabled = false) }
    }

    /**
     * `onDestroy`: stops the runner. A start that raced with a stop (the user turned the filter off and
     * on within a moment) can reach this instance after it began shutting down ([ServiceStarts]): restart
     * the service if the filter is still wanted (the settings hold the user's last request) and no other
     * instance runs it. Not after an error (the user turns it on again) and never after a revoke.
     */
    @Suppress("TooGenericExceptionCaught") // a settings error must not escape the teardown
    suspend fun destroyed() {
        runner.stop()
        if (revoked.get()) return
        if (systemStart.getAndSet(false)) {
            try {
                settings.update { it.copy(filterEnabled = true) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("cannot enable the filter at teardown", e)
            }
        }
        val wanted =
            try {
                settings.settings.first().filterEnabled
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("settings unreadable at teardown", e)
                false
            }
        if (wanted && !revoked.get() && status.isIdle()) restart()
    }
}

/**
 * The active lists of [store], kept current by a listener given to [register] (null: none installed, or
 * all dropped). The listener is registered before the first read, so a switch committed meanwhile is never
 * missed; the read only fills the value if no switch was reported yet (a reported one is at least as new).
 */
fun watchLists(
    store: ListsStore,
    register: (OnListsChanged) -> Unit,
): StateFlow<ActiveLists?> {
    val lists = MutableStateFlow<ActiveLists?>(null)
    val reported = AtomicBoolean(false)
    register {
        reported.set(true) // before the value: a read racing with a report never overwrites it
        lists.value = it
    }
    val current = survive("active lists") { store.active() } // unreadable: the next switch fills it
    if (!reported.get()) lists.compareAndSet(null, current)
    return lists
}
