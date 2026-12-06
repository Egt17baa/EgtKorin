// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.takeWhile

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
 * the running filter, a failed thread is restarted by [RestartPolicy], and after that the runner falls
 * back to the pass-through (lockdown) or closes the tunnel, never leaving it open with nobody reading.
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

    /** The running filter's handle (not the pass-through's), for the event pump; 0 if none. */
    val filterHandle: Long get() = if (passthrough) 0L else handle

    /** Starts the filter with [inputs] the first time, reloads it afterwards. */
    fun apply(inputs: FilterInputs) {
        if (finished) return
        desired = inputs
        status.privateDnsBypass.value = inputs.network.privateDnsStrict
        when {
            passthrough -> Unit // the fallback has no engine to reload
            handle == 0L -> if (!retryPending) startFilter()
            else -> reload(inputs)
        }
    }

    /** Called about once a second: restarts a failed thread, ends an expired pause. */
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
            else -> endExpiredPause()
        }
    }

    /** Stops everything and closes the tunnel. Idempotent. */
    fun stop() {
        finished = true
        stopNative()
        host.closeTunnel()
        host.cancelResume()
        status.privateDnsBypass.value = false
        if (status.state.value !is FilterState.Error) status.state.value = FilterState.Off
    }

    /** Another VPN took over (or the user revoked it): stop and report Off. */
    fun revoke() {
        stop()
        status.state.value = FilterState.Off
    }

    private fun startFilter() {
        val inputs = desired ?: return
        status.state.value = FilterState.Starting
        val json = EngineConfig.json(inputs, clock())
        val fd = host.openTunFd() ?: return closeWithError("vpn unavailable")
        val started = startOn(fd, "start") { native.nativeFilterStart(fd, json) }
        if (started != null && started > 0) {
            handle = started
            markApplied(inputs, json)
        } else {
            onFilterFailure()
        }
    }

    private fun reload(inputs: FilterInputs) {
        val json = EngineConfig.json(inputs, clock())
        if (json == appliedJson) return markApplied(inputs, json)
        // On failure the engine keeps its previous lists and configuration: the filter goes on as before.
        if (guard("reload") { native.nativeFilterUpdate(handle, json) } != null) markApplied(inputs, json)
    }

    private fun markApplied(
        inputs: FilterInputs,
        json: String,
    ) {
        applied = inputs
        appliedJson = json
        val until = inputs.settings.pausedUntilMs
        val paused = inputs.isPaused(clock())
        status.state.value = if (paused) FilterState.Paused(until) else FilterState.Active(EngineConfig.missing(inputs))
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
        desired?.let { reload(it) }
    }

    private fun onFilterFailure() {
        stopNative()
        when (policy.onFailure()) {
            RestartPolicy.Decision.RESTART -> retryPending = true
            RestartPolicy.Decision.GIVE_UP -> giveUp()
        }
    }

    private fun giveUp() {
        retryPending = false
        if (host.isLockdown() && startPassthrough()) {
            host.notifyFallback()
        } else {
            closeWithError("filter failed")
        }
    }

    private fun restartPassthrough() {
        stopNative()
        val again = fallbackPolicy.onFailure() == RestartPolicy.Decision.RESTART && startPassthrough()
        if (!again) closeWithError("fallback failed")
    }

    private fun startPassthrough(): Boolean {
        val upstream = desired?.let(EngineConfig::upstreamJson)
        val fd = if (upstream != null) host.openTunFd() else null
        val started =
            if (fd != null && upstream != null) {
                startOn(fd, "pass-through") { native.nativePassthroughStart(fd, upstream) }
            } else {
                null
            }
        if (started == null || started <= 0) return false
        handle = started
        passthrough = true
        status.state.value = FilterState.Fallback
        host.cancelResume()
        resumeAt = 0L
        return true
    }

    private fun closeWithError(reason: String) {
        stop()
        status.state.value = FilterState.Error(reason)
        host.notifyStoppedByError()
        host.shutdown()
    }

    private fun stopNative() {
        val h = handle
        handle = 0L
        passthrough = false
        appliedJson = null
        if (h != 0L) guard("stop") { native.nativeFilterStop(h) }
    }

    /**
     * A native start on [fd]. The native side owns [fd] as soon as it runs, even when it throws; only a
     * [LinkageError] (library or symbol missing) means it never ran, and then the descriptor is closed
     * here so that no copy of the tunnel is left open with nobody reading it.
     */
    @Suppress("TooGenericExceptionCaught")
    private inline fun startOn(
        fd: Int,
        what: String,
        call: () -> Long,
    ): Long? =
        try {
            call()
        } catch (e: RuntimeException) {
            safeLog("filter $what failed: ${e.message}")
            null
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
    }
}

/**
 * Applies every [inputs] to the runner while the filter is enabled; returns when the user turns it off
 * (the caller then stops the service). Runs on the service's serial dispatcher.
 */
suspend fun FilterRunner.follow(inputs: Flow<FilterInputs>) {
    inputs.takeWhile { it.settings.filterEnabled }.collect { apply(it) }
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

/** `onRevoke`: another VPN took over or the user disconnected it. The filter stops and stays off. */
suspend fun revokeFilter(
    runner: FilterRunner,
    settings: SettingsRepository,
) {
    runner.revoke()
    settings.update { it.copy(filterEnabled = false) }
}
