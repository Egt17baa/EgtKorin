// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsStore
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.lists.usableKept
import io.github.egt17baa.egtkorin.lists.withKept
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.takeWhile
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/** What [FilterRunner] needs from the VPN service ([EgtKorinVpnService]). */
@Suppress("TooManyFunctions") // one small callback per thing the runner needs from the service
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

    /** "Block connections without VPN" is on. */
    fun isLockdown(): Boolean

    fun scheduleResume(atMs: Long)

    fun cancelResume()

    /** A timed pause ran out while the filter was running: clear it in the settings. */
    fun onPauseExpired()

    fun notifyFallback()

    fun notifyStoppedByError()

    /** The runner gave up and closed the tunnel: stop the service. */
    fun shutdown()

    /**
     * Android reports this app's VPN network (TRANSPORT_VPN): the tunnel now carries the other apps' DNS.
     * Until then the filter is not shown as Active (final review M3).
     */
    fun vpnNetworkReady(): Boolean

    /**
     * A restart found no installed lists: ask for the bundled snapshot to be installed (it reaches the
     * filter through the lists listener, re-review N6). Only posts work.
     */
    fun reinstallLists()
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
    /** Reads the active lists again before a restart; null: no re-read, the inputs' lists are kept. */
    private val currentLists: (() -> ActiveLists?)? = null,
    /** Whether lists the filter used still verify with the app's keys (their generation is unchanged). */
    private val stillTrusted: (ActiveLists) -> Boolean = { false },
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
    private var restartAt = 0L // when a pending restart is due
    private var bridge = 0L // unfiltered pass-through while a restart waits; 0: none
    private var bridgeUpstream: String? = null
    private var claimedAt = 0L
    private var passthroughUpstream: String? = null
    private var waiting: FilterState? = null // Active (or Paused) held back until the VPN network is up
    private var waitingSince = 0L

    /** List files the engine refused (content, a limit): left out (category reported missing) until they change. */
    private val unusable = mutableSetOf<File>()

    /**
     * List files the engine could not check right now (storage, memory, any failure that is not a verdict on the list):
     * left out like [unusable], so the rest filters at once, and checked again with a bounded backoff; one that loads
     * is reloaded in place, without restarting the tunnel (Task 26 fix round 1, C1).
     */
    private val deferred = mutableSetOf<File>()
    private var deferredRetryAt = 0L
    private var deferredBackoffMs = DEFERRED_FIRST_RETRY_MS

    /**
     * The lists the engine has loaded: those of the last configuration it took (start or reload), without the ones
     * left out as unusable; null before any. Not the installed generation: between an install and the reload, the
     * engine still blocks with the previous lists, and a block notice names these (review M-10). Read from any thread.
     * Not cleared by [stopNative] (review of Task 20, M-c): after a stop into pass-through nothing more is blocked, but
     * an event of the session that ended may still wait in the `EventPump`'s queue, and its notice belongs to these
     * very lists.
     */
    @Volatile
    var loadedLists: ActiveLists? = null
        private set

    /** The running filter's handle (not the pass-through's), for the event pump; 0 if none. */
    val filterHandle: Long get() = if (passthrough) 0L else handle

    /** This runner (its service instance) becomes the status's only writer, in [FilterState.Starting]. */
    fun claim() {
        claimedAt = clock()
        status.claim(this, FilterState.Starting)
    }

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
            // the fallback has no engine to reload
            passthrough -> followResolvers(inputs)

            handle == 0L -> if (retryPending) followBridge(inputs) else startFilter()

            else -> reload(inputs)
        }
    }

    /** Called about once a second: restarts a failed thread, retries a failed reload, ends an expired pause. */
    fun tick() {
        if (finished) return
        if (desired == null) return awaitInputs()
        val failed = handle != 0L && guard("status") { native.nativeFilterStatus(handle) } != STATUS_RUNNING
        when {
            failed && passthrough -> {
                restartPassthrough()
            }

            failed -> {
                onFilterFailure()
            }

            retryPending -> {
                if (clock() >= restartAt) restartNow() else checkBridge()
            }

            else -> {
                publishWaiting()
                retryReload()
                retryDeferred()
                endExpiredPause()
                dropStaleKept()
            }
        }
    }

    /** Android reported this app's VPN network: publish the state that waited for it. */
    fun onVpnNetwork() {
        if (!finished) publishWaiting()
    }

    /**
     * Android reported this app's VPN network lost (general audit A-M2): a published Active or Paused is lowered to
     * Starting and held until the network is reported again, within [VPN_CONFIRM_MS] ([publishWaiting]).
     */
    fun onVpnNetworkLost() {
        val filtering = !finished && handle != 0L && !passthrough
        val shown = status.state.value
        val published = shown is FilterState.Active || shown is FilterState.Paused
        if (!filtering || waiting != null || !published) return
        waitingSince = clock()
        waiting = shown
        status.publish(this, FilterState.Starting)
        publishWaiting()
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
        status.publish(this, final, bypass = StrictPrivateDns.NO, operatorStandIn = false)
        status.release(this)
    }

    /**
     * The inputs (the settings, above all) never arrived: after [INPUTS_WAIT_MS] the start ends in a visible
     * error instead of showing Starting for ever (re-review N7).
     */
    private fun awaitInputs() {
        if (clock() - claimedAt >= INPUTS_WAIT_MS) closeWithError(INPUTS_UNAVAILABLE_REASON)
    }

    /** A restart is due: read the lists again (a switch may have been missed), drop the bridge, start. */
    private fun restartNow() {
        retryPending = false
        currentLists?.let { reread -> desired = desired?.copy(lists = listsForRestart(reread)) }
        unusable.clear() // a list that failed to load gets another chance with a fresh start
        clearDeferred()
        stopBridge()
        startFilter()
    }

    /**
     * The lists for a restart (re-review N6): the installed ones; if none are installed (the store was reset
     * or its pointer cannot be read), the ones the filter used, but only while they still verify, else none;
     * and in that case the bundled snapshot is asked for. Lists of a revoked key are never kept.
     */
    private fun listsForRestart(reread: () -> ActiveLists?): ActiveLists? {
        val installed = survive("lists re-read") { reread() }
        if (installed != null) return installed
        host.reinstallLists()
        return desired?.lists?.takeIf { survive("lists check") { stillTrusted(it) } == true }
    }

    /**
     * Starts the filter with every list; if that fails and some lists do not load, starts again without
     * them (final review I3: one bad list costs its category, shown as missing, not the whole filter).
     */
    private fun startFilter() {
        val wanted = desired ?: return
        status.publish(this, FilterState.Starting)
        var inputs = usable(wanted)
        var started = startEngine(inputs)
        if (started == NOT_STARTED && excludeBadLists(inputs)) {
            inputs = usable(wanted)
            started = startEngine(inputs)
        }
        when (started) {
            // closed with an error
            null -> {}

            NOT_STARTED -> {
                onFilterFailure()
            }

            else -> {
                handle = started
                markApplied(inputs, EngineConfig.json(inputs, clock()), afterStart = true)
            }
        }
    }

    /** One native start: the handle, [NOT_STARTED], or null once the runner closed with an error. */
    private fun startEngine(inputs: FilterInputs): Long? {
        val json = EngineConfig.json(inputs, clock())
        val fd = host.openTunFd()
        if (fd == null) {
            closeWithError("vpn unavailable")
            return null
        }
        val started = startOn(fd, "start") { native.nativeFilterStart(fd, json) }
        if (started == null) closeWithError(ENGINE_UNAVAILABLE)
        return started
    }

    private fun reload(wanted: FilterInputs) {
        var inputs = usable(wanted)
        var json = EngineConfig.json(inputs, clock())
        if (json == appliedJson) return markApplied(inputs, json, afterStart = false)
        var reloaded = update(json)
        if (!reloaded && excludeBadLists(inputs)) {
            inputs = usable(wanted)
            json = EngineConfig.json(inputs, clock())
            reloaded = json == appliedJson || update(json)
        }
        // On failure the engine keeps its previous lists and configuration: the filter goes on as before,
        // and the tick tries again later.
        if (reloaded) {
            markApplied(inputs, json, afterStart = false)
        } else {
            reloadRetryAt = clock() + reloadBackoffMs
            reloadBackoffMs = minOf(reloadBackoffMs * 2, RELOAD_MAX_RETRY_MS)
        }
    }

    private fun update(json: String): Boolean = guard("reload") { native.nativeFilterUpdate(handle, json) } != null

    /**
     * [inputs] without the lists in [unusable] or [deferred] (forgetting the ones no longer in the inputs), and without
     * a kept copy past the stale threshold (FP-7 round 2: [usableKept]).
     */
    private fun usable(inputs: FilterInputs): FilterInputs {
        val lists = inputs.lists ?: return inputs.also { forgetLists(emptySet()) }
        val kept = lists.usableKept(clock())
        forgetLists((lists.files + kept).values.toSet())
        return if (unusable.isEmpty() && deferred.isEmpty() && kept.size == lists.kept.size) {
            inputs
        } else {
            val loads = { file: File -> file !in unusable && file !in deferred }
            val usable = lists.copy(files = lists.files.filterValues(loads), kept = kept.filterValues(loads))
            inputs.copy(lists = usable)
        }
    }

    /** Forgets the [unusable] and [deferred] lists that are not in [current]. */
    private fun forgetLists(current: Set<File>) {
        unusable.retainAll(current)
        deferred.retainAll(current)
        if (deferred.isEmpty()) clearDeferred()
    }

    /**
     * FP-7 round 2: once a kept copy the filter loaded is past the stale threshold ([usableKept]),
     * the filter reloads without it at once, in place, not at the next switch. Its kind was missing all along.
     */
    private fun dropStaleKept() {
        val loaded = applied?.lists ?: return
        val wanted = desired ?: return
        val stale = loaded.usableKept(clock()).size != loaded.kept.size
        if (stale && reloadRetryAt == 0L && filterHandle != 0L) reload(wanted)
    }

    /**
     * Asks the engine to load each filter list of [inputs] alone; true if some did not load: refused ones are now
     * [unusable], the ones it could not check right now [deferred] (and checked again later, [retryDeferred]).
     */
    private fun excludeBadLists(inputs: FilterInputs): Boolean {
        val checked = filterLists(inputs).map { (kind, file) -> file to check(kind, file) }
        val bad = checked.filter { it.second == ListCheck.REFUSED }.map { it.first }
        val later = checked.filter { it.second == ListCheck.NOT_NOW }.map { it.first }
        bad.forEach { safeLog("list ${it.name} does not load: filtering without it") }
        later.forEach { safeLog("list ${it.name} cannot be checked now: filtering without it, checked again later") }
        if (later.isNotEmpty() && deferredRetryAt == 0L) deferredRetryAt = clock() + deferredBackoffMs
        val added = unusable.addAll(bad)
        return deferred.addAll(later) || added
    }

    /** The filter category lists of [inputs], as (kind, file). */
    private fun filterLists(inputs: FilterInputs): List<Pair<String, File>> {
        val files = inputs.lists?.withKept(clock()).orEmpty()
        return FilterCategory.entries.mapNotNull { c ->
            val kind = EngineConfig.kindOf(c)
            files[kind]?.let { kind to it }
        }
    }

    private enum class ListCheck { LOADS, REFUSED, NOT_NOW }

    /**
     * [ListCheck.REFUSED] only if the engine refuses the list itself ([KorinErrorKind.judgesInput]: its content or a
     * limit). Any other [KorinException] (storage, memory, a panic, an unknown code) says nothing about the list:
     * [ListCheck.NOT_NOW]. Any other failure of the check says nothing either, and the start goes on as if it loaded
     * (a start that then fails is retried). By the kind, never by the text (docs/formats.md «Errores»).
     */
    @Suppress("TooGenericExceptionCaught")
    private fun check(
        kind: String,
        file: File,
    ): ListCheck =
        try {
            native.nativeValidateListFile(kind, file.absolutePath)
            ListCheck.LOADS
        } catch (e: KorinException) {
            if (e.kind.judgesInput) ListCheck.REFUSED else ListCheck.NOT_NOW
        } catch (e: RuntimeException) {
            safeLog("list check failed", e)
            ListCheck.LOADS
        } catch (e: LinkageError) {
            safeLog("list check failed", e)
            ListCheck.LOADS
        }

    /**
     * Checks the [deferred] lists again when due: one that loads now is reloaded into the running filter, one the
     * engine refuses joins [unusable]; while any is left, the next check waits twice as long, at most a minute.
     */
    private fun retryDeferred() {
        val inputs = desired ?: return
        val due = deferred.isNotEmpty() && clock() >= deferredRetryAt
        if (!due || filterHandle == 0L) return
        var back = false
        for ((kind, file) in filterLists(inputs).filter { it.second in deferred }) {
            when (check(kind, file)) {
                ListCheck.LOADS -> {
                    deferred.remove(file)
                    back = true
                }

                ListCheck.REFUSED -> {
                    deferred.remove(file)
                    unusable.add(file)
                    safeLog("list ${file.name} does not load: filtering without it")
                }

                ListCheck.NOT_NOW -> {}
            }
        }
        if (deferred.isEmpty()) {
            clearDeferred()
        } else {
            deferredBackoffMs = minOf(deferredBackoffMs * 2, RELOAD_MAX_RETRY_MS)
            deferredRetryAt = clock() + deferredBackoffMs
        }
        if (back) reload(inputs)
    }

    private fun clearDeferred() {
        deferred.clear()
        deferredRetryAt = 0L
        deferredBackoffMs = DEFERRED_FIRST_RETRY_MS
    }

    private fun retryReload() {
        val due = reloadRetryAt != 0L && clock() >= reloadRetryAt
        val inputs = desired
        if (due && inputs != null && filterHandle != 0L) reload(inputs)
    }

    private fun markApplied(
        inputs: FilterInputs,
        json: String,
        afterStart: Boolean,
    ) {
        applied = inputs
        appliedJson = json
        loadedLists = inputs.lists
        status.publishLoadedLists(this, inputs.lists?.generatedAtUnix) // before the state that rests on them
        reloadRetryAt = 0L
        reloadBackoffMs = RELOAD_FIRST_RETRY_MS
        val until = inputs.settings.pausedUntilMs
        val paused = inputs.isPaused(clock())
        val state =
            if (paused) {
                FilterState.Paused(until)
            } else {
                FilterState.Active(EngineConfig.missing(inputs), EngineConfig.noList(inputs))
            }
        publishWhenRouted(state, afterStart)
        val wantAlarm = if (paused && until != Settings.PAUSED_UNTIL_REENABLED) until else 0L
        if (wantAlarm != resumeAt) {
            resumeAt = wantAlarm
            if (wantAlarm == 0L) host.cancelResume() else host.scheduleResume(wantAlarm)
        }
    }

    /**
     * Publishes [state]. On the first publication after a start or a restart ([afterStart]) it waits until Android
     * routes the other apps' DNS into the tunnel ([FilterHost.vpnNetworkReady]), checked again at each tick for at most
     * [VPN_CONFIRM_MS] ([publishWaiting]): "protected" is never shown before it is true (M3, general audit A-M1). A
     * reload while that wait is pending replaces the state it will publish; a reload with no wait pending publishes at
     * once, whatever [FilterHost.vpnNetworkReady] says: the route was already there, and Android need not report it
     * again (N4).
     */
    private fun publishWhenRouted(
        state: FilterState,
        afterStart: Boolean,
    ) {
        val wait = waiting != null || (afterStart && !host.vpnNetworkReady())
        if (!wait) return run { status.publish(this, state) }
        if (waiting == null) {
            waitingSince = clock()
            status.publish(this, FilterState.Starting)
        }
        waiting = state
        publishWaiting()
    }

    /**
     * Publishes the held state once Android reports the VPN network. Without it the state stays Starting, never Active
     * (general audit A-M1: an unconfirmed route is not protection): the tick checks again, and past [VPN_CONFIRM_MS]
     * the start counts as failed, so the restart path shows Retrying, then Fallback or Error.
     */
    private fun publishWaiting() {
        val state = waiting ?: return
        if (host.vpnNetworkReady()) {
            waiting = null
            status.publish(this, state)
        } else if (clock() - waitingSince >= VPN_CONFIRM_MS) {
            safeLog("no VPN network reported within $VPN_CONFIRM_MS ms: the start counts as failed")
            waiting = null
            onFilterFailure()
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
                restartAt = clock() + policy.nextDelayMs()
                startBridge() // Retrying while it answers, Starting if it cannot
            }

            RestartPolicy.Decision.GIVE_UP -> {
                giveUp()
            }
        }
    }

    /**
     * While a restart waits, DNS goes on unfiltered through a pass-through on the tunnel, so the phone is
     * never left without DNS (the state is Retrying: nothing is filtered, and it says so). Best effort.
     */
    private fun startBridge() {
        val upstream = desired?.let(EngineConfig::upstreamJson)
        val fd = if (upstream != null) host.openTunFd() else null
        val started = if (fd != null && upstream != null) startBridgeOn(fd, upstream) else null
        bridge = started?.takeIf { it != NOT_STARTED } ?: 0L
        bridgeUpstream = upstream.takeIf { bridge != 0L }
        // Unfiltered but answering: shown as such, never as a plain start (re-review N5).
        status.publish(this, if (bridge != 0L) FilterState.Retrying else FilterState.Starting)
    }

    private fun startBridgeOn(
        fd: Int,
        upstream: String,
    ): Long? = startOn(fd, "bridge") { native.nativePassthroughStart(fd, upstream) }

    /** A bridge that failed is stopped, not restarted: the restart itself is due soon. Nothing answers then. */
    private fun checkBridge() {
        val b = bridge
        if (b != 0L && guard("bridge status") { native.nativeFilterStatus(b) } != STATUS_RUNNING) {
            stopBridge()
            status.publish(this, FilterState.Starting)
        }
    }

    /** While a restart waits, the bridge forwards to the current inputs' resolvers, like the fallback (N3). */
    private fun followBridge(inputs: FilterInputs) {
        if (bridge == 0L || EngineConfig.upstreamJson(inputs) == bridgeUpstream) return
        stopBridge()
        startBridge()
    }

    private fun stopBridge() {
        val b = bridge
        bridge = 0L
        bridgeUpstream = null
        if (b != 0L) guard("bridge stop") { native.nativeFilterStop(b) }
    }

    /** The fallback forwards to the resolvers of the current inputs: «Operador» follows network changes (M4). */
    private fun followResolvers(inputs: FilterInputs) {
        if (EngineConfig.upstreamJson(inputs) == passthroughUpstream) return
        stopNative()
        if (!startPassthrough() && !finished) closeWithError("fallback failed")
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
        passthroughUpstream = upstream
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
        waiting = null
        passthrough = false
        passthroughUpstream = null
        appliedJson = null
        reloadRetryAt = 0L
        if (h != 0L) guard("stop") { native.nativeFilterStop(h) }
        stopBridge()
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
            safeLog("filter $what failed", e)
            NOT_STARTED
        } catch (e: LinkageError) {
            safeLog("filter $what failed", e)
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
            safeLog("filter $what failed", e)
            null
        } catch (e: LinkageError) {
            safeLog("filter $what failed", e)
            null
        }

    companion object {
        private const val STATUS_RUNNING = 0
        private const val NOT_STARTED = 0L
        private const val ENGINE_UNAVAILABLE = ENGINE_UNAVAILABLE_REASON
        private const val RELOAD_FIRST_RETRY_MS = 1_000L
        private const val RELOAD_MAX_RETRY_MS = 60_000L
        private const val DEFERRED_FIRST_RETRY_MS = 2_000L

        /** How long a start waits for Android to report the VPN network before it counts as failed. */
        const val VPN_CONFIRM_MS = 30_000L
        private const val INPUTS_WAIT_MS = 30_000L
    }
}

/**
 * Applies every [inputs] to the runner while the filter is enabled. When the user turns it off it stops the
 * runner (engine stopped, tunnel closed, Off) and returns; the caller then stops the service. The tunnel
 * must be closed here, not in `onDestroy`: Android keeps a `VpnService` bound, so `stopSelf(startId)` never
 * destroys it, for as long as its VPN interface exists. Runs on the service's serial dispatcher.
 */
suspend fun FilterRunner.follow(inputs: Flow<FilterInputs>) {
    inputs.takeWhile { it.settings.filterEnabled }.collect { apply(it) }
    stop()
}

/** The inputs from their sources; equal successive inputs are dropped. */
fun filterInputs(
    settings: Flow<Settings>,
    allowed: Flow<List<UserException>>,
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
 * the filter off: `onRevoke` queues the write of the setting on the app's command queue
 * ([FilterCommands.disableByRevoke]), in order with the system's own writes, and the destroy step never restarts
 * the service after a revoke, unless «VPN siempre activa» started this instance again after that revoke
 * ([systemStarting], spec 5b §6 M10): the system's start is a request like any other, and the last request wins.
 * [restart] asks Android to start the service again and says whether it accepted.
 */
class FilterTeardown(
    private val runner: FilterRunner,
    private val settings: SettingsRepository,
    private val status: FilterStatus,
    private val restart: () -> Boolean,
) {
    private val revoked = AtomicBoolean(false)
    private val systemStartAfterRevoke = AtomicBoolean(false)
    private val startAfterError = AtomicBoolean(false)
    private val enabling = ConcurrentLinkedQueue<Job>()

    /**
     * A start request reached this instance after its first one (`onStartCommand`, main thread). [enable]
     * is the system's own write of the filter setting («VPN siempre activa»), queued when the request
     * arrived, so a later off from the user is written after it and wins (final review I1); [destroyed]
     * waits for it before it reads the setting. A start from the user while the status shows an error is
     * a request to try again: [destroyed] relaunches even after that error (final review I2).
     */
    fun startArrived(
        fromSystem: Boolean,
        enable: Job?,
    ) {
        if (enable != null) enabling.add(enable)
        if (!fromSystem && status.state.value is FilterState.Error) startAfterError.set(true)
    }

    /** Called in `onRevoke` itself, before any step is queued. */
    fun markRevoked() = revoked.set(true)

    /**
     * A start from the system («VPN siempre activa») reached this instance (`onStartCommand`, main thread, like
     * [markRevoked]). If the instance was revoked, the revoke no longer ends the filter: [destroyed] relaunches it as
     * it would after any other late start, once the system's write (queued after the revoke's) has run (M10).
     */
    fun systemStarting() {
        if (revoked.get()) systemStartAfterRevoke.set(true)
    }

    /** `onRevoke`: the filter stops and reports Off; the setting's write is queued by `onRevoke` itself (I2). */
    fun revoke() {
        markRevoked()
        runner.revoke()
    }

    /**
     * `onDestroy`: stops the runner. A start that raced with a stop (the user turned the filter off and
     * on within a moment) can reach this instance after it began shutting down ([ServiceStarts]): restart
     * the service if the filter is still wanted (the settings hold the last request, user's or system's)
     * and no other instance runs it. After an error only if the user asked for a start since; after a
     * revoke only if the system started the service since ([systemStarting]). A relaunch Android refuses is
     * reported as an error (final review M6).
     */
    @Suppress("TooGenericExceptionCaught") // a settings error must not escape the teardown
    suspend fun destroyed() {
        runner.stop()
        if (endedByRevoke()) return
        var write = enabling.poll()
        while (write != null) {
            write.join()
            write = enabling.poll()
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
        val relaunch = wanted && !endedByRevoke() && status.canRelaunch(startAfterError.get())
        if (relaunch && !restart()) status.reportStartFailure()
    }

    private fun endedByRevoke(): Boolean = revoked.get() && !systemStartAfterRevoke.get()
}

/**
 * A VPN service instance that was asked to stop has not ended within the file watch's wait (spec Plan 5b §6 M10, the
 * watch coordinator's `onFilterStuck`): its teardown, which relaunches a start that raced with the stop, has not run.
 * The status then says what is real: if the user (or «VPN siempre activa») still wants the filter on, nothing filters,
 * so the start failure is reported ([FilterStatus.reportStartFailure]: only while no instance owns the status; a tap on
 * the switch tries again). A filter that is not wanted stays Off. Settings that cannot be read change nothing. True if
 * the failure was reported.
 */
@Suppress("TooGenericExceptionCaught") // Unreadable settings: nothing reported.
suspend fun reportStuckFilter(
    settings: SettingsRepository,
    status: FilterStatus,
): Boolean {
    val wanted =
        try {
            settings.settings.first().filterEnabled
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("settings unreadable after a stuck stop", e)
            false
        }
    return wanted && status.reportStartFailure()
}

/**
 * The active lists of [store], kept current by a listener given to [register] (null: none installed, or
 * all dropped). The listener is registered before the first read, so a switch committed meanwhile is never
 * missed; the read only fills the value if no switch was reported yet (a reported one is at least as new).
 * [active]: how they are read; the service reads only the ones that the keys of now vouch for.
 */
fun watchLists(
    store: ListsStore,
    active: () -> ActiveLists? = store::active,
    register: (OnListsChanged) -> Unit,
): StateFlow<ActiveLists?> {
    val lists = MutableStateFlow<ActiveLists?>(null)
    val reported = AtomicBoolean(false)
    register {
        reported.set(true) // before the value: a read racing with a report never overwrites it
        lists.value = it
    }
    val current = survive("active lists") { active() } // unreadable: the next switch fills it
    if (!reported.get()) lists.compareAndSet(null, current)
    return lists
}
