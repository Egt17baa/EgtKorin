// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow

/** The [FilterState.Error.reason] when the native engine cannot be loaded (nothing can filter on this device). */
const val ENGINE_UNAVAILABLE_REASON = "engine unavailable"

/** The [FilterState.Error.reason] when Android refused to start the VPN service. */
const val START_REFUSED_REASON = "service not started"

/**
 * The [FilterState.Error.reason] when the filter's inputs (the settings, above all) never arrived after a
 * start (re-review N7): the service gives up instead of showing Starting for ever.
 */
const val INPUTS_UNAVAILABLE_REASON = "settings unreadable"

/** What the DNS filter is doing right now (spec Plan 4 §6.3, §6.4). */
sealed interface FilterState {
    data object Off : FilterState

    data object Starting : FilterState

    /**
     * Filtering. [missing]: categories that are switched off, have no list installed yet, whose named list did not
     * load, or whose kind the channel withheld (a fault). [noList] (FP-7, Q4 «Decirlo y seguir»): categories outside
     * what the installed generation checks, because its signed manifest does not name them and the channel did not
     * withhold them; only [FilterCategory.MALWARE] ([EngineConfig.noList]). A category in [noList] is never in
     * [missing] unless the user switched it off; it never blocks «Protección activa», and the screen always says it
     * has no list.
     */
    data class Active(
        val missing: Set<FilterCategory>,
        val noList: Set<FilterCategory> = emptySet(),
    ) : FilterState

    /** Pass-through inside the tunnel until [untilMs] (`Settings.PAUSED_UNTIL_REENABLED`: until resumed). */
    data class Paused(
        val untilMs: Long,
    ) : FilterState

    /**
     * The filter failed and waits for its restart; meanwhile DNS goes on, unfiltered, through a pass-through
     * (policy of 2026-12-08: fail open, bounded, with a notice; re-review N5). Never "protected".
     */
    data object Retrying : FilterState

    /** The filter failed repeatedly under "Block connections without VPN": unfiltered pass-through. */
    data object Fallback : FilterState

    /** The filter stopped because of an error and the tunnel is closed. */
    data class Error(
        val reason: String,
    ) : FilterState
}

/**
 * The process's filter status, written by the VPN service and read by the UI ([FilterController]).
 * Several service instances can overlap for a moment (a quick off and on, a stop followed by a start):
 * only the instance that [claim]ed the status last may write it, so a late teardown of an old instance
 * never reports Off while the new one filters.
 */
class FilterStatus {
    val state = MutableStateFlow<FilterState>(FilterState.Off)

    /**
     * Whether strict private DNS is on (Android sends DNS over TLS to that server and the filter sees nothing), or
     * could not be read.
     */
    val privateDnsBypass = MutableStateFlow(StrictPrivateDns.NO)

    /**
     * «Operador» is chosen but the network offers no usable DNS server (none, or only link-local ones), so the
     * filter forwards to the Quad9 stand-in. Read-only information for the UI; it changes nothing in the filter.
     */
    val operatorFallback = MutableStateFlow(false)

    /**
     * The date (seconds) of the oldest list the engine has loaded, set before the state that rests on them; null: none.
     * After a reload that failed these are older than the installed ones.
     */
    val listsLoadedAtUnix = MutableStateFlow<Long?>(null)

    private val lock = Any()
    private var owner: Any? = null

    /** [token] (one per service instance) becomes the only writer, starting from [initial]. */
    fun claim(
        token: Any,
        initial: FilterState,
    ) = synchronized(lock) {
        owner = token
        state.value = initial
    }

    /** Writes the non-null values if [token] still owns the status; false (nothing written) if not. */
    fun publish(
        token: Any,
        newState: FilterState? = null,
        bypass: StrictPrivateDns? = null,
        operatorStandIn: Boolean? = null,
    ): Boolean =
        synchronized(lock) {
            if (owner !== token) return false
            if (newState != null) state.value = newState
            if (bypass != null) privateDnsBypass.value = bypass
            if (operatorStandIn != null) operatorFallback.value = operatorStandIn
            true
        }

    /** The date of the lists the engine has loaded ([listsLoadedAtUnix]), if [token] still owns the status. */
    fun publishLoadedLists(
        token: Any,
        atUnix: Long?,
    ) = synchronized(lock) {
        if (owner === token) listsLoadedAtUnix.value = atUnix
    }

    /** [token] stops writing; a newer owner keeps the status. */
    fun release(token: Any) =
        synchronized(lock) {
            if (owner === token) owner = null
        }

    /** No instance owns the status and it reads Off: nothing runs and nothing failed. */
    fun isIdle(): Boolean = synchronized(lock) { owner == null && state.value == FilterState.Off }

    /** Nothing runs, and nothing failed but a start that Android refused: [FilterResume] may start the filter. */
    fun canResume(): Boolean =
        synchronized(lock) {
            owner == null && state.value.let { it == FilterState.Off || it == FilterState.Error(START_REFUSED_REASON) }
        }

    /**
     * The teardown may start a new instance: none owns the status, and it reads Off, or Error when the user
     * asked for a start after that error ([afterError]; final review I2).
     */
    fun canRelaunch(afterError: Boolean): Boolean =
        synchronized(lock) {
            val state = state.value
            owner == null && (state == FilterState.Off || (afterError && state is FilterState.Error))
        }

    /**
     * Android refused to start the service: report it, unless an instance owns the status (it knows better).
     * False if nothing was written (final review M6).
     */
    fun reportStartFailure(): Boolean =
        synchronized(lock) {
            if (owner != null) return false
            state.value = FilterState.Error(START_REFUSED_REASON)
            true
        }

    /** The user turned the filter off after an error that no running instance reports: show Off. */
    fun clearError() =
        synchronized(lock) {
            if (owner == null && state.value is FilterState.Error) state.value = FilterState.Off
        }
}

/**
 * Runs one step of a long-lived loop: whatever it throws, an [Error] too (out of memory, stack
 * overflow), is logged and yields null, so the loop that restarts a failed filter never dies.
 * Cancellation still propagates.
 */
@Suppress("TooGenericExceptionCaught")
internal inline fun <T> survive(
    what: String,
    block: () -> T,
): T? =
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        safeLog("$what failed", e)
        null
    }
