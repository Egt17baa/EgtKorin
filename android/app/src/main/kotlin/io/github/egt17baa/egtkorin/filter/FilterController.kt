// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.data.AllowedDomainDao
import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The filter's commands: they only change the settings and the exceptions. The running VPN service
 * follows both and reloads the engine in place ([FilterRunner.follow]), so every change applies without
 * cutting the tunnel. [clock] is in milliseconds.
 */
class FilterCommands(
    private val settings: SettingsRepository,
    private val allowed: AllowedDomainDao,
    private val clock: () -> Long,
) {
    suspend fun enable() = settings.update { it.copy(filterEnabled = true, pausedUntilMs = 0) }

    suspend fun disable() = settings.update { it.copy(filterEnabled = false, pausedUntilMs = 0) }

    suspend fun pause(untilMs: Long) = settings.update { it.copy(pausedUntilMs = untilMs.coerceAtLeast(0)) }

    /** Pauses for [durationMs] from now; a negative duration pauses until the user resumes. */
    suspend fun pauseFor(durationMs: Long) {
        pause(if (durationMs < 0) Settings.PAUSED_UNTIL_REENABLED else clock() + durationMs)
    }

    suspend fun resume() = settings.update { it.copy(pausedUntilMs = 0) }

    /** Ends a timed pause that has run out (the resume alarm); a newer or open-ended pause stays. */
    suspend fun resumeIfDue() =
        settings.update {
            val until = it.pausedUntilMs
            if (until != Settings.PAUSED_UNTIL_REENABLED && until <= clock()) it.copy(pausedUntilMs = 0) else it
        }

    suspend fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    ) = settings.update { it.copy(categories = if (enabled) it.categories + c else it.categories - c) }

    /** Adds [domain] to the exceptions; false (nothing stored) if it is not a valid domain. */
    suspend fun allow(domain: String): Boolean {
        val normalized = DomainNames.normalize(domain) ?: return false
        allowed.add(AllowedDomainEntity(normalized, clock()))
        return true
    }
}

/**
 * The UI's handle on the DNS filter (spec Plan 4 §6.3–§6.5). One per process, from [AppGraph.filter].
 * Commands return at once and run in the background; [state] and [privateDnsBypass] come from the VPN
 * service.
 */
class FilterController(
    context: Context,
    private val graph: AppGraph,
) {
    private val app = context.applicationContext
    private val failures = CoroutineExceptionHandler { _, e -> safeLog("filter command failed", e) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + failures)

    internal val commands: FilterCommands by lazy {
        FilterCommands(graph.settings, graph.db.allowedDomains(), System::currentTimeMillis)
    }

    val state: StateFlow<FilterState> = graph.filterStatus.state.asStateFlow()
    val privateDnsBypass: StateFlow<Boolean> = graph.filterStatus.privateDnsBypass.asStateFlow()

    /** The system's VPN consent screen to show first, or null if the app may already open the tunnel. */
    fun prepareIntent(): Intent? = VpnService.prepare(app)

    /** Turns the filter on (and clears any pause), then starts the VPN service. */
    fun start() {
        launch { commands ->
            commands.enable()
            val started = EgtKorinVpnService.start(app)
            if (!started) graph.filterStatus.state.value = FilterState.Error("service not started")
        }
    }

    /** Turns the filter off; the running service sees it and closes the tunnel. */
    fun stop() {
        launch { commands ->
            commands.disable()
            // No service left to report Off after an error: clear the error here.
            if (graph.filterStatus.state.value is FilterState.Error) graph.filterStatus.state.value = FilterState.Off
        }
    }

    /**
     * Pauses (pass-through without closing the tunnel) until [untilMs]; `Settings.PAUSED_UNTIL_REENABLED`:
     * until resumed.
     */
    fun pause(untilMs: Long) {
        launch { commands -> commands.pause(untilMs) }
    }

    fun resume() {
        launch { commands -> commands.resume() }
    }

    fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    ) {
        launch { commands -> commands.setCategory(c, enabled) }
    }

    /** Adds an exception; the running filter reloads it in place. An invalid domain is ignored. */
    suspend fun allow(domain: String) {
        withContext(Dispatchers.IO) { commands.allow(domain) }
    }

    /**
     * Runs [block] with the commands in the background; failures are logged, never thrown. The commands
     * come as a parameter, not a receiver, so a call inside [block] can never resolve to this class's
     * methods of the same name (which would launch again, without end).
     */
    internal fun launch(block: suspend (FilterCommands) -> Unit): Job = scope.launch { block(commands) }
}
