// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.data.AllowedDomainDao
import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.safeLog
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
 * The longest a filter command may run (decision 3): one settings or database write and at most two
 * binder calls, normally tens of milliseconds. Half the shortest broadcast limit (10 s), so a receiver
 * waiting for one abandoned command still finishes in time.
 */
internal const val FILTER_COMMAND_LIMIT_MS = 5_000L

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

    /** «VPN siempre activa» started the service: the filter is on (a pause the user chose stays). */
    suspend fun enableBySystem() = settings.update { it.copy(filterEnabled = true) }

    /**
     * Android revoked the VPN (another VPN took over, the user disconnected it): the filter is off (a pause stays).
     * Queued from `onRevoke` on this same queue as [enableBySystem], so a later start from the system always lands
     * after it, whichever service instance it reaches (Task 26 fix round 1, I2).
     */
    suspend fun disableByRevoke() = settings.update { it.copy(filterEnabled = false) }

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

    /**
     * Grants [domain] an exception for [categories]: the only write path (screens and the notification action), so
     * the cap ([AllowListPolicy]) holds however the exception arrives. A domain already there keeps what it had and
     * gains [categories] (a union, [AllowedDomainDao.addIfFits]): a grant never narrows one. Phishing or malware is
     * named only by «Permitir» on such a block, after a confirmation that names the risk.
     */
    suspend fun allow(
        domain: String,
        categories: Set<FilterCategory> = UserException.DEFAULT,
    ): AllowResult {
        val normalized = DomainNames.normalize(domain) ?: return AllowResult.INVALID
        val stored =
            allowed.addIfFits(AllowedDomainEntity(normalized, clock(), categories)) { usage, name, granted ->
                AllowListPolicy.fits(usage.entries, usage.bytes, name, granted)
            }
        return if (stored) AllowResult.ADDED else AllowResult.FULL
    }
}

/** What the screens need from the DNS filter (implemented by [FilterController]; faked in tests). */
interface FilterControls {
    val state: StateFlow<FilterState>

    /** Whether strict private DNS is on (the filter then sees no DNS traffic), or could not be read. */
    val privateDnsBypass: StateFlow<StrictPrivateDns>

    /** «Operador» chosen but the network has no usable DNS: the filter uses the Quad9 stand-in. */
    val operatorFallback: StateFlow<Boolean>

    /** The date (seconds) of the lists the engine has loaded, never older than what [state] rests on; null: none. */
    val listsLoadedAtUnix: StateFlow<Long?>

    fun start()

    fun stop()

    fun pause(untilMs: Long)

    fun resume()

    fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    )

    /**
     * Adds an exception within the cap for [categories] (a union with what the domain had); nothing is stored unless
     * [AllowResult.ADDED]. May throw (database).
     */
    suspend fun allow(
        domain: String,
        categories: Set<FilterCategory> = UserException.DEFAULT,
    ): AllowResult
}

/**
 * The UI's handle on the DNS filter (spec Plan 4 §6.3–§6.5). One per process, from [AppGraph.filter].
 * Commands return at once and run in the background; [state] and [privateDnsBypass] come from the VPN
 * service.
 */
class FilterController(
    context: Context,
    private val graph: AppGraph,
) : FilterControls {
    private val app = context.applicationContext
    private val failures = CoroutineExceptionHandler { _, e -> safeLog("filter command failed", e) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + failures)

    /** Every command, from the screens, the notifications and the service, in the order it was asked for. */
    private val serial = SerialCommands(scope, FILTER_COMMAND_LIMIT_MS)

    internal val commands: FilterCommands by lazy {
        FilterCommands(graph.settings, graph.db.allowedDomains(), System::currentTimeMillis)
    }

    private val turn = VpnTurn(graph.otherVpn::connected, graph.gaveWay, graph.bootLog)

    init {
        scope.launch {
            graph.filterStatus.state.collect { now ->
                if (now is FilterState.Active || now is FilterState.Paused) serial.submit { turn.forget() }
                // On this queue, as the entries of each boot: always after what started it.
                if (now is FilterState.Active) serial.submit { graph.bootLog.filterRuns() }
                if (now is FilterState.Error) serial.submit { graph.bootLog.notByItself() }
            }
        }
    }

    override val state: StateFlow<FilterState> = graph.filterStatus.state.asStateFlow()
    override val privateDnsBypass: StateFlow<StrictPrivateDns> = graph.filterStatus.privateDnsBypass.asStateFlow()
    override val operatorFallback: StateFlow<Boolean> = graph.filterStatus.operatorFallback.asStateFlow()
    override val listsLoadedAtUnix: StateFlow<Long?> = graph.filterStatus.listsLoadedAtUnix.asStateFlow()

    /**
     * The system's VPN consent screen to show first, or null if the app may already open the tunnel. Only for the
     * person's own tap on the switch: it disconnects another app's VPN ([OtherVpn]).
     */
    fun prepareIntent(): Intent? = VpnService.prepare(app)

    /**
     * Turns the filter on (and clears any pause), then starts the VPN service. A start the queue did not
     * carry out (abandoned at the limit, or dropped) shows the existing error, and the user can tap again.
     */
    override fun start() {
        val job =
            launch { commands ->
                graph.bootLog.notByItself()
                commands.enable()
                if (!EgtKorinVpnService.start(app)) graph.filterStatus.reportStartFailure()
            }
        reportWhenDropped(job) { graph.filterStatus.reportStartFailure() }
    }

    /**
     * Starts the filter again if the user left it on and it does not run ([FilterResume]); [said] gets what was done,
     * on the command queue. Nothing is said when it has not ended in [limitMs] (logged).
     */
    internal fun resumeIfWanted(
        cause: ResumeCause,
        limitMs: Long = FILTER_COMMAND_LIMIT_MS,
        said: (ResumeOutcome) -> Unit = {},
    ): Job =
        serial.submit(limitMs) {
            val resume =
                FilterResume(
                    graph.settings,
                    graph.filterStatus,
                    turn,
                    consent = { VpnService.prepare(app) == null },
                    start = { EgtKorinVpnService.start(app) },
                )
            val outcome = resume.run(cause)
            // The person is looking, and nothing is missing: a notice from the boot is over.
            if (cause == ResumeCause.APP && outcome == ResumeOutcome.NOT_NEEDED) {
                FilterNotifications.clearNotRunning(app)
            }
            said(outcome)
        }

    /** [resumeIfWanted] after a reboot or an update, where nobody is looking: never without an answer. */
    internal fun resumeAfterBoot(
        cause: ResumeCause,
        said: (ResumeOutcome) -> Unit,
    ): Job = resumeTwice({ limitMs, outcome -> resumeIfWanted(cause, limitMs, outcome) }, said)

    /** Turns the filter off; the running service sees it and closes the tunnel. */
    override fun stop() {
        launch { commands ->
            commands.disable()
            graph.filterStatus.clearError() // no service left to report Off after an error
            FilterNotifications.clearNotRunning(app)
            turn.forget()
        }
    }

    /**
     * Pauses (pass-through without closing the tunnel) until [untilMs]; `Settings.PAUSED_UNTIL_REENABLED`:
     * until resumed.
     */
    override fun pause(untilMs: Long) {
        launch { commands -> commands.pause(untilMs) }
    }

    override fun resume() {
        launch { commands ->
            graph.bootLog.notByItself()
            commands.resume()
        }
    }

    override fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    ) {
        launch { commands -> commands.setCategory(c, enabled) }
    }

    /** Adds an exception within the cap; the running filter reloads it in place. */
    override suspend fun allow(
        domain: String,
        categories: Set<FilterCategory>,
    ): AllowResult = withContext(Dispatchers.IO) { commands.allow(domain, categories) }

    /**
     * Runs [block] with the commands in the background, after every command asked for before it
     * ([SerialCommands]); failures are logged, never thrown. The returned job always completes: normally
     * when [block] ran to its end, cancelled when it did not (see [SerialCommands.submit] for the rules a
     * block follows). The commands come as a parameter, not a receiver, so a call inside [block] can never
     * resolve to this class's methods of the same name (which would launch again, without end).
     */
    internal fun launch(block: suspend (FilterCommands) -> Unit): Job = serial.submit { block(commands) }
}
