// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import java.util.concurrent.atomic.AtomicReference

/** The second try after a reboot: with [FILTER_COMMAND_LIMIT_MS], under the shortest broadcast limit (10 s). */
internal const val BOOT_RETRY_LIMIT_MS = 3_000L

/** What [FilterResume] found, and did. */
internal enum class ResumeOutcome(
    /** The filter is as it was left. */
    val wentWell: Boolean = false,
) {
    /** The switch is off, the filter runs, or it stopped by an error of its own, which waits for the user. */
    NOT_NEEDED(wentWell = true),

    STARTED(wentWell = true),

    /** Android refused the service: the status says it ([FilterStatus.reportStartFailure]). */
    REFUSED,

    /** Another app's VPN is connected, and only the person may take its place: nothing was asked nor started. */
    OTHER_VPN,

    /** It gave way to another app's VPN before, and now the phone is starting ([VpnTurn]): nothing was asked. */
    GAVE_WAY,

    /** The app has no VPN consent now (the user withdrew it, or Android keeps another VPN always on). */
    NO_CONSENT,

    /** Not known whether another VPN is or was connected, or the switch is on: nothing was asked nor started. */
    UNKNOWN,
}

/**
 * Starts the filter that the user left on and that does not run: after a reboot or an update ([BootReceiver]), and
 * again at every app open and every 15-minute check, for a phone that does not let the app start by itself. Run on the
 * app's command queue ([FilterController.resumeIfWanted]): an off or a revocation asked for before always wins. It
 * never writes the settings, so a pause goes on. Settings that cannot be read are waited for, never taken as «off».
 * [consent]: whether the app may open the tunnel without asking; it takes down the VPN of any other app, so it is
 * called only when [turn] lets it.
 */
internal class FilterResume(
    private val settings: SettingsRepository,
    private val status: FilterStatus,
    private val turn: VpnTurn,
    private val consent: () -> Boolean,
    private val start: () -> Boolean,
) {
    suspend fun run(cause: ResumeCause): ResumeOutcome {
        // Before the settings, which may not be read in time: the checks count from here.
        turn.entered(cause)
        val needed = settings.stored.first().filterEnabled && status.canResume()
        return if (needed) turn.refusal(cause) ?: resume() else ResumeOutcome.NOT_NEEDED
    }

    private suspend fun resume(): ResumeOutcome {
        // Left at its limit while Android answered: the person may have connected another VPN since.
        currentCoroutineContext().ensureActive()
        return when {
            !consent() -> ResumeOutcome.NO_CONSENT

            start() -> ResumeOutcome.STARTED

            // An instance that took the status meanwhile knows better than this refusal.
            status.reportStartFailure() -> ResumeOutcome.REFUSED

            else -> ResumeOutcome.NOT_NEEDED
        }
    }
}

/**
 * Asks for the filter back after a reboot, and once more if that gave no answer (abandoned at its limit, dropped, or
 * failed: a phone that has just started is slow): [said] gets what was done, [ResumeOutcome.UNKNOWN] if the second
 * gave none either. [ask] is [FilterController.resumeIfWanted]. The job returned always completes, after [said].
 */
internal fun resumeTwice(
    ask: (Long, (ResumeOutcome) -> Unit) -> Job,
    said: (ResumeOutcome) -> Unit,
): Job {
    fun attempt(
        limitMs: Long,
        ended: (ResumeOutcome) -> Unit,
    ) {
        val outcome = AtomicReference(ResumeOutcome.UNKNOWN)
        finishWhenEnded(ask(limitMs, outcome::set)) { ended(outcome.get()) }
    }

    val done = Job()

    fun end(outcome: ResumeOutcome) {
        try {
            said(outcome)
        } finally {
            done.complete()
        }
    }
    attempt(FILTER_COMMAND_LIMIT_MS) { first ->
        if (first == ResumeOutcome.UNKNOWN) attempt(BOOT_RETRY_LIMIT_MS, ::end) else end(first)
    }
    return done
}
