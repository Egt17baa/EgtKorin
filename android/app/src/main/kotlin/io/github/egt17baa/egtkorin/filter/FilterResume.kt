// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.flow.first

/** What [FilterResume] found, and did. */
internal enum class ResumeOutcome {
    /** The switch is off, the filter runs, or it stopped by an error of its own, which waits for the user. */
    NOT_NEEDED,

    STARTED,

    /** Android refused the service: the status says it ([FilterStatus.reportStartFailure]). */
    REFUSED,

    /** The app has no VPN consent now (another VPN took it, or the user withdrew it): nothing was started. */
    NO_CONSENT,
}

/**
 * Starts the filter that the user left on and that does not run: after a reboot or an update ([BootReceiver]), and
 * again at every app open and every 15-minute check, for a phone that does not let the app start by itself. Run on the
 * app's command queue ([FilterController.resumeIfWanted]): an off or a revocation asked for before always wins. It
 * never writes the settings, so a pause goes on. [consent]: whether the app may open the tunnel without asking.
 */
internal class FilterResume(
    private val settings: SettingsRepository,
    private val status: FilterStatus,
    private val consent: () -> Boolean,
    private val start: () -> Boolean,
) {
    suspend fun run(): ResumeOutcome {
        val needed = settings.settings.first().filterEnabled && status.canResume()
        return when {
            !needed -> ResumeOutcome.NOT_NEEDED

            !consent() -> ResumeOutcome.NO_CONSENT

            start() -> ResumeOutcome.STARTED

            // An instance that took the status meanwhile knows better than this refusal.
            status.reportStartFailure() -> ResumeOutcome.REFUSED

            else -> ResumeOutcome.NOT_NEEDED
        }
    }
}
