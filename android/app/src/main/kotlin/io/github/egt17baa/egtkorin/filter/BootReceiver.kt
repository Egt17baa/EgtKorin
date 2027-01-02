// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import java.util.concurrent.atomic.AtomicInteger

/**
 * Turns the filter back on after a reboot or an app update if it was on (spec Plan 4 §6.3, [FilterResume]); if it
 * cannot, a notification says so. Both broadcasts may start a foreground service from the background. With the
 * system's «VPN siempre activa» Android starts the service itself; starting it again here is harmless. The file watch
 * is decided too (Plan 5b §5.4, Task 19): when its owner is its own service, the decision starts `FileWatchService`
 * while the broadcast still allows it (the broadcast waits a few seconds at most for that decision).
 */
class BootReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // a failure here must only mean "not restarted", never a crash
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val app = context.applicationContext as? EgtKorinApplication ?: return
        TestHooks.trace("boot receiver: ${intent.action}") // debug builds only: the emulator's boot step (Task 28)
        val pending = goAsync()
        val job =
            try {
                val started = intent.action == Intent.ACTION_BOOT_COMPLETED
                val cause = if (started) ResumeCause.BOOT else ResumeCause.UPDATE
                app.graph.filter.resumeAfterBoot(cause) { outcome ->
                    // What runs later in this boot was not by itself.
                    if (!outcome.wentWell) app.graph.filter.launch { app.graph.bootLog.filterFailed() }
                    sayNotRunning(app, outcome)
                }
            } catch (e: RuntimeException) {
                safeLog("filter restart after boot not started", e)
                null
            }
        // From the job, not the command body: an abandoned command would finish it twice, a dropped one never.
        val watch =
            try {
                app.graph.watchAfterBoot()
            } catch (e: RuntimeException) {
                safeLog("file watch after boot not started", e)
                null
            }
        val jobs = listOfNotNull(job, watch)
        if (jobs.isEmpty()) {
            pending.finish()
        } else {
            val left = AtomicInteger(jobs.size)
            jobs.forEach { finishWhenEnded(it) { if (left.decrementAndGet() == 0) pending.finish() } }
        }
    }
}

/** The filter that the user left on did not come back: a notification says it, since nobody has opened the app. */
internal fun sayNotRunning(
    context: Context,
    outcome: ResumeOutcome,
) {
    val text =
        when (outcome) {
            ResumeOutcome.REFUSED -> R.string.filter_not_running_refused
            ResumeOutcome.UNKNOWN -> R.string.filter_not_known
            ResumeOutcome.NO_CONSENT -> R.string.filter_not_running_no_vpn
            ResumeOutcome.OTHER_VPN -> R.string.filter_not_running_other_vpn
            ResumeOutcome.GAVE_WAY -> R.string.filter_not_running_gave_way
            ResumeOutcome.STARTED, ResumeOutcome.NOT_NEEDED -> return
        }
    // Not known: not even whether it was left on, so the title does not say that it does not work.
    val title = if (outcome == ResumeOutcome.UNKNOWN) R.string.filter_not_known_title else R.string.shield_not_running
    FilterNotifications(context) { null }.notRunning(text, title)
}
