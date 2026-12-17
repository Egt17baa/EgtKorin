// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.safeLog

/**
 * The clock or the time zone changed (audit K-1): WorkManager may have computed the file module's periodic work from
 * the old wall clock, a year ahead after the clock was set back. The work is enqueued again with a new schedule
 * (`AppGraph.clockChanged`), while the broadcast waits for that decision.
 */
class ClockChangeReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // A failure here must only mean «not scheduled again», never a crash.
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        if (intent.action != Intent.ACTION_TIME_CHANGED && intent.action != Intent.ACTION_TIMEZONE_CHANGED) return
        val app = context.applicationContext as? EgtKorinApplication ?: return
        val pending = goAsync()
        val job =
            try {
                app.graph.clockChanged()
            } catch (e: RuntimeException) {
                safeLog("file checks after a clock change not scheduled", e)
                null
            }
        if (job == null) pending.finish() else job.invokeOnCompletion { pending.finish() }
    }
}
