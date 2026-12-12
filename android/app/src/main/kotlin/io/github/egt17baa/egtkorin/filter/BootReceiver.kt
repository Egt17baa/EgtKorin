// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import java.util.concurrent.atomic.AtomicInteger

/**
 * Turns the filter back on after a reboot or an app update if it was on (spec Plan 4 §6.3). Both
 * broadcasts may start a foreground service from the background. With the system's «VPN siempre activa»
 * Android starts the service itself; starting it again here is harmless. The file watch is decided too (Plan 5b §5.4,
 * Task 19): when its owner is its own service, the decision starts `FileWatchService` while the broadcast still allows
 * it (the broadcast waits a few seconds at most for that decision).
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
                app.graph.filter.launch {
                    try {
                        val repository = app.graph.settings
                        val settings = repository.settings.first()
                        if (shouldStartOnBoot(settings, vpnPrepared = VpnService.prepare(app) == null)) {
                            EgtKorinVpnService.start(app)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        safeLog("filter restart after boot failed", e)
                    }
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

/**
 * Only a filter the user left on, and only with the VPN consent still granted: without it the tunnel
 * cannot open (another VPN took over) and the service would just fail.
 */
internal fun shouldStartOnBoot(
    settings: Settings,
    vpnPrepared: Boolean,
): Boolean = settings.filterEnabled && vpnPrepared
