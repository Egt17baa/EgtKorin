// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.app.KeyguardManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException

/**
 * Notification actions and the resume alarm (not exported: only this app's immutable pending intents
 * reach it). The work runs in the background through [FilterController.launch]; any failure is logged.
 */
class NotificationActionReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // a bug in one action must never crash the process (and the filter)
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val action = intent.action ?: return
        val duration = intent.getLongExtra(EXTRA_DURATION_MS, UNTIL_REENABLED)
        val domain = intent.getStringExtra(EXTRA_DOMAIN)
        val notificationId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, 0)
        val app = context.applicationContext as? EgtKorinApplication ?: return
        val mayAllow = AllowActionPolicy.permitted(Build.VERSION.SDK_INT, isLocked(context))
        val pending = goAsync()
        val job =
            try {
                app.graph.filter.launch { commands ->
                    try {
                        val dismiss = handleAction(action, duration, domain, commands, mayAllow)
                        if (dismiss) FilterNotifications(app).cancel(notificationId)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        safeLog("notification action $action failed", e)
                    }
                }
            } catch (e: RuntimeException) {
                safeLog("notification action $action not started", e)
                null
            }
        // From the job, not the command body: an abandoned command would finish it twice, a dropped one never.
        if (job != null) finishWhenEnded(job) { pending.finish() } else pending.finish()
    }

    private fun isLocked(context: Context): Boolean {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        return keyguard != null && keyguard.isKeyguardLocked
    }

    companion object {
        const val ACTION_PAUSE = "io.github.egt17baa.egtkorin.filter.PAUSE"
        const val ACTION_RESUME = "io.github.egt17baa.egtkorin.filter.RESUME"
        const val ACTION_RESUME_IF_DUE = "io.github.egt17baa.egtkorin.filter.RESUME_IF_DUE"
        const val ACTION_ALLOW = "io.github.egt17baa.egtkorin.filter.ALLOW"
        const val EXTRA_DURATION_MS = "duration_ms"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_NOTIFICATION_ID = "notification_id"

        /** [EXTRA_DURATION_MS] value for «Hasta reactivar». */
        const val UNTIL_REENABLED = -1L

        private const val PENDING_FLAGS = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        private const val REQUEST_RESUME = 1
        private const val REQUEST_RESUME_IF_DUE = 2
        private const val REQUEST_PAUSE_BASE = 3 // + 0..2 for the three pause actions

        fun pause(
            ctx: Context,
            durationMs: Long,
        ): PendingIntent {
            val slot =
                when (durationMs) {
                    FilterNotifications.PAUSE_15_MIN_MS -> 0
                    FilterNotifications.PAUSE_1_H_MS -> 1
                    else -> 2
                }
            val i = intent(ctx, ACTION_PAUSE).putExtra(EXTRA_DURATION_MS, durationMs)
            return broadcast(ctx, REQUEST_PAUSE_BASE + slot, i)
        }

        fun resume(ctx: Context): PendingIntent = broadcast(ctx, REQUEST_RESUME, intent(ctx, ACTION_RESUME))

        fun resumeIfDue(ctx: Context): PendingIntent {
            val i = intent(ctx, ACTION_RESUME_IF_DUE)
            return broadcast(ctx, REQUEST_RESUME_IF_DUE, i)
        }

        /** «Permitir este dominio» for the alert [notificationId] (also its request code: one per domain). */
        fun allow(
            ctx: Context,
            domain: String,
            notificationId: Int,
        ): PendingIntent {
            val i = intent(ctx, ACTION_ALLOW)
            i.putExtra(EXTRA_DOMAIN, domain)
            i.putExtra(EXTRA_NOTIFICATION_ID, notificationId)
            return broadcast(ctx, notificationId, i)
        }

        private fun intent(
            ctx: Context,
            action: String,
        ) = Intent(ctx, NotificationActionReceiver::class.java).setAction(action)

        private fun broadcast(
            ctx: Context,
            requestCode: Int,
            intent: Intent,
        ): PendingIntent = PendingIntent.getBroadcast(ctx, requestCode, intent, PENDING_FLAGS)
    }
}

/**
 * Whether «Permitir este dominio» may run now (CRY-009). From Android 12 the action itself asks for
 * authentication (`setAuthenticationRequired`), so this never blocks there. Before that the system has no
 * such flag: with the phone locked, the action is ignored and the alert stays, for the user to open the
 * app (tapping the alert) and decide there.
 */
internal object AllowActionPolicy {
    fun permitted(
        sdkInt: Int,
        deviceLocked: Boolean,
    ): Boolean = sdkInt >= Build.VERSION_CODES.S || !deviceLocked
}

/**
 * Carries out one notification action with [commands]. Returns true when the alert that offered it
 * should be dismissed (a domain was allowed). [mayAllow] false (see [AllowActionPolicy]) ignores the
 * «Permitir este dominio» action.
 */
internal suspend fun handleAction(
    action: String,
    durationMs: Long,
    domain: String?,
    commands: FilterCommands,
    mayAllow: Boolean = true,
): Boolean =
    when (action) {
        NotificationActionReceiver.ACTION_PAUSE -> {
            commands.pauseFor(durationMs)
            false
        }

        NotificationActionReceiver.ACTION_RESUME -> {
            commands.resume()
            false
        }

        NotificationActionReceiver.ACTION_RESUME_IF_DUE -> {
            commands.resumeIfDue()
            false
        }

        NotificationActionReceiver.ACTION_ALLOW -> {
            mayAllow && domain != null && commands.allow(domain) == AllowResult.ADDED
        }

        else -> {
            false
        }
    }
