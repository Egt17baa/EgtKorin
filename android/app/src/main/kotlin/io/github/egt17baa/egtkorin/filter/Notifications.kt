// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import java.text.DateFormat
import java.util.Date

/**
 * At most one danger alert per domain every [windowMs] (spec Plan 4 §6.5: 10 minutes). Remembers at
 * most [maxDomains] domains, so a flood of distinct domains cannot grow it without bound.
 */
class DangerAlertGate(
    private val windowMs: Long = WINDOW_MS,
    private val maxDomains: Int = MAX_DOMAINS,
) {
    private val lastAlert = LinkedHashMap<String, Long>()

    fun shouldNotify(
        domain: String,
        nowMs: Long,
    ): Boolean {
        lastAlert.entries.removeAll { nowMs - it.value !in 0 until windowMs }
        // In a flood of distinct domains, the alerts already shown are enough.
        val notify = domain !in lastAlert && lastAlert.size < maxDomains
        if (notify) lastAlert[domain] = nowMs
        return notify
    }

    companion object {
        const val WINDOW_MS = 10L * 60 * 1000
        const val MAX_DOMAINS = 256
    }
}

/**
 * The filter's notifications (spec Plan 4 §6.5): the permanent status notification (low priority, with
 * the pause and resume actions) and the danger alerts (high priority, with «Permitir este dominio»).
 * Without the notification permission (Android 13+) the system simply does not show them.
 */
@Suppress("TooManyFunctions") // small builders, one per notification part
class FilterNotifications(
    context: Context,
) : DangerNotifier {
    private val ctx = context.applicationContext
    private val manager = ctx.getSystemService(NotificationManager::class.java)

    fun createChannels() {
        val statusName = ctx.getString(R.string.notif_channel_status)
        val alertsName = ctx.getString(R.string.notif_channel_alerts)
        val status = NotificationChannel(CHANNEL_STATUS, statusName, NotificationManager.IMPORTANCE_LOW)
        val alerts = NotificationChannel(CHANNEL_ALERTS, alertsName, NotificationManager.IMPORTANCE_HIGH)
        manager?.createNotificationChannels(listOf(status, alerts))
    }

    /** The foreground notification for [state] (and the private DNS warning if [bypass]). */
    fun status(
        state: FilterState,
        bypass: Boolean,
    ): Notification {
        val builder =
            Notification
                .Builder(ctx, CHANNEL_STATUS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(ctx.getString(R.string.app_name))
                .setContentText(if (bypass) ctx.getString(R.string.filter_private_dns) else text(state))
                .setContentIntent(openApp())
                .setOngoing(true)
                .setShowWhen(false)
        when (state) {
            is FilterState.Active -> pauseActions().forEach(builder::addAction)
            is FilterState.Paused -> builder.addAction(resumeAction())
            else -> Unit
        }
        return builder.build()
    }

    fun postStatus(
        state: FilterState,
        bypass: Boolean,
    ) {
        manager?.notify(ID_STATUS, status(state, bypass))
    }

    /** «La protección se ha detenido por un error» (the tunnel is closed). */
    fun stoppedByError() = postAlert(ID_ERROR, ctx.getString(R.string.filter_error))

    /** «La protección está detenida por un error; tienes internet sin filtrar». */
    fun fallback() = postAlert(ID_ERROR, ctx.getString(R.string.filter_fallback))

    override fun danger(
        domain: String,
        category: FilterCategory,
        appLabel: String?,
    ) {
        val id = dangerId(domain)
        // The text is the spec's sentence, verbatim; the category goes in the title.
        val title =
            if (category == FilterCategory.PHISHING) R.string.danger_title_phishing else R.string.danger_title_malware
        val what = ctx.getString(R.string.danger_text, domain)
        val text = appLabel?.let { ctx.getString(R.string.danger_from_app, what, it) } ?: what
        // Allowing a dangerous domain needs the phone unlocked (Android 12+), even from the lock screen.
        val allowIntent = NotificationActionReceiver.allow(ctx, domain, id)
        val allow = action(R.string.action_allow_domain, allowIntent, authenticationRequired = true)
        val n =
            alertBuilder(text)
                .setContentTitle(ctx.getString(title))
                .addAction(allow)
                .build()
        manager?.notify(id, n)
    }

    fun cancel(id: Int) {
        manager?.cancel(id)
    }

    private fun postAlert(
        id: Int,
        text: String,
    ) {
        manager?.notify(id, alertBuilder(text).setContentTitle(ctx.getString(R.string.app_name)).build())
    }

    private fun alertBuilder(text: String): Notification.Builder =
        Notification
            .Builder(ctx, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp())
            .setAutoCancel(true)

    private fun text(state: FilterState): String =
        when (state) {
            FilterState.Off, FilterState.Starting -> ctx.getString(R.string.filter_starting)
            is FilterState.Active ->
                ctx.getString(if (state.missing.isEmpty()) R.string.filter_active else R.string.filter_active_partial)
            is FilterState.Paused -> pausedText(state.untilMs)
            FilterState.Fallback -> ctx.getString(R.string.filter_fallback)
            is FilterState.Error -> ctx.getString(R.string.filter_error)
        }

    private fun pausedText(untilMs: Long): String =
        if (untilMs == Settings.PAUSED_UNTIL_REENABLED) {
            ctx.getString(R.string.filter_paused_indefinitely)
        } else {
            val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(untilMs))
            ctx.getString(R.string.filter_paused_until, time)
        }

    private fun pauseActions(): List<Notification.Action> =
        listOf(
            R.string.action_pause_15m to PAUSE_15_MIN_MS,
            R.string.action_pause_1h to PAUSE_1_H_MS,
            R.string.action_pause_until to NotificationActionReceiver.UNTIL_REENABLED,
        ).map { (title, duration) -> action(title, NotificationActionReceiver.pause(ctx, duration)) }

    private fun resumeAction(): Notification.Action {
        val intent = NotificationActionReceiver.resume(ctx)
        return action(R.string.action_resume, intent)
    }

    private fun action(
        title: Int,
        intent: PendingIntent,
        authenticationRequired: Boolean = false,
    ): Notification.Action {
        val icon = Icon.createWithResource(ctx, R.drawable.ic_notification)
        val builder = Notification.Action.Builder(icon, ctx.getString(title), intent)
        if (authenticationRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setAuthenticationRequired(true)
        }
        return builder.build()
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(
            ctx,
            0,
            Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    companion object {
        const val CHANNEL_STATUS = "filter_status"
        const val CHANNEL_ALERTS = "filter_alerts"
        const val ID_STATUS = 1
        const val ID_ERROR = 2
        const val PAUSE_15_MIN_MS = 15L * 60 * 1000
        const val PAUSE_1_H_MS = 60L * 60 * 1000
        private const val DANGER_ID_BASE = 0x1000
        private const val DANGER_ID_MASK = 0xFFFF

        /** A stable id per domain: a second alert for the same domain replaces the first. */
        fun dangerId(domain: String): Int = DANGER_ID_BASE + (domain.hashCode() and DANGER_ID_MASK)
    }
}
