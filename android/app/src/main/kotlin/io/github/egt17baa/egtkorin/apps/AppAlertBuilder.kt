// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.graphics.drawable.Icon
import android.os.Bundle
import io.github.egt17baa.egtkorin.R

/**
 * The notifications of [AppAlerts]: the alert, the same for every app and every finding, and the group's summary.
 * Neither the app nor what was found is known here.
 */
internal class AppAlertBuilder(
    private val ctx: Context,
) {
    /**
     * The alert [tag]. [postId] ([AppAlerts.EXTRA_POST]) tells this post from another; the tap and the delete intent
     * carry it, so that the user seeing it confirms it. [silent]: as the support library's `setSilent` does it, a
     * child that alerts through a summary that never alerts.
     */
    fun alert(
        tag: String,
        postId: String,
        silent: Boolean,
    ): Notification {
        val details = AppIntents.openDetails(ctx, tag, postId)
        val builder =
            base(details, R.string.apps_alert_public)
                .setAutoCancel(true)
                .setDeleteIntent(AppAlertSeenReceiver.deleteIntent(ctx, tag, postId))
                .addAction(action(R.string.apps_alert_details, details))
                .addExtras(Bundle().apply { putString(AppAlerts.EXTRA_POST, postId) })
        if (silent) builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        return builder.build()
    }

    /** The summary of [count] alerts; its tap opens the app, with no action (Task 13 may open the app list). */
    fun summary(count: Int): Notification =
        base(AppIntents.openApp(ctx), R.string.apps_alert_summary, count)
            .setGroupSummary(true)
            .setGroupAlertBehavior(Notification.GROUP_ALERT_CHILDREN)
            .build()

    /**
     * What every alert and the summary have: channel, group, icon, tap, the title and the one line below it, private on
     * the lock screen (CRY-009) with its public version, and it alerts only once: posting it again while it is up never
     * sounds (re-review andc N1).
     */
    private fun base(
        tap: PendingIntent,
        title: Int,
        vararg args: Any,
    ): Notification.Builder =
        neutral(ctx.getString(title, *args))
            .setGroup(AppAlerts.GROUP)
            .setOnlyAlertOnce(true)
            .setContentIntent(tap)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(neutral(ctx.getString(R.string.apps_alert_public)).build())

    /** [title] over «open EgtKorin to see the details»: all an alert ever says, and the lock screen's version. */
    private fun neutral(title: String): Notification.Builder =
        Notification
            .Builder(ctx, AppAlerts.CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(ctx.getString(R.string.apps_alert_open))

    /** The action needs the phone unlocked (CRY-009): the system asks for it before sending the intent. */
    private fun action(
        title: Int,
        intent: PendingIntent,
    ): Notification.Action {
        val icon = Icon.createWithResource(ctx, R.drawable.ic_notification)
        return Notification.Action
            .Builder(icon, ctx.getString(title), intent)
            .setAuthenticationRequired(true)
            .build()
    }
}
