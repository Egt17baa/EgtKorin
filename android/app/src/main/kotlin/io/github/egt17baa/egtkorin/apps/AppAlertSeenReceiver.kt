// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.egt17baa.egtkorin.safeLog

/**
 * An app alert was dismissed by the user (its delete intent; re-review andc N1): the alert was shown, so it is
 * confirmed ([PendingAlerts.confirm]) and never posted again as if Android had dropped it, and the group's summary is
 * counted again. The intent names the alert by its random tag, never the app. Not exported: only this app's own
 * immutable pending intents reach it, and a tag or a token that is not the pending one changes nothing.
 */
class AppAlertSeenReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // Unreadable extras: the alert just stays pending.
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        if (intent.action != ACTION_SEEN) return
        val (name, token) =
            try {
                val tag = intent.getStringExtra(AppIntents.EXTRA_ALERT_TAG)
                // An alert of an earlier version has no such tag.
                val old = intent.getStringExtra(AppIntents.EXTRA_PACKAGE)
                (tag?.let { AppAlertTags.packageOf(context, it) } ?: old) to intent.getStringExtra(EXTRA_TOKEN)
            } catch (e: RuntimeException) {
                safeLog("app alert: dismissal not readable", e)
                null to null
            }
        if (name != null && token != null) PendingAlerts.confirmShown(context, name, token)
        // In the background: what posts an alert may be writing to disk. Held only until the first count: the app's
        // broadcasts wait in line, one for each alert when many are cleared at once. The process does the later counts.
        val held: PendingResult? = goAsync()
        AppAlerts(context).recountSoon { held?.finish() }
    }

    companion object {
        const val ACTION_SEEN = "io.github.egt17baa.egtkorin.apps.ALERT_SEEN"
        const val EXTRA_TOKEN = "io.github.egt17baa.egtkorin.apps.ALERT_TOKEN"

        /** The delete intent of the alert [tag], posted as [postId]: explicit, immutable, one record per tag. */
        fun deleteIntent(
            context: Context,
            tag: String,
            postId: String,
        ): PendingIntent {
            val intent =
                Intent(context, AppAlertSeenReceiver::class.java)
                    .setAction(ACTION_SEEN)
                    .setData(AppIntents.alertUri(tag))
                    .putExtra(AppIntents.EXTRA_ALERT_TAG, tag)
                    .putExtra(EXTRA_TOKEN, postId)
            return PendingIntent.getBroadcast(
                context,
                0,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }
    }
}
