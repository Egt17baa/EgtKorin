// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.egt17baa.egtkorin.safeLog

/**
 * An app alert was dismissed by the user (its delete intent; re-review andc N1): the alert was shown, so it is
 * confirmed ([PendingAlerts.confirm]) and never posted again as if Android had dropped it. Not exported: only this
 * app's own immutable pending intents reach it, and a token that is not the pending one changes nothing.
 */
class AppAlertSeenReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // Unreadable extras: the alert just stays pending.
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val extras =
            try {
                intent.getStringExtra(AppIntents.EXTRA_PACKAGE) to intent.getStringExtra(EXTRA_TOKEN)
            } catch (e: RuntimeException) {
                safeLog("app alert: dismissal not readable", e)
                null to null
            }
        val (name, token) = extras
        if (intent.action == ACTION_SEEN && name != null && token != null) {
            PendingAlerts.confirmShown(context, name, token)
        }
    }

    companion object {
        const val ACTION_SEEN = "io.github.egt17baa.egtkorin.apps.ALERT_SEEN"
        const val EXTRA_TOKEN = "io.github.egt17baa.egtkorin.apps.ALERT_TOKEN"

        /** The delete intent of [packageName]'s alert [token]: explicit, immutable, one record per package. */
        fun deleteIntent(
            context: Context,
            packageName: String,
            token: String,
        ): PendingIntent {
            val intent =
                Intent(context, AppAlertSeenReceiver::class.java)
                    .setAction(ACTION_SEEN)
                    .setData(Uri.fromParts("egtkorin-alert", packageName, null))
                    .putExtra(AppIntents.EXTRA_PACKAGE, packageName)
                    .putExtra(EXTRA_TOKEN, token)
            return PendingIntent.getBroadcast(
                context,
                0,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }
    }
}
