// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import android.content.SharedPreferences
import io.github.egt17baa.egtkorin.safeLog

/** An app alert posted but not yet confirmed as shown: its [token], and whether it is known to have been shown. */
internal data class PendingAlert(
    val token: String,
    val confirmed: Boolean,
)

/**
 * The app alerts posted and not yet marked (re-review andc N1), one per package, kept on disk so that a process death
 * does not make an alert that is still up, or one the user already saw, look dropped. An entry is [confirmed] when the
 * alert was listed a moment after posting, or when the user tapped or dismissed it ([confirm]); it goes when the alert
 * is marked or retired. At most one entry per installed app. Every access holds one process-wide lock.
 */
internal class PendingAlerts internal constructor(
    private val prefs: SharedPreferences,
) {
    constructor(context: Context) : this(context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE))

    fun get(packageName: String): PendingAlert? =
        synchronized(LOCK) {
            val stored = prefs.getString(packageName, null)
            val token = stored?.substringAfter(SEPARATOR, "").orEmpty()
            if (token.isEmpty()) null else PendingAlert(token, stored!!.startsWith(CONFIRMED + SEPARATOR))
        }

    fun put(
        packageName: String,
        alert: PendingAlert,
    ) {
        val state = if (alert.confirmed) CONFIRMED else WAITING
        synchronized(LOCK) { prefs.edit().putString(packageName, state + SEPARATOR + alert.token).commit() }
    }

    fun remove(packageName: String) {
        synchronized(LOCK) { if (prefs.contains(packageName)) prefs.edit().remove(packageName).commit() }
    }

    /** Removes [packageName]'s record only while it is still [token]'s: a newer post's record stays. */
    fun settle(
        packageName: String,
        token: String,
    ) {
        synchronized(LOCK) { if (get(packageName)?.token == token) prefs.edit().remove(packageName).commit() }
    }

    /** [packageName]'s alert [token] was shown (listed, tapped or dismissed); another token changes nothing. */
    fun confirm(
        packageName: String,
        token: String,
    ) {
        synchronized(LOCK) {
            val pending = get(packageName)
            if (pending?.token == token && !pending.confirmed) put(packageName, pending.copy(confirmed = true))
        }
    }

    companion object {
        /**
         * Every read-modify-write of the records, process-wide (re-review andc m1): the instances share one file, and
         * a confirmation (main thread, or the confirm coroutine) must not write back a record a new post replaced.
         */
        private val LOCK = Any()

        /**
         * The user tapped or dismissed [packageName]'s alert [token] (from an intent: both are checked). Storage that
         * cannot be written only leaves the alert pending.
         */
        @Suppress("TooGenericExceptionCaught")
        fun confirmShown(
            context: Context,
            packageName: String,
            token: String,
        ) {
            if (!AppIntents.isPackageName(packageName) || token.length > MAX_TOKEN) return
            try {
                PendingAlerts(context).confirm(packageName, token)
            } catch (e: RuntimeException) {
                safeLog("app alert: shown alert not recorded", e)
            }
        }

        /** A token is a kind name, an evidence digest and a UUID, colon-separated (at most 67 chars): below this. */
        internal const val MAX_TOKEN = 96

        private const val FILE = "app_alerts_pending"
        private const val SEPARATOR = "|"
        private const val CONFIRMED = "1"
        private const val WAITING = "0"
    }
}
