// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import android.content.SharedPreferences
import io.github.egt17baa.egtkorin.safeLog

/**
 * An app alert posted but not yet confirmed as shown: its [token], whether it is known to have been shown, and how many
 * times it was posted again sounding while never confirmed ([repeats], re-review andc m3).
 */
internal data class PendingAlert(
    val token: String,
    val confirmed: Boolean,
    val repeats: Int = 0,
)

/**
 * The app alerts posted and not yet marked (re-review andc N1), one per package, kept on disk so that a process death
 * does not make an alert that is still up, or one the user already saw, look dropped. An entry is [confirmed] when the
 * alert was listed a moment after posting, or when the user tapped or dismissed it ([confirm]); it goes when the alert
 * is marked or retired. At most one entry per installed app. Every access holds one process-wide lock. An entry that
 * storage does not keep is held in memory ([AlertStore]).
 *
 * [PendingAlert.token] is private: the notification and its intents carry only its last part, the random one
 * ([postIdOf]).
 */
internal class PendingAlerts private constructor(
    private val store: AlertStore,
) {
    constructor(prefs: SharedPreferences) : this(AlertStore(MEMORY) { prefs })

    constructor(context: Context) : this(
        AlertStore(MEMORY) { context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE) },
    )

    fun get(packageName: String): PendingAlert? =
        synchronized(LOCK) {
            val parts = store.get(packageName)?.split(SEPARATOR).orEmpty()
            val token = parts.getOrNull(1).orEmpty()
            // Unreadable (or a part missing): no record, so the alert is posted, never taken as shown.
            if (token.isEmpty() || parts.size > FIELDS) {
                null
            } else {
                val repeats = parts.getOrNull(2)?.toIntOrNull()?.coerceIn(0, MAX_REPEATS) ?: 0
                PendingAlert(token, parts[0] == CONFIRMED, repeats)
            }
        }

    fun put(
        packageName: String,
        alert: PendingAlert,
    ) {
        val state = if (alert.confirmed) CONFIRMED else WAITING
        val stored = listOf(state, alert.token, alert.repeats.toString()).joinToString(SEPARATOR)
        synchronized(LOCK) { store.put(packageName, stored) }
    }

    fun remove(packageName: String) {
        synchronized(LOCK) { store.remove(packageName) }
    }

    /**
     * Removes [packageName]'s record, or throws [IllegalStateException] when storage does not take the removal (it
     * would come back after a restart): a caller that must not go on with the record in place learns of it.
     */
    fun drop(packageName: String) {
        synchronized(LOCK) { store.removeOrThrow(packageName) }
    }

    /** Removes [packageName]'s record only while it is still [token]'s: a newer post's record stays. */
    fun settle(
        packageName: String,
        token: String,
    ) {
        synchronized(LOCK) { if (get(packageName)?.token == token) store.remove(packageName) }
    }

    /**
     * [packageName]'s alert [token] was shown (listed, tapped or dismissed); another one changes nothing. [token] is
     * the whole token or its post id, which is all an intent carries.
     */
    fun confirm(
        packageName: String,
        token: String,
    ) {
        synchronized(LOCK) {
            val pending = get(packageName)
            val same = pending != null && postIdOf(pending.token) == postIdOf(token)
            if (same && !pending.confirmed) put(packageName, pending.copy(confirmed = true))
        }
    }

    companion object {
        internal val MEMORY = AlertStore.Memory()

        /** Between the kind, the evidence digest and the post id of a token. */
        internal const val TOKEN_SEPARATOR = ":"

        /** The random part of [token], the only one that leaves the app's storage. */
        internal fun postIdOf(token: String): String = token.substringAfterLast(TOKEN_SEPARATOR)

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

        /**
         * A token is a kind name, an evidence digest and a random id, colon-separated (at most 67 chars): below this.
         */
        internal const val MAX_TOKEN = 96

        private const val FILE = "app_alerts_pending"
        private const val SEPARATOR = "|"
        private const val CONFIRMED = "1"
        private const val WAITING = "0"
        private const val FIELDS = 3
        private const val MAX_REPEATS = 99
    }
}
