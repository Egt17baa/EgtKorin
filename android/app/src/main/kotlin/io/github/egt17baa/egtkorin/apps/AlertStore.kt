// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.SharedPreferences
import androidx.annotation.VisibleForTesting
import io.github.egt17baa.egtkorin.safeLog
import java.util.concurrent.ConcurrentHashMap

/**
 * One text per key in the app's private preferences ([prefs]), for the app alerts' records. No call but [removeOrThrow]
 * ever fails because of storage: what cannot be read is absent, and what storage did not keep is held in [memory] (one
 * map per file for the whole process), so within the process a record is never lost. The callers hold their own lock to
 * write.
 */
internal class AlertStore(
    private val memory: Memory,
    private val prefs: () -> SharedPreferences,
) {
    /** What storage did not take, until the process ends. */
    class Memory {
        internal val held = ConcurrentHashMap<String, String>()

        /** As a new process finds it: empty. */
        @VisibleForTesting
        internal fun forget() = held.clear()
    }

    fun get(key: String): String? = memory.held[key] ?: stored(key)

    /** Every record that can be read. */
    fun all(): Map<String, String> {
        // Memory first: a value that reaches the disk in between is then found there.
        val held = HashMap(memory.held)
        val kept =
            contained("read", emptyMap()) {
                prefs().all.mapNotNull { (key, value) -> (value as? String)?.let { key to it } }.toMap()
            }
        return kept + held
    }

    fun put(
        key: String,
        value: String,
    ) {
        // Held before it is written: a reader in between finds the new value, never none.
        memory.held[key] = value
        val written = contained("write", false) { prefs().edit().putString(key, value).commit() }
        if (written && stored(key) == value) memory.held.remove(key)
    }

    fun remove(key: String) {
        memory.held.remove(key)
        contained("removal", false) { !prefs().contains(key) || prefs().edit().remove(key).commit() }
    }

    /** Removes [key], or throws [IllegalStateException] when storage holds it and does not take the removal. */
    fun removeOrThrow(key: String) {
        val stored = contained("read", false) { prefs().contains(key) }
        if (stored) check(prefs().edit().remove(key).commit()) { "app alert record not dropped" }
        memory.held.remove(key)
    }

    private fun stored(key: String): String? = contained("read", null) { prefs().getString(key, null) }

    @Suppress("TooGenericExceptionCaught") // Whatever storage throws, the alert goes on without it.
    private inline fun <T> contained(
        what: String,
        fallback: T,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: RuntimeException) {
            safeLog("app alert store: $what failed", e)
            fallback
        }
}
