// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.PowerManager
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.first

/** When the phone was last seen charging and idle at once. */
interface IdleWindows {
    suspend fun last(): Long?

    suspend fun seen(atMs: Long)
}

/** [IdleWindows] over a Preferences DataStore (a corrupt file reads as none). */
class DataStoreIdleWindows(
    private val store: DataStore<Preferences>,
) : IdleWindows {
    override suspend fun last(): Long? = store.data.first()[LAST_MS]

    override suspend fun seen(atMs: Long) {
        store.edit { it[LAST_MS] = atMs }
    }

    private companion object {
        val LAST_MS = longPreferencesKey("large_idle_ms")
    }
}

/**
 * When [lane] has its turn: whenever the phone is charging and idle, and, once it was not seen so for three days,
 * whenever it is charging. The days count from the first time that a file waits with none seen.
 */
class LargeFileTurns(
    private val lane: LargeFileLane,
    private val windows: IdleWindows,
    private val clock: () -> Long,
) {
    /** The phone is charging and, if [idle], idle too. */
    suspend fun run(idle: Boolean) {
        val now = clock()
        if (idle) windows.seen(now)
        if (!lane.waits()) return
        if (idle || longSince(now)) lane.run()
    }

    private suspend fun longSince(now: Long): Boolean {
        val last = windows.last()
        if (last == null) windows.seen(now)
        // A clock set back says nothing of how long it was: not kept waiting for it.
        return last != null && now - last !in 0 until WITHOUT_WINDOW_MS
    }

    internal companion object {
        const val WITHOUT_WINDOW_MS = 3 * 24 * 60 * 60_000L
    }
}

/** Whether the phone can take the lane now: plugged in, without battery saver and not warm. Not known: it cannot. */
class LargeFilePower(
    private val context: Context,
) {
    fun allows(): Boolean =
        known {
            val power = checkNotNull(context.getSystemService(PowerManager::class.java))
            plugged() && !power.isPowerSaveMode && power.currentThermalStatus < PowerManager.THERMAL_STATUS_MODERATE
        }

    /** Whether the phone is plugged in. */
    fun charging(): Boolean = known(::plugged)

    @Suppress("TooGenericExceptionCaught") // Whatever fails, it is not known.
    private fun known(ask: () -> Boolean): Boolean =
        try {
            ask()
        } catch (e: Exception) {
            safeLog("large files: the state of the phone is not known", e)
            false
        }

    private fun plugged(): Boolean {
        val battery = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        // No receiver: it only answers the last state of the battery.
        val now = context.registerReceiver(null, battery, Context.RECEIVER_NOT_EXPORTED)
        return (now?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0
    }
}
