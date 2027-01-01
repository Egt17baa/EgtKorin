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

/** Whether the phone can take a large file now: plugged in, not warm and without battery saver. Not known: no. */
class LargeFilePower(
    private val context: Context,
) {
    fun allows(): Boolean = stop(charging = true) == null

    /** Why it cannot; null: it can. [charging]: it has to be plugged in. */
    fun stop(charging: Boolean): LargeStop? =
        known(LargeStop.UNKNOWN) {
            val power = checkNotNull(context.getSystemService(PowerManager::class.java))
            when {
                charging && !plugged() -> LargeStop.UNPLUGGED
                power.currentThermalStatus >= PowerManager.THERMAL_STATUS_MODERATE -> LargeStop.HOT
                power.isPowerSaveMode -> LargeStop.SAVER
                else -> null
            }
        }

    /** Whether the phone is plugged in. */
    fun charging(): Boolean = known(false, ::plugged)

    @Suppress("TooGenericExceptionCaught") // Whatever fails, it is not known.
    private fun <T> known(
        unknown: T,
        ask: () -> T,
    ): T =
        try {
            ask()
        } catch (e: Exception) {
            safeLog("large files: the state of the phone is not known", e)
            unknown
        }

    private fun plugged(): Boolean {
        val battery = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        // No receiver: it only answers the last state of the battery.
        val now = context.registerReceiver(null, battery, Context.RECEIVER_NOT_EXPORTED)
        return (now?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0
    }
}
