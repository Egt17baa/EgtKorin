// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

/** Where the last run of the 15-minute check is recorded (audit C-4). */
interface CheckStampStore {
    /** The last run, as it changes; null when none is recorded. May throw (an unreadable record is unknown). */
    val last: Flow<CheckStamp?>

    suspend fun read(): CheckStamp? = last.first()

    suspend fun write(stamp: CheckStamp)
}

/** [CheckStampStore] over a Preferences DataStore (a corrupt file reads as no record: overdue, never fresh). */
class DataStoreCheckStamps(
    private val store: DataStore<Preferences>,
) : CheckStampStore {
    override val last: Flow<CheckStamp?> =
        store.data
            .map { prefs ->
                val wall = prefs[WALL_MS]
                val elapsed = prefs[ELAPSED_MS]
                if (wall == null || elapsed == null) null else CheckStamp(wall, elapsed, prefs[BOOT] ?: -1)
            }.distinctUntilChanged()

    override suspend fun write(stamp: CheckStamp) {
        store.edit { prefs ->
            prefs[WALL_MS] = stamp.wallMs
            prefs[ELAPSED_MS] = stamp.elapsedMs
            prefs[BOOT] = stamp.boot
        }
    }

    private companion object {
        val WALL_MS = longPreferencesKey("periodic_wall_ms")
        val ELAPSED_MS = longPreferencesKey("periodic_elapsed_ms")
        val BOOT = intPreferencesKey("periodic_boot")
    }
}
