// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.preferencesOf
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.first
import java.io.File
import java.io.IOException

/** Whether the filter did not start because another app's VPN had the place ([VpnTurn]). */
interface GaveWayStore {
    /** Null: it cannot be known. */
    suspend fun read(): Boolean?

    /** May throw. */
    suspend fun write(gaveWay: Boolean)
}

/** [GaveWayStore] over a Preferences DataStore ([gaveWayDataStore]). */
class DataStoreGaveWay(
    private val store: DataStore<Preferences>,
) : GaveWayStore {
    override suspend fun read(): Boolean? =
        try {
            when (store.data.first()[GAVE_WAY]) {
                null, NO -> false
                YES -> true
                else -> null
            }
        } catch (e: IOException) {
            safeLog("the other VPN's mark is unreadable", e)
            null
        }

    override suspend fun write(gaveWay: Boolean) {
        store.edit { it[GAVE_WAY] = if (gaveWay) YES else NO }
    }
}

/** A damaged file is «not known» until it is written again, never «no». */
fun gaveWayDataStore(
    scope: CoroutineScope,
    produceFile: () -> File,
): DataStore<Preferences> =
    PreferenceDataStoreFactory.create(
        corruptionHandler = ReplaceFileCorruptionHandler { preferencesOf(GAVE_WAY to NOT_KNOWN) },
        scope = scope,
        produceFile = produceFile,
    )

private val GAVE_WAY = intPreferencesKey("gave_way")
private const val NO = 0
private const val YES = 1
private const val NOT_KNOWN = 2
