// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map

/**
 * Where the full file scan stands (spec Plan 5b §5.5), in its own DataStore (`file_scan`).
 *
 * - The pass in progress: [passStartedMs] (null: none), [lastPath] (the last file done, in the walk's order: the
 *   next run goes on after it), the files it went through ([examined]) and found a known match or a risk in
 *   ([found]), whether a run of it met a cap of the walk ([truncated]) or passed over a folder that could not be
 *   listed ([unlisted]). Once a pass ends they stay as the last pass's, until the next one starts: a pass with either
 *   flag did not go through everything, and says so.
 * - The last pass that ran to the end of its walk: when ([lastDoneMs]) and what it found ([lastFound]).
 * - [initialDoneMs]: when the first complete pass (neither flag) ended; null until then.
 * - [lastCompleteMs]: when the last complete pass started (review I-2, N3): the weekly freshness is judged by it,
 *   never by [lastDoneMs], which a truncated or unlisted pass also sets. Not stored before this key existed: unknown,
 *   so the full scan reads as overdue until the next complete pass.
 */
data class FullScanCursor(
    val passStartedMs: Long? = null,
    val lastPath: String? = null,
    val examined: Int = 0,
    val found: Int = 0,
    val lastDoneMs: Long? = null,
    val lastFound: Int? = null,
    val initialDoneMs: Long? = null,
    val truncated: Boolean = false,
    val unlisted: Boolean = false,
    val lastCompleteMs: Long? = null,
    /** The analyzer version when the pass in progress started (decisions-7 §17 V4); null: none, or unreadable. */
    val passVersion: Int? = null,
    /**
     * The analyzer version of the last complete pass that ran wholly at one version ([passVersion] at its start and at
     * its end): every file it reached was read at it or found unchanged at it (decisions-7 §17 V3, V4). Null: none
     * known (not stored before this key existed).
     */
    val completeVersion: Int? = null,
    /**
     * The analyzer version of the last pass that reached the end of its walk wholly at one version, complete or cut by
     * a cap or an unlisted folder (re-review-2 m-3): no later pass at that version could do more. Null: none known.
     */
    val endedVersion: Int? = null,
)

interface FullScanCursorStore {
    suspend fun read(): FullScanCursor

    /** The cursor as it changes, for the screens (Task 22); a store without one is read once. May throw. */
    val cursor: Flow<FullScanCursor> get() = flow { emit(read()) }

    suspend fun write(c: FullScanCursor)
}

/**
 * [FullScanCursorStore] over a Preferences DataStore [N17] (built like the app scan's, `scanCursorDataStore`: a
 * corrupt file reads as an empty cursor, a new pass). A missing key reads as null (or 0, false); null removes it.
 */
class DataStoreFullScanCursor(
    private val store: DataStore<Preferences>,
) : FullScanCursorStore {
    override suspend fun read(): FullScanCursor = read(store.data.first())

    override val cursor: Flow<FullScanCursor> = store.data.map { read(it) }.distinctUntilChanged()

    override suspend fun write(c: FullScanCursor) {
        store.edit { prefs -> write(prefs, c) }
    }

    private companion object {
        val PASS_STARTED_MS = longPreferencesKey("pass_started_ms")
        val LAST_PATH = stringPreferencesKey("last_path")
        val EXAMINED = intPreferencesKey("examined")
        val FOUND = intPreferencesKey("found")
        val LAST_DONE_MS = longPreferencesKey("last_done_ms")
        val LAST_FOUND = intPreferencesKey("last_found")
        val INITIAL_DONE_MS = longPreferencesKey("initial_done_ms")
        val TRUNCATED = booleanPreferencesKey("truncated")
        val UNLISTED = booleanPreferencesKey("unlisted")
        val LAST_COMPLETE_MS = longPreferencesKey("last_complete_ms")
        val PASS_VERSION = intPreferencesKey("pass_version")
        val COMPLETE_VERSION = intPreferencesKey("complete_version")
        val ENDED_VERSION = intPreferencesKey("ended_version")

        fun read(prefs: Preferences) =
            FullScanCursor(
                passStartedMs = prefs[PASS_STARTED_MS],
                lastPath = prefs[LAST_PATH],
                examined = prefs[EXAMINED] ?: 0,
                found = prefs[FOUND] ?: 0,
                lastDoneMs = prefs[LAST_DONE_MS],
                lastFound = prefs[LAST_FOUND],
                initialDoneMs = prefs[INITIAL_DONE_MS],
                truncated = prefs[TRUNCATED] ?: false,
                unlisted = prefs[UNLISTED] ?: false,
                lastCompleteMs = prefs[LAST_COMPLETE_MS],
                passVersion = prefs[PASS_VERSION],
                completeVersion = prefs[COMPLETE_VERSION],
                endedVersion = prefs[ENDED_VERSION],
            )

        fun write(
            prefs: MutablePreferences,
            c: FullScanCursor,
        ) {
            prefs.put(PASS_STARTED_MS, c.passStartedMs)
            prefs.put(LAST_PATH, c.lastPath)
            prefs[EXAMINED] = c.examined
            prefs[FOUND] = c.found
            prefs.put(LAST_DONE_MS, c.lastDoneMs)
            prefs.put(LAST_FOUND, c.lastFound)
            prefs.put(INITIAL_DONE_MS, c.initialDoneMs)
            prefs[TRUNCATED] = c.truncated
            prefs[UNLISTED] = c.unlisted
            prefs.put(LAST_COMPLETE_MS, c.lastCompleteMs)
            prefs.put(PASS_VERSION, c.passVersion)
            prefs.put(COMPLETE_VERSION, c.completeVersion)
            prefs.put(ENDED_VERSION, c.endedVersion)
        }

        fun <T> MutablePreferences.put(
            key: Preferences.Key<T>,
            value: T?,
        ) {
            if (value == null) remove(key) else this[key] = value
        }
    }
}
