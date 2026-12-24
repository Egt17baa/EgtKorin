// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.io.File

/**
 * Where the installed-app scan stopped. [sequence] and [bootCount] are the `getChangedPackages` sequence number
 * and the boot count it was valid for (a reboot invalidates it); null = no incremental scan possible.
 * [firstScanPausedMs]: when the user paused the first full scan («Pausar»); written only while [initialScanDoneMs] is
 * null, so a pause means the first scan is not done. It has no expiry: only «Reanudar», «Analizar ahora» or the module
 * switched off clear it.
 * [firstScanStartedMs]: when the first full scan began, kept over the runs that it was cut into; an app that came since
 * may not be in its list. Null once the first scan is done, or the module is switched off.
 * [analyzerVersion]: the engine's `ANALYZER_VERSION` of the last healthy full pass (it ran to its end, its tracker step
 * was not stopped and no call of it found the analyzer unavailable); another version gets the apps left incomplete by
 * a dead or timed-out analyzer analysed again (director decisions 5 §2, Minor 8; decisions 6 §1).
 * [trackerStepStoppedMs]: non-null = the tracker step was stopped (three analyzer failures in a row) and no healthy
 * full pass has ended since; the time of the latest stop. The Apps tab says it exactly then (Tasks 12-13).
 */
data class ScanCursor(
    val sequence: Int? = null,
    val bootCount: Int? = null,
    val initialScanDoneMs: Long? = null,
    val lastFullReconcileMs: Long? = null,
    val firstScanPausedMs: Long? = null,
    val analyzerVersion: Int? = null,
    val trackerStepStoppedMs: Long? = null,
    val firstScanStartedMs: Long? = null,
)

interface ScanCursorStore {
    val cursor: Flow<ScanCursor>

    /** Atomically replaces the cursor with [transform] applied to the stored one. */
    suspend fun update(transform: (ScanCursor) -> ScanCursor)
}

/** The scan cursor's DataStore: a corrupt file becomes an empty cursor (a full scan), not a failing read. */
fun scanCursorDataStore(
    scope: CoroutineScope,
    produceFile: () -> File,
): DataStore<Preferences> =
    PreferenceDataStoreFactory.create(
        corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
        scope = scope,
        produceFile = produceFile,
    )

/** [ScanCursorStore] over a Preferences DataStore; a missing key reads as null and writing null removes it. */
class DataStoreScanCursorStore(
    private val store: DataStore<Preferences>,
) : ScanCursorStore {
    override val cursor: Flow<ScanCursor> = store.data.map { read(it) }.distinctUntilChanged()

    override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
        store.edit { prefs -> write(prefs, transform(read(prefs))) }
    }

    private companion object {
        val SEQUENCE = intPreferencesKey("sequence")
        val BOOT_COUNT = intPreferencesKey("boot_count")
        val INITIAL_SCAN_DONE_MS = longPreferencesKey("initial_scan_done_ms")
        val LAST_FULL_RECONCILE_MS = longPreferencesKey("last_full_reconcile_ms")
        val FIRST_SCAN_PAUSED_MS = longPreferencesKey("first_scan_paused_ms")
        val FIRST_SCAN_STARTED_MS = longPreferencesKey("first_scan_started_ms")
        val ANALYZER_VERSION = intPreferencesKey("analyzer_version")
        val TRACKER_STEP_STOPPED_MS = longPreferencesKey("tracker_step_stopped_ms")

        fun read(prefs: Preferences) =
            ScanCursor(
                sequence = prefs[SEQUENCE],
                bootCount = prefs[BOOT_COUNT],
                initialScanDoneMs = prefs[INITIAL_SCAN_DONE_MS],
                lastFullReconcileMs = prefs[LAST_FULL_RECONCILE_MS],
                firstScanPausedMs = prefs[FIRST_SCAN_PAUSED_MS],
                analyzerVersion = prefs[ANALYZER_VERSION],
                trackerStepStoppedMs = prefs[TRACKER_STEP_STOPPED_MS],
                firstScanStartedMs = prefs[FIRST_SCAN_STARTED_MS],
            )

        fun write(
            prefs: MutablePreferences,
            c: ScanCursor,
        ) {
            prefs.put(SEQUENCE, c.sequence)
            prefs.put(BOOT_COUNT, c.bootCount)
            prefs.put(INITIAL_SCAN_DONE_MS, c.initialScanDoneMs)
            prefs.put(LAST_FULL_RECONCILE_MS, c.lastFullReconcileMs)
            prefs.put(FIRST_SCAN_PAUSED_MS, c.firstScanPausedMs)
            prefs.put(ANALYZER_VERSION, c.analyzerVersion)
            prefs.put(TRACKER_STEP_STOPPED_MS, c.trackerStepStoppedMs)
            prefs.put(FIRST_SCAN_STARTED_MS, c.firstScanStartedMs)
        }

        fun <T> MutablePreferences.put(
            key: Preferences.Key<T>,
            value: T?,
        ) {
            if (value == null) remove(key) else this[key] = value
        }
    }
}
