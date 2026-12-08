// SPDX-License-Identifier: Apache-2.0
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
 */
data class ScanCursor(
    val sequence: Int? = null,
    val bootCount: Int? = null,
    val initialScanDoneMs: Long? = null,
    val lastFullReconcileMs: Long? = null,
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

        fun read(prefs: Preferences) =
            ScanCursor(
                sequence = prefs[SEQUENCE],
                bootCount = prefs[BOOT_COUNT],
                initialScanDoneMs = prefs[INITIAL_SCAN_DONE_MS],
                lastFullReconcileMs = prefs[LAST_FULL_RECONCILE_MS],
            )

        fun write(
            prefs: MutablePreferences,
            c: ScanCursor,
        ) {
            prefs.put(SEQUENCE, c.sequence)
            prefs.put(BOOT_COUNT, c.bootCount)
            prefs.put(INITIAL_SCAN_DONE_MS, c.initialScanDoneMs)
            prefs.put(LAST_FULL_RECONCILE_MS, c.lastFullReconcileMs)
        }

        fun <T> MutablePreferences.put(
            key: Preferences.Key<T>,
            value: T?,
        ) {
            if (value == null) remove(key) else this[key] = value
        }
    }
}
