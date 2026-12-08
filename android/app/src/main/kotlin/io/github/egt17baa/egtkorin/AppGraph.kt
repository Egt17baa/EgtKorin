// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.content.Context
import android.util.Log
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.preferencesDataStoreFile
import io.github.egt17baa.egtkorin.apps.DataStoreScanCursorStore
import io.github.egt17baa.egtkorin.apps.ScanCursorStore
import io.github.egt17baa.egtkorin.apps.TrackerSignatures
import io.github.egt17baa.egtkorin.apps.scanCursorDataStore
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.purgeExpired
import io.github.egt17baa.egtkorin.filter.FilterController
import io.github.egt17baa.egtkorin.filter.FilterStatus
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.FileListsStore
import io.github.egt17baa.egtkorin.lists.HttpsListsDownloader
import io.github.egt17baa.egtkorin.lists.ListsStore
import io.github.egt17baa.egtkorin.lists.ListsUpdater
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.lists.UpdateScheduler
import io.github.egt17baa.egtkorin.settings.DataStoreSettingsRepository
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manual dependency injection (spec v1 §8.6, no Hilt). The app builds exactly one, in
 * [EgtKorinApplication]: DataStore allows a single active store per file and process.
 * The database and the settings store are created on first use, off the startup path.
 */
class AppGraph(
    context: Context,
) {
    val appContext: Context = context.applicationContext

    /**
     * The process's only [NativeLoader]: the one [KorinNative] itself uses, since a native library is
     * loaded once per process. Never create another one in app code.
     */
    val nativeLoader: NativeLoader = KorinNative.loader

    val native: KorinNativeApi = KorinNative

    val settings: SettingsRepository by lazy {
        DataStoreSettingsRepository(
            PreferenceDataStoreFactory.create(
                // A corrupt file falls back to the defaults (filter off) instead of failing every read.
                corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
                scope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
                produceFile = { appContext.preferencesDataStoreFile(SETTINGS_FILE) },
            ),
        )
    }

    /** Where the installed-app scan stopped (`getChangedPackages` sequence, boot count), in its own DataStore. */
    val scanCursor: ScanCursorStore by lazy {
        DataStoreScanCursorStore(
            scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(SCAN_CURSOR_FILE)
            },
        )
    }

    val db: AppDatabase by lazy { AppDatabase.build(appContext) }

    /** The snapshot bundled in the APK (verified on the home screen; the first generation of [listsStore]). */
    val bundledLists: BundledLists by lazy { BundledLists(AndroidAssetSource(appContext.assets), native) }

    /** The project's tracker signatures, the APK asset `trackers.json` (read once, at most 1 MiB). */
    val trackerSignatures: TrackerSignatures by lazy { TrackerSignatures { appContext.assets.open(TRACKERS_ASSET) } }

    /** Generations of verified lists, in no-backup storage (spec §6.2, CRY-003). */
    val listsStore: ListsStore by lazy { FileListsStore(File(appContext.noBackupFilesDir, LISTS_DIR)) }

    /**
     * Told after every switch to a new generation of lists. Set by the running VPN service to reload the
     * filter in place; called on the updater's background thread.
     */
    @Volatile
    var listsListener: OnListsChanged? = null

    /** The process's only updater: it serialises every change to [listsStore]. */
    val listsUpdater: ListsUpdater by lazy {
        ListsUpdater(
            store = listsStore,
            http = HttpsListsDownloader(),
            native = native,
            clock = System::currentTimeMillis,
            bundled = bundledLists,
            onListsChanged = { active -> listsListener?.onListsChanged(active) },
        )
    }

    /** What the DNS filter is doing; written by the VPN service, read through [filter]. */
    val filterStatus = FilterStatus()

    /** The process's only filter controller (start, stop, pause, categories, exceptions). */
    val filter: FilterController by lazy { FilterController(appContext, this) }

    private val started = AtomicBoolean(false)
    private val background =
        CoroutineScope(
            SupervisorJob() +
                Dispatchers.IO +
                CoroutineExceptionHandler { _, e -> Log.w(TAG, "lists maintenance failed", e) },
        )

    /**
     * The filter restarted and found no installed lists (re-review N6): install the bundled snapshot if the
     * store allows it, then hand the filter whatever is installed now, also when nothing changed.
     */
    fun reinstallBundledLists() {
        background.launch {
            listsUpdater.installBundled()
            listsListener?.onListsChanged(listsStore.active())
        }
    }

    /**
     * Once per process, in the background: installs the bundled snapshot if it is newer than the stored
     * lists, purges the block log past its 7 days, and keeps the periodic update scheduled with the network
     * setting the user chose (the default, unmetered only, if the settings cannot be read).
     */
    fun startListsMaintenance() {
        if (!started.compareAndSet(false, true)) return
        background.launch { listsUpdater.installBundled() }
        // The block log's 7 days hold even if the filter is never turned on again (CRY-010).
        background.launch { db.blockEvents().purgeExpired(System.currentTimeMillis()) }
        background.launch {
            settings.settings
                .map { it.updateOnlyUnmetered }
                .catch { emit(Settings().updateOnlyUnmetered) }
                .distinctUntilChanged()
                .collect { UpdateScheduler.schedule(appContext, it) }
        }
    }

    private companion object {
        const val SETTINGS_FILE = "settings"
        const val SCAN_CURSOR_FILE = "app_scan"
        const val LISTS_DIR = "lists"
        const val TRACKERS_ASSET = "trackers.json"
        const val TAG = "EgtKorin"
    }
}
