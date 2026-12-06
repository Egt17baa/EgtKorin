// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.content.Context
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.preferencesDataStoreFile
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.settings.DataStoreSettingsRepository
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * Manual dependency injection (spec v1 §8.6, no Hilt). The app builds exactly one, in
 * [EgtKorinApplication]: DataStore allows a single active store per file and process.
 * The database and the settings store are created on first use, off the startup path.
 */
class AppGraph(
    context: Context,
) {
    private val appContext: Context = context.applicationContext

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

    val db: AppDatabase by lazy { AppDatabase.build(appContext) }

    private companion object {
        const val SETTINGS_FILE = "settings"
    }
}
