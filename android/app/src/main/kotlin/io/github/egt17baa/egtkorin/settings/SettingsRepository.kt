// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.io.IOException

/** Persistent user settings. */
interface SettingsRepository {
    /** Current settings; emits again on every change. */
    val settings: Flow<Settings>

    /** Atomically replaces the settings with [transform] applied to the current ones. */
    suspend fun update(transform: (Settings) -> Settings)
}

/** Preference keys. Enums are stored by name; unknown names read back as the default. */
internal object SettingsKeys {
    val FILTER_ENABLED = booleanPreferencesKey("filter_enabled")
    val PAUSED_UNTIL_MS = longPreferencesKey("paused_until_ms")
    val UPSTREAM = stringPreferencesKey("upstream")
    val CATEGORIES = stringSetPreferencesKey("categories")
    val UPDATE_ONLY_UNMETERED = booleanPreferencesKey("update_only_unmetered")
}

/** [SettingsRepository] over a Preferences DataStore. DataStore allows one active store per file and process. */
class DataStoreSettingsRepository(
    private val store: DataStore<Preferences>,
) : SettingsRepository {
    override val settings: Flow<Settings> =
        store.data
            // An unreadable file means "defaults", never a crash; corruption is handled by the store's handler.
            .catch { e -> if (e is IOException) emit(emptyPreferences()) else throw e }
            .map { read(it) }
            .distinctUntilChanged()

    override suspend fun update(transform: (Settings) -> Settings) {
        store.edit { prefs -> write(prefs, transform(read(prefs))) }
    }

    private companion object {
        val defaults = Settings()

        fun read(prefs: Preferences): Settings =
            Settings(
                filterEnabled = prefs[SettingsKeys.FILTER_ENABLED] ?: defaults.filterEnabled,
                pausedUntilMs = (prefs[SettingsKeys.PAUSED_UNTIL_MS] ?: defaults.pausedUntilMs).coerceAtLeast(0),
                upstream = prefs[SettingsKeys.UPSTREAM]?.let { upstreamNamed(it) } ?: defaults.upstream,
                categories = prefs[SettingsKeys.CATEGORIES]?.let { categoriesNamed(it) } ?: defaults.categories,
                updateOnlyUnmetered = prefs[SettingsKeys.UPDATE_ONLY_UNMETERED] ?: defaults.updateOnlyUnmetered,
            )

        fun upstreamNamed(name: String): Upstream? = Upstream.entries.firstOrNull { it.name == name }

        /** Unknown names (say, from a newer version) are dropped. */
        fun categoriesNamed(names: Set<String>): Set<FilterCategory> {
            return FilterCategory.entries.filter { it.name in names }.toSet()
        }

        fun write(
            prefs: MutablePreferences,
            settings: Settings,
        ) {
            prefs[SettingsKeys.FILTER_ENABLED] = settings.filterEnabled
            prefs[SettingsKeys.PAUSED_UNTIL_MS] = settings.pausedUntilMs.coerceAtLeast(0)
            prefs[SettingsKeys.UPSTREAM] = settings.upstream.name
            prefs[SettingsKeys.CATEGORIES] = settings.categories.mapTo(mutableSetOf()) { it.name }
            prefs[SettingsKeys.UPDATE_ONLY_UNMETERED] = settings.updateOnlyUnmetered
        }
    }
}
