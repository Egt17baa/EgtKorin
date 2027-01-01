// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.retryWhen
import java.io.IOException

/** Persistent user settings. */
interface SettingsRepository {
    /** Current settings; emits again on every change. */
    val settings: Flow<Settings>

    /**
     * Like [settings], but a read error is never turned into the defaults: it is retried quietly and only
     * what is stored is emitted. For the running filter, where a default "off" would stop it (final review
     * M5); screens use [settings], which fails safe.
     */
    val stored: Flow<Settings> get() = settings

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
    val APP_SCAN_ENABLED = booleanPreferencesKey("app_scan_enabled")
    val SCAN_SYSTEM_APPS = booleanPreferencesKey("scan_system_apps")
    val FILES_ENABLED = booleanPreferencesKey("files_enabled")
    val REALTIME_WATCH = booleanPreferencesKey("realtime_watch")
    val FILTER_NOTICE_ACCEPTED = booleanPreferencesKey("filter_notice_accepted")
}

/** [SettingsRepository] over a Preferences DataStore. DataStore allows one active store per file and process. */
class DataStoreSettingsRepository(
    private val store: DataStore<Preferences>,
) : SettingsRepository {
    /**
     * Never ends on an [IOException]: an unreadable file yields the defaults (filter off, fail-safe) and the
     * store is read again after a backoff (1 s doubling up to 60 s), so a long-lived collector keeps getting
     * changes once the file reads again. Any other exception is rethrown. Corruption is the store's handler's job.
     */
    override val settings: Flow<Settings> =
        store.data
            .retryWhen { cause, attempt ->
                if (cause is IOException) {
                    emit(emptyPreferences())
                    delay(retryDelayMs(attempt))
                    true
                } else {
                    false
                }
            }.map { read(it) }
            .distinctUntilChanged()

    override val stored: Flow<Settings> =
        store.data
            .retryQuietly(::retryDelayMs)
            .map { read(it) }
            .distinctUntilChanged()

    override suspend fun update(transform: (Settings) -> Settings) {
        store.edit { prefs -> write(prefs, transform(read(prefs))) }
    }

    internal companion object {
        private const val BASE_DELAY_MS = 1_000L
        private const val MAX_DELAY_MS = 60_000L
        private const val MAX_SHIFT = 6L

        /** 1 s, 2 s, 4 s ... capped at 60 s. */
        fun retryDelayMs(attempt: Long) = minOf(MAX_DELAY_MS, BASE_DELAY_MS shl minOf(attempt, MAX_SHIFT).toInt())

        private val defaults = Settings()

        private fun read(prefs: Preferences): Settings =
            Settings(
                filterEnabled = prefs[SettingsKeys.FILTER_ENABLED] ?: defaults.filterEnabled,
                pausedUntilMs = (prefs[SettingsKeys.PAUSED_UNTIL_MS] ?: defaults.pausedUntilMs).coerceAtLeast(0),
                upstream = prefs[SettingsKeys.UPSTREAM]?.let { upstreamNamed(it) } ?: defaults.upstream,
                categories = prefs[SettingsKeys.CATEGORIES]?.let { categoriesNamed(it) } ?: defaults.categories,
                updateOnlyUnmetered = prefs[SettingsKeys.UPDATE_ONLY_UNMETERED] ?: defaults.updateOnlyUnmetered,
                appScanEnabled = prefs[SettingsKeys.APP_SCAN_ENABLED] ?: defaults.appScanEnabled,
                scanSystemApps = prefs[SettingsKeys.SCAN_SYSTEM_APPS] ?: defaults.scanSystemApps,
                filesEnabled = prefs[SettingsKeys.FILES_ENABLED] ?: defaults.filesEnabled,
                realtimeWatch = prefs[SettingsKeys.REALTIME_WATCH] ?: defaults.realtimeWatch,
                filterNoticeAccepted = prefs[SettingsKeys.FILTER_NOTICE_ACCEPTED] ?: defaults.filterNoticeAccepted,
            )

        private fun upstreamNamed(name: String): Upstream? = Upstream.entries.firstOrNull { it.name == name }

        /** Unknown names (say, from a newer version) are dropped. */
        private fun categoriesNamed(names: Set<String>) = FilterCategory.entries.filter { it.name in names }.toSet()

        private fun write(
            prefs: MutablePreferences,
            settings: Settings,
        ) {
            prefs[SettingsKeys.FILTER_ENABLED] = settings.filterEnabled
            prefs[SettingsKeys.PAUSED_UNTIL_MS] = settings.pausedUntilMs.coerceAtLeast(0)
            prefs[SettingsKeys.UPSTREAM] = settings.upstream.name
            prefs[SettingsKeys.CATEGORIES] = settings.categories.mapTo(mutableSetOf()) { it.name }
            prefs[SettingsKeys.UPDATE_ONLY_UNMETERED] = settings.updateOnlyUnmetered
            prefs[SettingsKeys.APP_SCAN_ENABLED] = settings.appScanEnabled
            prefs[SettingsKeys.SCAN_SYSTEM_APPS] = settings.scanSystemApps
            prefs[SettingsKeys.FILES_ENABLED] = settings.filesEnabled
            prefs[SettingsKeys.REALTIME_WATCH] = settings.realtimeWatch
            prefs[SettingsKeys.FILTER_NOTICE_ACCEPTED] = settings.filterNoticeAccepted
        }
    }
}
