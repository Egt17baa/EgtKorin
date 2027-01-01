// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.preferencesOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SettingsRepositoryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val file: File by lazy { File(tmp.root, "settings.preferences_pb") }

    /** Runs [block] on a store over [file]; the store is closed afterwards, so a later one can reopen the file. */
    private fun <T> withStore(block: suspend (DataStore<Preferences>) -> T): T {
        val job = SupervisorJob()
        return try {
            val store = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
            runBlocking { block(store) }
        } finally {
            // Wait for the store to release the file: DataStore refuses two active stores on one file.
            runBlocking { job.cancelAndJoin() }
        }
    }

    private fun <T> withRepository(block: suspend (SettingsRepository) -> T): T =
        withStore { store -> block(DataStoreSettingsRepository(store)) }

    @Test
    fun `settings_defaults_match_spec - a fresh install has the spec defaults`() {
        val settings = withRepository { it.settings.first() }

        assertEquals(Settings(), settings)
        assertEquals(false, settings.filterEnabled)
        assertEquals(0L, settings.pausedUntilMs)
        assertEquals(Upstream.QUAD9, settings.upstream)
        assertEquals(FilterCategory.entries.toSet(), settings.categories)
        assertEquals(true, settings.updateOnlyUnmetered)
        assertEquals(false, settings.filterNoticeAccepted)
    }

    @Test
    fun `settings_defaults_scan_off_and_no_system_apps - app scanning is opt-in`() {
        val settings = withRepository { it.settings.first() }

        assertEquals(false, settings.appScanEnabled)
        assertEquals(false, settings.scanSystemApps)
    }

    @Test
    fun `settings_defaults_files_off_realtime_on - the file module comes off, its watch on for when it is turned on`() {
        val settings = withRepository { it.settings.first() }

        assertEquals(false, settings.filesEnabled)
        assertEquals(true, settings.realtimeWatch)
        assertEquals(false, Settings().filesEnabled)
        assertEquals(true, Settings().realtimeWatch)
    }

    @Test
    fun `settings_file_flags_persist - both file flags survive reopening the store`() {
        withRepository { repo -> repo.update { it.copy(filesEnabled = true, realtimeWatch = false) } }

        val settings = withRepository { it.settings.first() }

        assertEquals(true, settings.filesEnabled)
        assertEquals(false, settings.realtimeWatch)
    }

    @Test
    fun `settings_scan_flags_persist - both flags survive reopening the store`() {
        withRepository { repo -> repo.update { it.copy(appScanEnabled = true, scanSystemApps = true) } }

        val settings = withRepository { it.settings.first() }

        assertEquals(true, settings.appScanEnabled)
        assertEquals(true, settings.scanSystemApps)
        assertEquals(Settings(appScanEnabled = true, scanSystemApps = true), settings)
    }

    @Test
    fun `settings_update_persists - every field survives reopening the store`() {
        val changed =
            Settings(
                filterEnabled = true,
                pausedUntilMs = Long.MAX_VALUE,
                upstream = Upstream.OPERATOR,
                categories = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE),
                updateOnlyUnmetered = false,
                filterNoticeAccepted = true,
            )

        withRepository { repo ->
            repo.update { changed }
            assertEquals(changed, repo.settings.first())
        }

        assertEquals(changed, withRepository { it.settings.first() })
    }

    @Test
    fun `update transforms the current value`() {
        val settings =
            withRepository { repo ->
                repo.update { it.copy(filterEnabled = true) }
                repo.update { it.copy(categories = it.categories - FilterCategory.ADS) }
                repo.settings.first()
            }

        assertEquals(true, settings.filterEnabled)
        assertEquals(FilterCategory.entries.toSet() - FilterCategory.ADS, settings.categories)
        assertEquals(Upstream.QUAD9, settings.upstream)
    }

    @Test
    fun `an empty category set is kept, not reset to all`() {
        withRepository { repo -> repo.update { it.copy(categories = emptySet()) } }

        assertEquals(emptySet<FilterCategory>(), withRepository { it.settings.first() }.categories)
    }

    @Test
    fun `unknown stored names fall back to defaults instead of crashing`() {
        withStore { store ->
            store.edit {
                it[SettingsKeys.UPSTREAM] = "DOH_SOMEWHERE"
                it[SettingsKeys.CATEGORIES] = setOf("ADS", "GAMBLING")
            }
        }

        val settings = withRepository { it.settings.first() }

        assertEquals(Upstream.QUAD9, settings.upstream)
        assertEquals(setOf(FilterCategory.ADS), settings.categories)
    }

    @Test
    fun `an IOException yields the defaults and the flow keeps going after a retry`() =
        runTest {
            val store = FlakyStore(failures = 2, then = preferencesOf(SettingsKeys.FILTER_ENABLED to true))

            val seen = DataStoreSettingsRepository(store).settings.take(2).toList()

            // Defaults first (fail-safe: filter off), then the real value once the file reads again.
            assertEquals(listOf(Settings(), Settings(filterEnabled = true)), seen)
            assertEquals(3, store.reads)
        }

    @Test
    fun `stored never emits the defaults for a read error - the running filter is not turned off`() =
        runTest {
            val store = FlakyStore(failures = 2, then = preferencesOf(SettingsKeys.FILTER_ENABLED to true))

            val first = DataStoreSettingsRepository(store).stored.first()

            assertEquals(Settings(filterEnabled = true), first)
            assertEquals(3, store.reads)
        }

    @Test
    fun `any other exception is not swallowed`() =
        runTest {
            val store = FlakyStore(failures = 1, then = emptyPreferences(), error = { IllegalStateException("boom") })

            val thrown = runCatching { DataStoreSettingsRepository(store).settings.first() }.exceptionOrNull()

            assertTrue(thrown is IllegalStateException)
            assertEquals(1, store.reads)
        }

    @Test
    fun `the retry delay doubles from 1 s and is capped at 60 s`() {
        assertEquals(
            listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 32_000L, 60_000L, 60_000L),
            listOf(0L, 1L, 2L, 3L, 4L, 5L, 6L, Long.MAX_VALUE).map { DataStoreSettingsRepository.retryDelayMs(it) },
        )
    }
}

/** A store whose first [failures] reads throw [error]; later reads yield [then]. */
private class FlakyStore(
    private val failures: Int,
    private val then: Preferences,
    private val error: () -> Exception = { IOException("disk") },
) : DataStore<Preferences> {
    var reads = 0
        private set

    override val data: Flow<Preferences> =
        flow {
            reads++
            if (reads <= failures) throw error()
            emit(then)
        }

    override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
        throw UnsupportedOperationException("read-only in this test")
}
