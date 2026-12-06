// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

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

    private fun <T> withRepository(block: suspend (SettingsRepository) -> T): T {
        return withStore { block(DataStoreSettingsRepository(it)) }
    }

    @Test
    fun `settings_defaults_match_spec - a fresh install has the spec defaults`() {
        val settings = withRepository { it.settings.first() }

        assertEquals(Settings(), settings)
        assertEquals(false, settings.filterEnabled)
        assertEquals(0L, settings.pausedUntilMs)
        assertEquals(Upstream.QUAD9, settings.upstream)
        assertEquals(FilterCategory.entries.toSet(), settings.categories)
        assertEquals(true, settings.updateOnlyUnmetered)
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
}
