// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * The 1 to 2 migration, on a real SQLite file created with the DDL Room 2.8.5 generated for version 1 (the schema
 * is not exported, so it is written out here). Opening it through [AppDatabase.build] makes Room validate the
 * migrated schema against the entities.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MigrationTest {
    private val context = RuntimeEnvironment.getApplication()
    private var db: AppDatabase? = null

    @After
    fun close() {
        db?.close()
        context.deleteDatabase(AppDatabase.NAME)
    }

    private fun createVersion1() {
        context.deleteDatabase(AppDatabase.NAME)
        val file: File = context.getDatabasePath(AppDatabase.NAME)
        file.parentFile?.mkdirs()
        val sqlite = SQLiteDatabase.openOrCreateDatabase(file, null)
        sqlite.use {
            it.execSQL(
                "CREATE TABLE IF NOT EXISTS `block_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                    "`timeMs` INTEGER NOT NULL, `domain` TEXT NOT NULL, `category` TEXT NOT NULL, " +
                    "`appUid` INTEGER, `appLabel` TEXT)",
            )
            it.execSQL("CREATE INDEX IF NOT EXISTS `index_block_events_timeMs` ON `block_events` (`timeMs`)")
            it.execSQL(
                "CREATE TABLE IF NOT EXISTS `allowed_domains` (`domain` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                    "PRIMARY KEY(`domain`))",
            )
            it.execSQL("CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)")
            // Room checks the identity hash only for the current version; a migrated database gets the new one.
            it.execSQL("INSERT OR REPLACE INTO room_master_table (id, identity_hash) VALUES (42, 'version-1-hash')")
            it.insert(
                "block_events",
                null,
                ContentValues().apply {
                    put("timeMs", 1_700_000_000_000L)
                    put("domain", "ads.example")
                    put("category", "ADS")
                    put("appUid", 10_123)
                    put("appLabel", "Browser")
                },
            )
            it.insert(
                "allowed_domains",
                null,
                ContentValues().apply {
                    put("domain", "keep.example")
                    put("addedMs", 7L)
                },
            )
            it.version = 1
        }
    }

    @Test
    fun `migration_1_2_keeps_block_log_and_allowlist - the rows of version 1 are read back`() =
        runBlocking {
            createVersion1()

            val database = AppDatabase.build(context).also { db = it }

            val log = database.blockEvents().recent(10).first()
            assertEquals(1, log.size)
            assertEquals("ads.example", log[0].domain)
            assertEquals(FilterCategory.ADS, log[0].category)
            assertEquals(10_123, log[0].appUid)
            assertEquals("Browser", log[0].appLabel)
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), database.allowedDomains().all().first())
        }

    @Test
    fun `migration_1_2_creates_empty_scan_tables - and they work`() =
        runBlocking {
            createVersion1()

            val database = AppDatabase.build(context).also { db = it }

            assertTrue(database.appScans().all().isEmpty())
            assertTrue(
                database
                    .trustedApps()
                    .observeAll()
                    .first()
                    .isEmpty(),
            )
            database.trustedApps().trust(TrustedAppEntity("a.app", "d", 1))
            assertEquals("d", database.trustedApps().get("a.app")?.signingDigest)
        }
}
