// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * The 1 to 2 and 2 to 3 migrations, on a real SQLite file created with the DDL Room 2.8.5 generated for version 1 and
 * the DDL of the 1 to 2 migration (the schema is not exported, so it is written out here). Opening it through
 * [AppDatabase.build] makes Room validate the migrated schema against the entities.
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

    private fun createVersion1() = createVersion(1)

    /** Version [version] (1 or 2) as the released DDL left it, with one block event and one exception. */
    private fun createVersion(version: Int) {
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
            if (version >= 2) createVersion2Tables(it)
            it.version = version
        }
    }

    /** The two tables of the 1 to 2 migration, as its DDL wrote them, with one trusted app. */
    private fun createVersion2Tables(sqlite: SQLiteDatabase) {
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `app_scan_results` (" +
                "`packageName` TEXT NOT NULL, `label` TEXT NOT NULL, `versionName` TEXT, " +
                "`versionCode` INTEGER NOT NULL, `lastUpdateTime` INTEGER NOT NULL, " +
                "`pathsKey` TEXT NOT NULL, `files` TEXT NOT NULL, `system` INTEGER NOT NULL, " +
                "`fullAnalysis` INTEGER NOT NULL, `status` TEXT NOT NULL, `failure` TEXT, " +
                "`verdict` TEXT NOT NULL, `reasons` TEXT NOT NULL, `trackers` TEXT NOT NULL, " +
                "`trackerIssues` TEXT NOT NULL, `signingDigest` TEXT, `hashesListAtUnix` INTEGER, " +
                "`scannedAtMs` INTEGER NOT NULL, PRIMARY KEY(`packageName`))",
        )
        sqlite.execSQL(
            "CREATE TABLE IF NOT EXISTS `trusted_apps` (" +
                "`packageName` TEXT NOT NULL, `signingDigest` TEXT NOT NULL, `addedMs` INTEGER NOT NULL, " +
                "PRIMARY KEY(`packageName`))",
        )
        sqlite.insert(
            "trusted_apps",
            null,
            ContentValues().apply {
                put("packageName", "t.app")
                put("signingDigest", "d")
                put("addedMs", 3L)
            },
        )
    }

    /** One version-2 app row, as the version-2 app wrote it. */
    private fun insertVersion2App(
        packageName: String,
        verdict: String,
        status: String = "COMPLETE",
        trackerIssues: String = "[]",
    ) {
        val sqlite = SQLiteDatabase.openDatabase(context.getDatabasePath(AppDatabase.NAME).path, null, 0)
        sqlite.use {
            it.insertOrThrow(
                "app_scan_results",
                null,
                ContentValues().apply {
                    put("packageName", packageName)
                    put("label", packageName)
                    putNull("versionName")
                    put("versionCode", 1L)
                    put("lastUpdateTime", 5L)
                    put("pathsKey", "/data/app/$packageName/base.apk")
                    put("files", "[]")
                    put("system", 0)
                    put("fullAnalysis", 1)
                    put("status", status)
                    putNull("failure")
                    put("verdict", verdict)
                    put("reasons", "[]")
                    put("trackers", "[]")
                    put("trackerIssues", trackerIssues)
                    putNull("signingDigest")
                    put("hashesListAtUnix", 100L)
                    put("scannedAtMs", 9L)
                },
            )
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

    @Test
    fun `migration_2_3_backfills_alerted_kind_from_verdict - what version 2 had alerted counts as published`() =
        runBlocking {
            createVersion(2)
            for (verdict in AppVerdict.entries) insertVersion2App("p.${verdict.name}", verdict.name)
            // Task 2's rows: the hash verdict stored, the trackers still pending (PARTIAL, ["pending"]).
            insertVersion2App("pending.high", "HIGH", status = "PARTIAL", trackerIssues = "[\"pending\"]")
            insertVersion2App("pending.low", "LOW", status = "PARTIAL", trackerIssues = "[\"pending\"]")

            val database = AppDatabase.build(context).also { db = it }
            val rows = database.appScans().all().associateBy { it.packageName }

            for (verdict in AppVerdict.entries) {
                val expected =
                    when (verdict) {
                        AppVerdict.KNOWN_MALWARE -> "KNOWN_MALWARE"
                        AppVerdict.HIGH -> "HIGH_RISK"
                        else -> null
                    }
                val row = rows.getValue("p.${verdict.name}")
                assertEquals(verdict.name, expected, row.alertedKind)
                assertEquals(verdict, row.verdict)
                assertEquals(ScanStatus.COMPLETE, row.status)
            }
            // Nothing but the mark changes: a pending row stays PARTIAL with its trackers pending, never HASHED.
            val pendingHigh = rows.getValue("pending.high")
            assertEquals("HIGH_RISK", pendingHigh.alertedKind)
            assertEquals(ScanStatus.PARTIAL, pendingHigh.status)
            assertEquals(listOf("pending"), pendingHigh.trackerIssues)
            val pendingLow = rows.getValue("pending.low")
            assertNull(pendingLow.alertedKind)
            assertEquals(ScanStatus.PARTIAL, pendingLow.status)
            assertEquals(listOf("pending"), pendingLow.trackerIssues)
            assertEquals(AppVerdict.entries.size + 2, rows.size)
        }

    @Test
    fun `migration_2_3_creates_empty_file_quarantine_restored_tables - and they work, version 2 rows stay`() =
        runBlocking {
            createVersion(2)
            insertVersion2App("a.app", "LOW")

            val database = AppDatabase.build(context).also { db = it }

            assertTrue(database.fileScans().all().isEmpty())
            assertTrue(
                database
                    .quarantine()
                    .observeAll()
                    .first()
                    .isEmpty(),
            )
            assertNull(database.restoredFiles().get("/s/a"))
            database.fileScans().upsert(fileRow("/s/a"))
            database.quarantine().upsert(quarantineRow("q"))
            database.restoredFiles().put(RestoredFileEntity("/s/a", "ab".repeat(32), 1))
            assertEquals(fileRow("/s/a"), database.fileScans().get("/s/a"))
            assertEquals(quarantineRow("q"), database.quarantine().get("q"))
            assertEquals(RestoredFileEntity("/s/a", "ab".repeat(32), 1), database.restoredFiles().get("/s/a"))
            assertEquals(listOf("a.app"), database.appScans().all().map { it.packageName })
            assertEquals(TrustedAppEntity("t.app", "d", 3), database.trustedApps().get("t.app"))
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), database.allowedDomains().all().first())
            assertEquals(
                1,
                database
                    .blockEvents()
                    .recent(10)
                    .first()
                    .size,
            )
        }

    @Test
    fun `migration_1_3_runs_both - version 1 rows kept, every later table created empty and usable`() =
        runBlocking {
            createVersion1()

            val database = AppDatabase.build(context).also { db = it }

            assertEquals(
                "ads.example",
                database
                    .blockEvents()
                    .recent(10)
                    .first()
                    .single()
                    .domain,
            )
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), database.allowedDomains().all().first())
            assertTrue(database.appScans().all().isEmpty())
            assertTrue(database.fileScans().all().isEmpty())
            assertTrue(database.quarantine().inState(QuarantineState.entries).isEmpty())
            database.fileScans().upsert(fileRow("/s/b"))
            database.fileScans().setAlerted("/s/b", "KNOWN_MALWARE")
            assertEquals("KNOWN_MALWARE", database.fileScans().get("/s/b")?.alertedKind)
            assertEquals(3, database.openHelper.readableDatabase.version)
        }
}
