// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import io.github.egt17baa.egtkorin.apps.WatchState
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

/**
 * The migrations from 1 to 2 up to 7 to 8, each on a real SQLite file created with the DDL Room 2.8.5
 * generated for version 1 and the DDL of the later migrations (versions 1 to 5 were never exported, so [OldDatabases]
 * writes them out; version 6 on is in `app/schemas`).
 * Opening it through [AppDatabase.build] makes Room validate the migrated schema against the entities.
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

    /** Version [version] (1, 2 or 3) as its DDL left it, with one block event and one exception. */
    private fun createVersion(version: Int) = OldDatabases.create(context, version)

    /** One version-2 app row, as the version-2 app wrote it. */
    private fun insertVersion2App(
        packageName: String,
        verdict: String,
        status: String = "COMPLETE",
        trackerIssues: String = "[]",
    ) = OldDatabases.insertVersion2App(context, packageName, verdict, status, trackerIssues)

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
    fun `migration_1_4_runs_all - version 1 rows kept, every later table created empty and usable`() =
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
            assertEquals(0, database.fileScans().get("/s/b")?.shortReads)
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    @Test
    fun `migration_3_4_adds_short_reads - a version 3 short read keeps every column and counts 0`() =
        runBlocking {
            createVersion(3)
            OldDatabases.insertVersion3ShortRead(context, "/s/short")

            val database = AppDatabase.build(context).also { db = it }

            val expected =
                fileRow("/s/short").copy(
                    sha256 = null,
                    verdict = FileVerdict.UNSCANNED,
                    status = FileStatus.FAILED,
                    issues = listOf("unreadable"),
                    hashesListAtUnix = null,
                    shortReads = 0,
                )
            assertEquals(expected, database.fileScans().get("/s/short"))
            database.fileScans().upsert(expected.copy(shortReads = 3))
            assertEquals(3, database.fileScans().get("/s/short")?.shortReads)
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), database.allowedDomains().all().first())
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    @Test
    fun `migration_4_5_adds_the_identity - a version 4 row keeps every column, its mark included, with no identity`() =
        runBlocking {
            createVersion(4)
            OldDatabases.insertVersion4Risk(context, "/s/risk")

            val database = AppDatabase.build(context).also { db = it }

            val expected = fileRow("/s/risk").copy(verdict = FileVerdict.RISK, alertedKind = "RISK")
            val migrated = database.fileScans().get("/s/risk")
            assertEquals(expected, migrated)
            assertNull(migrated?.dev)
            assertNull(migrated?.ctimeNs)
            assertEquals("a version 4 row is never skipped", false, migrated?.skippable)
            val identified = expected.copy(dev = 1, ino = 2, mtimeNs = 3, ctimeNs = 4, skippable = true)
            database.fileScans().upsert(identified)
            assertEquals(identified, database.fileScans().get("/s/risk"))
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), database.allowedDomains().all().first())
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    @Test
    fun `migration_4_5_adds_first_install_time - a version 4 app row keeps its mark, with no install time`() =
        runBlocking {
            createVersion(4)
            OldDatabases.insertVersion2App(context, "com.x", "KNOWN_MALWARE")
            OldDatabases.markApp(context, "com.x", "KNOWN_MALWARE")

            val database = AppDatabase.build(context).also { db = it }

            val migrated = database.appScans().get("com.x")
            assertEquals("KNOWN_MALWARE", migrated?.alertedKind)
            assertNull(migrated?.firstInstallTime)
            database.appScans().upsert(migrated!!.copy(firstInstallTime = 7))
            assertEquals(7L, database.appScans().get("com.x")?.firstInstallTime)
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    @Test
    fun `migration_4_5_tells_the_restore_reason - from the result row of the same path and hash, else unknown`() =
        runBlocking {
            createVersion(4)
            OldDatabases.insertVersion4Risk(context, "/s/risk")
            OldDatabases.insertRestored(context, "/s/risk", "AB".repeat(32))
            OldDatabases.insertRestored(context, "/s/other", "cd".repeat(32))

            val database = AppDatabase.build(context).also { db = it }

            val risk = database.restoredFiles().get("/s/risk")
            assertEquals(RestoredFileEntity("/s/risk", "AB".repeat(32), 3, QuarantineReason.RISK_BY_USER), risk)
            assertNull(database.restoredFiles().get("/s/other")?.reason)
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    /**
     * Review F-M2: a known match is told only from a row matched with a list from before the restore. A row matched
     * with a newer list may be a restored risk that the old bug (I4) made a known match: its reason is unknown (null),
     * which exempts no known match.
     */
    @Test
    fun `migration_4_5_tells_a_known_match_only_from_a_list_older_than_the_restore`() =
        runBlocking {
            createVersion(4)
            // restoredMs = 3: a list of 0 s is older, one of 100 s newer.
            OldDatabases.insertVersion4Risk(context, "/s/old", verdict = "KNOWN_MALWARE", listAtUnix = 0L)
            OldDatabases.insertVersion4Risk(context, "/s/new", verdict = "KNOWN_MALWARE", listAtUnix = 100L)
            OldDatabases.insertRestored(context, "/s/old", "ab".repeat(32))
            OldDatabases.insertRestored(context, "/s/new", "ab".repeat(32))

            val database = AppDatabase.build(context).also { db = it }

            assertEquals(QuarantineReason.KNOWN_MALWARE, database.restoredFiles().get("/s/old")?.reason)
            assertNull(database.restoredFiles().get("/s/new")?.reason)
        }

    @Test
    fun `migration_3_5_runs_both - a version 3 row reaches version 5 with no identity`() =
        runBlocking {
            createVersion(3)
            OldDatabases.insertVersion3ShortRead(context, "/s/short")

            val database = AppDatabase.build(context).also { db = it }

            val migrated = database.fileScans().get("/s/short")
            assertEquals("unreadable", migrated?.issues?.single())
            assertEquals(0, migrated?.shortReads)
            assertNull(migrated?.dev)
            assertNull(migrated?.ino)
            assertNull(migrated?.mtimeNs)
            assertNull(migrated?.ctimeNs)
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    /**
     * Lane D step 0: version 5 to 6. A version-5 database with real rows (a whole container with its identity and
     * alert mark, a risky app, a restore, three exceptions) keeps every row and every column; each exception gets
     * exactly ads and trackers (what a version-5 exception let through, AllowEntry.user), never phishing or malware;
     * the new table of container entry hashes is there and empty, so no container is rematched without a read.
     */
    @Test
    fun `migration_5_6_keeps_every_row - exceptions get ads and trackers, the entry hashes table is empty`() =
        runBlocking {
            createVersion(5)
            OldDatabases.insertVersion5Container(context, "/s/c.zip")
            OldDatabases.insertVersion4Risk(context, "/s/risk")
            OldDatabases.insertVersion2App(context, "com.x", "KNOWN_MALWARE")
            OldDatabases.markApp(context, "com.x", "KNOWN_MALWARE")
            OldDatabases.insertRestored(context, "/s/r", "ef".repeat(32))
            OldDatabases.insertAllowed(context, "a.example", 1)
            OldDatabases.insertAllowed(context, "z.example", 2)

            val database = AppDatabase.build(context).also { db = it }

            val container =
                fileRow("/s/c.zip").copy(
                    size = 2_048,
                    sha256 = "cd".repeat(32),
                    verdict = FileVerdict.RISK,
                    findings = listOf(FileFinding("embedded_apk", "a/b.apk")),
                    entries = 3,
                    alertedKind = "RISK",
                    dev = 1,
                    ino = 2,
                    mtimeNs = 3,
                    ctimeNs = 4,
                    skippable = true,
                )
            assertEquals(container, database.fileScans().get("/s/c.zip"))
            assertEquals(
                fileRow("/s/risk").copy(verdict = FileVerdict.RISK, alertedKind = "RISK"),
                database.fileScans().get("/s/risk"),
            )
            assertEquals("KNOWN_MALWARE", database.appScans().get("com.x")?.alertedKind)
            assertEquals(RestoredFileEntity("/s/r", "ef".repeat(32), 3), database.restoredFiles().get("/s/r"))
            assertEquals(
                1,
                database
                    .blockEvents()
                    .recent(10)
                    .first()
                    .size,
            )
            val adsAndTrackers = setOf(FilterCategory.ADS, FilterCategory.TRACKERS)
            assertEquals(
                listOf(
                    AllowedDomainEntity("a.example", 1, adsAndTrackers),
                    AllowedDomainEntity("keep.example", 7, adsAndTrackers),
                    AllowedDomainEntity("z.example", 2, adsAndTrackers),
                ),
                database.allowedDomains().all().first(),
            )
            assertEquals(EntryHashesUsage(0, 0), database.fileEntryHashes().usage())
            assertNull(database.fileEntryHashes().hashesOf("/s/c.zip", "cd".repeat(32)))
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    /** The migrated table and column work as on a fresh install (the DAO tests): stored, read back, cascaded. */
    @Test
    fun `migration_5_6_new_table_and_column_work - entries stored for a migrated row, categories widened`() =
        runBlocking {
            createVersion(5)
            OldDatabases.insertVersion5Container(context, "/s/c.zip")

            val database = AppDatabase.build(context).also { db = it }

            val entries = database.fileEntryHashes()
            assertTrue(entries.storeComplete("/s/c.zip", "cd".repeat(32), listOf("01".repeat(32), "02".repeat(32))))
            assertEquals(2, entries.hashesOf("/s/c.zip", "cd".repeat(32))?.size)
            database.fileScans().delete(listOf("/s/c.zip"))
            assertEquals(EntryHashesUsage(0, 0), entries.usage())
            val all = FilterCategory.entries.toSet()
            database.allowedDomains().add(AllowedDomainEntity("keep.example", 8, all))
            assertEquals(listOf(AllowedDomainEntity("keep.example", 8, all)), database.allowedDomains().all().first())
        }

    @Test
    fun `migration_1_6_runs_all - a version 1 exception reaches version 6 with ads and trackers only`() =
        runBlocking {
            createVersion1()

            val database = AppDatabase.build(context).also { db = it }

            assertEquals(
                setOf(FilterCategory.ADS, FilterCategory.TRACKERS),
                database
                    .allowedDomains()
                    .all()
                    .first()
                    .single()
                    .categories,
            )
            assertEquals(EntryHashesUsage(0, 0), database.fileEntryHashes().usage())
            assertEquals(10, database.openHelper.readableDatabase.version)
        }

    /**
     * Version 6 to 7: one row in every table, each column set, read on disk before and after with no Room. Every column
     * of version 6 keeps its value, the alert marks too; the new ones say "not read, not compared, never worked out".
     */
    @Test
    fun `migration_6_7_keeps_every_row`() =
        runBlocking {
            createVersion(6)
            OldDatabases.fillVersion6(context)
            val before = OldDatabases.dump(context)
            before.forEach { (table, rows) -> assertEquals(table, 1, rows.size) }

            val database = AppDatabase.build(context).also { db = it }
            val app = checkNotNull(database.appScans().get("com.example.x"))
            val file = checkNotNull(database.fileScans().get("/s/a.apk"))
            assertEquals(10, database.openHelper.readableDatabase.version)
            database.close()

            val nothingYet =
                mapOf(
                    "watchLevel" to null,
                    "watchState" to "PENDING",
                    "monitoringMark" to null,
                    "pairValues" to null,
                    "stalkerwareMatch" to null,
                    "stalkerwareListAtUnix" to null,
                    "trackersVersion" to null,
                )
            val added =
                mapOf("app_scan_results" to nothingYet, "file_scan_results" to mapOf("stalkerwareListAtUnix" to null))
            val expected = before.mapValues { (table, rows) -> rows.map { it + added[table].orEmpty() } }
            assertEquals(expected, OldDatabases.dump(context))

            assertEquals("KNOWN_MALWARE", app.alertedKind)
            assertEquals(WatchState.PENDING, app.watchState)
            assertNull(app.watchLevel)
            assertNull(app.monitoringMark)
            assertNull(app.pairValues)
            assertNull(app.stalkerwareMatch)
            assertNull(app.stalkerwareListAtUnix)
            assertEquals("RISK", file.alertedKind)
            assertNull(file.stalkerwareListAtUnix)
        }

    /** Version 7 to 8: one row in every table, on disk before and after with no Room, and the two new indices. */
    @Test
    fun `migration_7_8_adds_two_indices_and_changes_no_row`() =
        runBlocking {
            createVersion(7)
            OldDatabases.fillVersion6(context)
            val before = OldDatabases.dump(context)
            before.forEach { (table, rows) -> assertEquals(table, 1, rows.size) }
            assertTrue(OldDatabases.indices(context, "file_scan_results").isEmpty())

            val database = AppDatabase.build(context).also { db = it }
            assertEquals(10, database.openHelper.readableDatabase.version)
            database.close()

            val versionUnknown = mapOf("app_scan_results" to mapOf("trackersVersion" to null))
            val expected = before.mapValues { (table, rows) -> rows.map { it + versionUnknown[table].orEmpty() } }
            assertEquals(expected, OldDatabases.dump(context))
            val groups = "verdict,status,issues,apkReasons,analyzerVersion,hashesListAtUnix,path"
            val added = mapOf("file_scan_results_groups" to groups, "file_scan_results_alerted" to "alertedKind")
            assertEquals(added, OldDatabases.indices(context, "file_scan_results"))
        }

    /** Version 8 to 9: one row in every table; the new column says «not known», and nothing else changes. */
    @Test
    fun `migration_8_9_keeps_every_row - no app row knows its trackers' analyzer`() =
        runBlocking {
            createVersion(8)
            OldDatabases.fillVersion6(context)
            val before = OldDatabases.dump(context)
            before.forEach { (table, rows) -> assertEquals(table, 1, rows.size) }

            val database = AppDatabase.build(context).also { db = it }
            assertNull(checkNotNull(database.appScans().get("com.example.x")).trackersVersion)
            assertEquals(10, database.openHelper.readableDatabase.version)
            database.close()

            val added = mapOf("app_scan_results" to mapOf("trackersVersion" to null))
            val expected = before.mapValues { (table, rows) -> rows.map { it + added[table].orEmpty() } }
            assertEquals(expected, OldDatabases.dump(context))
        }

    /** Version 9 to 10: one row in every table stays as it was, and no file has been read in part yet. */
    @Test
    fun `migration_9_10_keeps_every_row - and no large file is half read`() =
        runBlocking {
            createVersion(9)
            OldDatabases.fillVersion6(context)
            val before = OldDatabases.dump(context)
            before.forEach { (table, rows) -> assertEquals(table, 1, rows.size) }

            val database = AppDatabase.build(context).also { db = it }
            assertEquals(10, database.openHelper.readableDatabase.version)
            val dao = database.fileEntryHashes()
            assertEquals(emptyList<String>(), dao.halfRead())
            assertNull(dao.progressOf("/s/a.apk"))
            database.close()
            assertEquals(before, OldDatabases.dump(context))

            val again = AppDatabase.build(context).also { db = it }
            val progress = LargeFileProgressEntity("/s/a.apk", 5, "3:x", 2, 6_000, 1, true, 0, 2, 7_000)
            val row = checkNotNull(again.fileScans().get("/s/a.apk"))
            again.fileEntryHashes().writeRow(row, null, progress)
            assertEquals(progress, again.fileEntryHashes().progressOf("/s/a.apk"))
            again.fileScans().delete(listOf("/s/a.apk"))
            assertNull("gone with its row", again.fileEntryHashes().progressOf("/s/a.apk"))
        }

    @Test
    fun `migration_1_10_runs_all`() =
        runBlocking {
            createVersion1()

            val database = AppDatabase.build(context).also { db = it }

            val kept = database.allowedDomains().all().first()
            assertEquals(listOf(AllowedDomainEntity("keep.example", 7)), kept)
            assertTrue(database.appScans().all().isEmpty())
            val listed = fileRow("/s/a").copy(stalkerwareListAtUnix = 100)
            database.fileScans().upsert(listed)
            assertEquals(listed, database.fileScans().get("/s/a"))
            assertEquals(10, database.openHelper.readableDatabase.version)
        }
}
