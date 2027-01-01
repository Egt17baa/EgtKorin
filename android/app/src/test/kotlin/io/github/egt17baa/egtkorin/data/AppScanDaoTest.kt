// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppScanDaoTest {
    private lateinit var db: AppDatabase

    @Before
    fun open() {
        db =
            Room
                .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                .allowMainThreadQueries()
                .build()
    }

    @After
    fun close() = db.close()

    private fun result(
        pkg: String,
        hashesAt: Long? = 100,
        label: String = pkg,
    ) = AppScanResultEntity(
        packageName = pkg,
        label = label,
        versionName = "1.0",
        versionCode = 1,
        lastUpdateTime = 5,
        pathsKey = "/data/app/$pkg/base.apk",
        files = listOf(ScannedFile("base.apk", "ab".repeat(32), known = false, issue = null)),
        system = false,
        fullAnalysis = true,
        status = ScanStatus.COMPLETE,
        failure = null,
        verdict = AppVerdict.LOW,
        reasons = emptyList(),
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = null,
        hashesListAtUnix = hashesAt,
        scannedAtMs = 9,
    )

    @Test
    fun `upsert_replaces_by_package - a second upsert overwrites the row, no duplicate`() =
        runBlocking {
            val dao = db.appScans()
            dao.upsert(result("a.app"))
            dao.upsert(result("a.app").copy(verdict = AppVerdict.HIGH, versionCode = 2))

            val all = dao.all()
            assertEquals(1, all.size)
            assertEquals(AppVerdict.HIGH, all[0].verdict)
            assertEquals(2L, dao.get("a.app")?.versionCode)
            assertEquals(all, dao.observeAll().first())
            assertEquals(all[0], dao.observe("a.app").first())
            assertNull(dao.observe("missing").first())
        }

    @Test
    fun `set_trackers_writes_only_its_columns - verdict, files and alert mark stay as stored`() =
        runBlocking {
            val dao = db.appScans()
            val stored =
                result("a.app").copy(
                    status = ScanStatus.HASHED,
                    failure = ScanFailure.TIME_LIMIT,
                    verdict = AppVerdict.KNOWN_MALWARE,
                    files = listOf(ScannedFile("base.apk", "cd".repeat(32), known = true, issue = null)),
                    reasons = listOf("ACCESSIBILITY"),
                    signingDigest = "ef".repeat(32),
                    alertedKind = "KNOWN_MALWARE",
                )
            dao.upsert(stored)
            dao.upsert(result("b.app"))

            dao.setTrackers(AppTrackerColumns("a.app", listOf("ads"), listOf("analyzer_died"), ScanStatus.PARTIAL, 4))

            val expected =
                stored.copy(
                    trackers = listOf("ads"),
                    trackerIssues = listOf("analyzer_died"),
                    status = ScanStatus.PARTIAL,
                    trackersVersion = 4,
                )
            assertEquals("every other column as stored", expected, dao.get("a.app"))
            assertEquals("another row untouched", result("b.app"), dao.get("b.app"))
        }

    @Test
    fun `set_watch_writes_only_its_columns - verdict, reasons and alert mark stay as stored`() =
        runBlocking {
            val dao = db.appScans()
            val high = result("a.app").copy(verdict = AppVerdict.HIGH)
            val stored = high.copy(reasons = listOf("SMS"), alertedKind = "HIGH_RISK")
            dao.upsert(stored)
            dao.upsert(result("b.app"))
            val values = listOf("0b".repeat(32), "0c".repeat(32))

            dao.setWatch("a.app", WatchLevel.CAPABLE, WatchState.UNKNOWN, MonitoringMark.CHILD, values)

            val expected =
                stored.copy(
                    watchLevel = WatchLevel.CAPABLE,
                    watchState = WatchState.UNKNOWN,
                    monitoringMark = MonitoringMark.CHILD,
                    pairValues = values,
                )
            assertEquals("every other column as stored", expected, dao.get("a.app"))
            assertEquals("another row untouched", result("b.app"), dao.get("b.app"))

            dao.setWatch("a.app", null, WatchState.PENDING, null, null)
            assertEquals(stored.copy(watchState = WatchState.PENDING), dao.get("a.app"))
        }

    @Test
    fun `set_stalkerware_writes_only_its_columns - verdict, level and alert mark stay as stored`() =
        runBlocking {
            val dao = db.appScans()
            val stored = result("a.app").copy(verdict = AppVerdict.HIGH, alertedKind = "HIGH_RISK")
            dao.upsert(stored)
            dao.upsert(result("b.app"))
            val values = listOf("0b".repeat(32))

            dao.setStalkerware("a.app", StalkerwareMatch.NONE, 7, values)

            val compared = stored.copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = 7)
            assertEquals("every other column as stored", compared.copy(pairValues = values), dao.get("a.app"))
            assertEquals("another row untouched", result("b.app"), dao.get("b.app"))

            dao.setStalkerware("a.app", null, null, null)
            assertEquals("not compared, as such", stored, dao.get("a.app"))
        }

    @Test
    fun `delete_removes_only_named - the other packages stay`() =
        runBlocking {
            val dao = db.appScans()
            listOf("a", "b", "c").forEach { dao.upsert(result(it)) }

            dao.delete(listOf("a", "c", "unknown"))

            assertEquals(listOf("b"), dao.all().map { it.packageName })
            dao.delete(emptyList())
            assertEquals(listOf("b"), dao.all().map { it.packageName })
        }

    @Test
    fun `files_and_reasons_roundtrip - every field survives the JSON converters`() =
        runBlocking {
            val full =
                result("x.app").copy(
                    files =
                        listOf(
                            ScannedFile("base.apk", "cd".repeat(32), known = true, issue = null),
                            ScannedFile("split_config.apk", null, known = false, issue = "FILE_TOO_LARGE \"q\"\n"),
                        ),
                    reasons = listOf("DEX_LOADING", "ACCESSIBILITY"),
                    trackers = listOf("Firebase", "Ünï \\ cödé"),
                    trackerIssues = listOf("bad"),
                    versionName = null,
                    status = ScanStatus.PARTIAL,
                    failure = ScanFailure.TIME_LIMIT,
                    signingDigest = "ef".repeat(32),
                    system = true,
                )
            db.appScans().upsert(full)
            db.appScans().upsert(result("y.app").copy(files = emptyList()))

            assertEquals(full, db.appScans().get("x.app"))
            assertEquals(emptyList<ScannedFile>(), db.appScans().get("y.app")?.files)
        }

    @Test
    fun `corrupt_json_row_reads_as_unscanned - one corrupt cell breaks no query, its lists read empty`() =
        runBlocking {
            val dao = db.appScans()
            dao.upsert(result("good"))
            dao.upsert(result("bad"))
            db.openHelper.writableDatabase.execSQL(
                "UPDATE app_scan_results SET files = '{', reasons = 'x' WHERE packageName = 'bad'",
            )

            val all = dao.all().associateBy { it.packageName }
            assertEquals(result("good"), all["good"])
            assertEquals(emptyList<ScannedFile>(), all["bad"]?.files)
            assertEquals(emptyList<String>(), all["bad"]?.reasons)
            assertEquals(2, dao.observeAll().first().size)
        }

    @Test
    fun `trust_untrust - trust again replaces, untrust removes`() =
        runBlocking {
            val dao = db.trustedApps()
            dao.trust(TrustedAppEntity("a.app", "d1", addedMs = 1))
            dao.trust(TrustedAppEntity("b.app", "d2", addedMs = 2))
            dao.trust(TrustedAppEntity("a.app", "d3", addedMs = 3))

            assertEquals(TrustedAppEntity("a.app", "d3", 3), dao.get("a.app"))
            assertEquals(listOf("a.app", "b.app"), dao.observeAll().first().map { it.packageName })

            dao.untrust("a.app")

            assertNull(dao.get("a.app"))
            assertEquals(listOf("b.app"), dao.observeAll().first().map { it.packageName })
        }
}
