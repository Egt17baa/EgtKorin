// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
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
    fun `stale_hashes_selects_null_and_older - current and newer lists are not stale`() =
        runBlocking {
            val dao = db.appScans()
            dao.upsert(result("none", hashesAt = null))
            dao.upsert(result("older", hashesAt = 99))
            dao.upsert(result("current", hashesAt = 100))
            dao.upsert(result("newer", hashesAt = 101))

            assertEquals(listOf("none", "older"), dao.staleHashes(100).map { it.packageName }.sorted())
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
