// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.files.FullScanCatchUp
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

/** A file result with every column set; tests change what they need with `copy`. */
internal fun fileRow(path: String) =
    FileScanResultEntity(
        path = path,
        size = 1_024,
        mtimeMs = 1_700_000_000_000,
        sha256 = "ab".repeat(32),
        verdict = FileVerdict.NO_MATCH,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 1,
        hashesListAtUnix = 100,
        scannedAtMs = 9,
        moveFailure = null,
        alertedKind = null,
    )

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileScanDaoTest {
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

    @Test
    fun `file_rows_roundtrip_with_findings - every field survives, upsert replaces by path`() =
        runBlocking {
            val dao = db.fileScans()
            val full =
                fileRow("/storage/emulated/0/Download/a.zip").copy(
                    sha256 = null,
                    verdict = FileVerdict.RISK,
                    status = FileStatus.PARTIAL,
                    findings =
                        listOf(
                            FileFinding("embedded_apk", "inner/b.apk"),
                            FileFinding("double_extension", null),
                            FileFinding("misleading_name", "Ünï \\ \"cödé\"\n"),
                        ),
                    issues = listOf("entry_limit", "nested_limit"),
                    entries = 42,
                    analyzerVersion = 3,
                    hashesListAtUnix = null,
                    moveFailure = MoveFailure.SD_READ_ONLY,
                    alertedKind = "RISK",
                )
            dao.upsert(full)
            dao.upsert(fileRow("/x").copy(verdict = FileVerdict.KNOWN_MALWARE, status = FileStatus.HASHED))

            assertEquals(full, dao.get(full.path))
            assertEquals(full, dao.observe(full.path).first())
            assertNull(dao.observe("/missing").first())
            assertEquals(FileStatus.HASHED, dao.get("/x")?.status)

            dao.upsert(full.copy(findings = emptyList(), verdict = FileVerdict.NO_MATCH))

            assertEquals(2, dao.all().size)
            assertEquals(emptyList<FileFinding>(), dao.get(full.path)?.findings)
            assertEquals(listOf("/storage/emulated/0/Download/a.zip", "/x"), dao.observeAll().first().map { it.path })
        }

    @Test
    fun `under_dir_escapes_like_wildcards - a_b finds only what is under a_b, never aXb nor A_B`() =
        runBlocking {
            val dao = db.fileScans()
            val paths =
                listOf(
                    "/s/a_b/1",
                    "/s/a_b/deep/2",
                    "/s/aXb/3",
                    "/s/a%b/4",
                    "/s/a_bc/5",
                    "/s/A_B/6",
                    "/s/a_b",
                    "/t/a_b/7",
                )
            paths.forEach { dao.upsert(fileRow(it)) }

            assertEquals(listOf("/s/a_b/1", "/s/a_b/deep/2"), dao.under("/s/a_b", "", 9).map { it.path }.sorted())
            assertEquals(listOf("/s/a_b/1", "/s/a_b/deep/2"), dao.under("/s/a_b/", "", 9).map { it.path }.sorted())
            assertEquals(listOf("/s/a%b/4"), dao.under("/s/a%b", "", 9).map { it.path })
            assertEquals(emptyList<String>(), dao.under("/s/a_", "", 9).map { it.path })
            assertEquals("a page", listOf("/s/a_b/1"), dao.under("/s/a_b", "", 1).map { it.path })
            assertEquals("the next", listOf("/s/a_b/deep/2"), dao.under("/s/a_b", "/s/a_b/1", 1).map { it.path })
            assertEquals(paths.sorted(), dao.under("/", "", 9).map { it.path }.sorted())
        }

    @Test
    fun `not_compared_with_and_list_stamp - stale rows listed, the stamp needs the same hash and keeps the mark`() =
        runBlocking {
            val dao = db.fileScans()
            dao.upsert(fileRow("/a"))
            dao.upsert(fileRow("/b").copy(hashesListAtUnix = null, alertedKind = "RISK"))
            dao.upsert(fileRow("/c").copy(hashesListAtUnix = 200))
            dao.upsert(fileRow("/d").copy(sha256 = null, hashesListAtUnix = null))

            assertEquals(listOf("/a", "/b"), dao.notComparedWith(200, "", 9).map { it.path }.sorted())
            assertEquals("a page", listOf("/a"), dao.notComparedWith(200, "", 1).map { it.path })
            assertEquals("the next one", listOf("/b"), dao.notComparedWith(200, "/a", 1).map { it.path })
            assertEquals(2, dao.countNotComparedWith(200))

            dao.setHashesListAt("/b", "cd".repeat(32), 200) // Another hash: not stamped.
            assertEquals(null, dao.get("/b")?.hashesListAtUnix)
            dao.setHashesListAt("/b", "ab".repeat(32), 200)
            assertEquals(200L, dao.get("/b")?.hashesListAtUnix)
            assertEquals("RISK", dao.get("/b")?.alertedKind)
            assertEquals(listOf("/a"), dao.notComparedWith(200, "", 9).map { it.path })

            // Together, each by the same rule.
            dao.setHashesListAt(listOf("/a" to "cd".repeat(32), "/b" to "ab".repeat(32), "/c" to "ab".repeat(32)), 300)
            assertEquals("another hash: not stamped", listOf("/a"), dao.notComparedWith(300, "", 9).map { it.path })
        }

    @Test
    fun rows_not_compared_with_the_second_list_have_a_stamp_of_their_own() =
        runBlocking {
            val dao = db.fileScans()
            val sha = "ab".repeat(32)
            listOf("/a" to null, "/b" to 100L, "/c" to 200L).forEach { (path, at) ->
                dao.upsert(fileRow(path).copy(sha256 = sha, stalkerwareListAtUnix = at))
            }
            dao.upsert(fileRow("/none").copy(sha256 = null))
            val left = suspend { dao.notComparedWithStalkerware(200, "", 9).map { it.path }.sorted() }
            assertEquals(listOf("/a", "/b"), left())
            val malwareAt = dao.get("/a")?.hashesListAtUnix
            dao.setStalkerwareListAt(listOf("/a" to sha, "/b" to "cd".repeat(32)), 200)
            assertEquals("another hash: not stamped", listOf("/b"), left())
            assertEquals("the other list's stamp stays", malwareAt, dao.get("/a")?.hashesListAtUnix)
        }

    @Test
    fun `old_positives - a no-match of another version that would back a positive, failure rows apart`() =
        runBlocking {
            val dao = db.fileScans()
            dao.upsert(fileRow("/current"))
            dao.upsert(fileRow("/risk").copy(verdict = FileVerdict.RISK, analyzerVersion = 0))
            dao.upsert(fileRow("/failed").copy(status = FileStatus.PARTIAL, analyzerVersion = 0, issues = listOf("x")))
            assertEquals(false, FullScanCatchUp.oldPositives(dao, 1))

            // A read of 0 bytes is a declared limit that backs no positive, at any version.
            val empty = fileRow("/empty").copy(status = FileStatus.PARTIAL, issues = listOf(READ_EMPTY))
            dao.upsert(empty.copy(analyzerVersion = 0))
            assertEquals(false, FullScanCatchUp.oldPositives(dao, 1))
            assertEquals(true, FileLimits.declaredOnly(empty.issues))
            assertEquals(false, FileLimits.backsPositive(empty))

            val declared = fileRow("/declared").copy(status = FileStatus.PARTIAL, issues = listOf(HASH_ONLY_FORMAT))
            dao.upsert(declared.copy(analyzerVersion = 0))
            assertEquals(true, FullScanCatchUp.oldPositives(dao, 1))
            assertEquals(true, FullScanCatchUp.oldPositives(dao, 2))
        }

    @Test
    fun `delete_removes_only_named - the other paths stay`() =
        runBlocking {
            val dao = db.fileScans()
            listOf("/a", "/b", "/c").forEach { dao.upsert(fileRow(it)) }

            dao.delete(listOf("/a", "/c", "/unknown"))
            dao.delete(emptyList())

            assertEquals(listOf("/b"), dao.all().map { it.path })
        }

    @Test
    fun `set_alerted_touches_only_that_row - file, app and quarantine marks move one row each`() =
        runBlocking {
            val files = db.fileScans()
            files.upsert(fileRow("/a"))
            files.upsert(fileRow("/b").copy(alertedKind = "KNOWN_MALWARE"))

            files.setAlerted("/a", "KNOWN_MALWARE")
            files.setAlerted("/b", null)
            files.setAlerted("/unknown", "RISK")

            assertEquals(fileRow("/a").copy(alertedKind = "KNOWN_MALWARE"), files.get("/a"))
            assertEquals(fileRow("/b"), files.get("/b"))
            assertEquals(2, files.all().size)

            val apps = db.appScans()
            apps.upsert(appRow("a.app"))
            apps.upsert(appRow("b.app"))
            apps.setAlerted("a.app", "HIGH_RISK")
            assertEquals(appRow("a.app").copy(alertedKind = "HIGH_RISK"), apps.get("a.app"))
            assertEquals(appRow("b.app"), apps.get("b.app"))
            apps.setAlerted("a.app", null)
            assertEquals(appRow("a.app"), apps.get("a.app"))

            val quarantine = db.quarantine()
            quarantine.upsert(quarantineRow("q1"))
            quarantine.upsert(quarantineRow("q2"))
            quarantine.setAlerted("q2", "KNOWN_MALWARE")
            assertEquals(quarantineRow("q1"), quarantine.get("q1"))
            assertEquals(quarantineRow("q2").copy(alertedKind = "KNOWN_MALWARE"), quarantine.get("q2"))
        }

    private fun appRow(pkg: String) =
        AppScanResultEntity(
            packageName = pkg,
            label = pkg,
            versionName = "1.0",
            versionCode = 1,
            lastUpdateTime = 5,
            pathsKey = "/data/app/$pkg/base.apk",
            files = emptyList(),
            system = false,
            fullAnalysis = true,
            status = ScanStatus.COMPLETE,
            failure = null,
            verdict = AppVerdict.LOW,
            reasons = emptyList(),
            trackers = emptyList(),
            trackerIssues = emptyList(),
            signingDigest = null,
            hashesListAtUnix = 100,
            scannedAtMs = 9,
        )
}
