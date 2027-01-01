// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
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

/** What was stored with lists whose key is revoked. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ListStampsDaoTest {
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

    private fun app(
        name: String,
        verdict: AppVerdict,
    ) = AppScanResultEntity(
        packageName = name,
        label = name,
        versionName = "1.0",
        versionCode = 1,
        lastUpdateTime = 5,
        pathsKey = "/data/app/$name/base.apk",
        files = listOf(ScannedFile("base.apk", "ab".repeat(32), known = false, issue = null)),
        system = false,
        verdict = verdict,
        status = ScanStatus.COMPLETE,
        reasons = emptyList(),
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = null,
        hashesListAtUnix = AT,
        scannedAtMs = 9,
        failure = null,
        fullAnalysis = true,
        alertedKind = null,
        stalkerwareMatch = StalkerwareMatch.NONE,
        stalkerwareListAtUnix = AT,
    )

    /** The next list may have the very date of the revoked one: no good result stands as compared with it. */
    @Test
    fun no_good_result_stays_compared_with_a_revoked_list() =
        runBlocking {
            val files = db.fileScans()
            val clean = fileRow("/s/clean").copy(hashesListAtUnix = AT, stalkerwareListAtUnix = AT)
            val risk = clean.copy(path = "/s/risk", verdict = FileVerdict.RISK)
            listOf(clean, risk).forEach { files.upsert(it) }
            db.appScans().upsert(app("com.example.clean", AppVerdict.LOW))
            assertEquals(0, files.countNotComparedWith(AT))

            db.listStamps().forget(AT)

            assertEquals(clean.copy(hashesListAtUnix = null, stalkerwareListAtUnix = null), files.get(clean.path))
            assertEquals(risk.copy(hashesListAtUnix = null, stalkerwareListAtUnix = null), files.get(risk.path))
            assertEquals(2, files.countNotComparedWith(AT))
            assertEquals(2, files.notComparedWithStalkerware(AT, "", 9).size)
            val app = db.appScans().get("com.example.clean")!!
            assertNull(app.hashesListAtUnix)
            assertNull(app.stalkerwareListAtUnix)
        }

    /** A match stays, with a date that an older list cannot take it back at, and that is never in the future. */
    @Test
    fun a_known_match_stays_and_yields_to_no_older_list() =
        runBlocking {
            val files = db.fileScans()
            val match = fileRow("/s/match").copy(verdict = FileVerdict.KNOWN_MALWARE, hashesListAtUnix = AT - 1)
            val restored = match.copy(path = "/s/restored", status = FileStatus.HASHED, hashesListAtUnix = null)
            val future = match.copy(path = "/s/future", hashesListAtUnix = AT + 1_000_000)
            listOf(match, restored, future).forEach { files.upsert(it) }
            db.appScans().upsert(app("com.example.match", AppVerdict.KNOWN_MALWARE))

            db.listStamps().forget(AT)

            // A second less: a list of the very date of the revoked one is still to be asked.
            assertEquals(match, files.get(match.path))
            assertEquals(restored.copy(hashesListAtUnix = AT - 1), files.get(restored.path))
            assertEquals(future.copy(hashesListAtUnix = AT - 1), files.get(future.path))
            assertEquals(AppVerdict.KNOWN_MALWARE, db.appScans().get("com.example.match")?.verdict)
        }

    /** The same rule for a file and an app, of either list; and telling it twice gives the same. */
    @Test
    fun every_mark_keeps_a_date_and_nothing_else_does() =
        runBlocking {
            val dates = mapOf(null to AT - 1, AT + 1_000_000 to AT - 1, AT to AT - 1, AT - 1 to AT - 1, 40L to 39L)
            val listed = listOf(FileFinding("zip_bomb", "a"), FileFinding("stalkerware_list_match", null))
            // An entry may have any name.
            val named = listOf(FileFinding("zip_bomb", """"code":"stalkerware_list_match""""))
            for ((i, before) in dates.keys.withIndex()) {
                val file = fileRow("/s/$i").copy(hashesListAtUnix = before, stalkerwareListAtUnix = before)
                db.fileScans().upsert(file.copy(verdict = FileVerdict.KNOWN_MALWARE, findings = named))
                db.fileScans().upsert(file.copy(path = "/l/$i", verdict = FileVerdict.RISK, findings = listed))
                val app = app("m$i", AppVerdict.KNOWN_MALWARE)
                val dated = app.copy(hashesListAtUnix = before, stalkerwareListAtUnix = before)
                db.appScans().upsert(dated)
                for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
                    val name = "$match$i"
                    val spy = dated.copy(packageName = name, verdict = AppVerdict.LOW, stalkerwareMatch = match)
                    db.appScans().upsert(spy)
                }
                db.appScans().upsert(dated.copy(packageName = "n$i", stalkerwareMatch = null))
            }

            db.listStamps().forget(AT)

            fun of(row: FileScanResultEntity?) = row!!.hashesListAtUnix to row.stalkerwareListAtUnix

            fun of(row: AppScanResultEntity?) = row!!.hashesListAtUnix to row.stalkerwareListAtUnix

            suspend fun file(path: String) = of(db.fileScans().get(path))

            suspend fun app(name: String) = of(db.appScans().get(name))
            for ((i, after) in dates.values.withIndex()) {
                assertEquals("malware $i", after to null, file("/s/$i"))
                assertEquals("listed $i", null to after, file("/l/$i"))
                assertEquals("malware app $i", after to null, app("m$i"))
                assertEquals("identical app $i", null to after, app("FILE$i"))
                assertEquals("package and signer $i", null to after, app("PAIR$i"))
                assertEquals("not compared app $i", after to null, app("n$i"))
            }

            // What that date bounded is the same when it is told again.
            suspend fun all() = (0..3).flatMap { listOf(file("/s/$it"), file("/l/$it"), app("m$it"), app("PAIR$it")) }
            val once = all()
            db.listStamps().forget(AT)
            assertEquals(once, all())
        }

    private companion object {
        const val AT = 100L
    }
}
