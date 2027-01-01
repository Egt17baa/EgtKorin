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

            assertEquals(match, files.get(match.path))
            assertEquals(restored.copy(hashesListAtUnix = AT), files.get(restored.path))
            assertEquals(future.copy(hashesListAtUnix = AT), files.get(future.path))
            assertEquals(AppVerdict.KNOWN_MALWARE, db.appScans().get("com.example.match")?.verdict)
        }

    private companion object {
        const val AT = 100L
    }
}
