// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** [S20] Re-matching and re-scoring never end a HASHED row: only its tracker step sets COMPLETE or PARTIAL. */
@OptIn(ExperimentalCoroutinesApi::class)
class HashRematchTest : AppScannerFixture() {
    @Test
    fun rematch_and_rescore_keep_hashed() =
        runTest {
            // The pure steps: a HASHED row that becomes known stays HASHED; one re-scored to another level too.
            val hashed = row("a", status = ScanStatus.HASHED)
            val hashes = checkNotNull(storedHashes(hashed))
            val known = rematched(hashed, hashes, booleanArrayOf(true), 200) as Rematch.Changed
            assertEquals(ScanStatus.HASHED to AppVerdict.KNOWN_MALWARE, known.row.status to known.row.verdict)
            val unknown = rematched(hashed, hashes, booleanArrayOf(false), 200) as Rematch.Changed
            assertEquals(ScanStatus.HASHED, unknown.row.status)
            val rescored = rescored(hashed, appFacts("a", accessibility = true)) as Rescored.Changed
            assertEquals(ScanStatus.HASHED to AppVerdict.HIGH, rescored.row.status to rescored.row.verdict)

            // Through the queue: a newer list and a re-score leave the row HASHED.
            apps.install(appFacts("a", accessibility = true))
            store(row("a", status = ScanStatus.HASHED, hashesListAt = 50))
            engine.malware += hashOf("/data/app/a/base.apk")
            val s = scanner(this)

            assertEquals(1, s.rematchHashes())
            assertEquals(ScanStatus.HASHED to AppVerdict.KNOWN_MALWARE, statusAndVerdict("a"))

            store(row("b", status = ScanStatus.HASHED))
            apps.install(appFacts("b", accessibility = true))
            assertEquals(1, s.rescore(listOf("b")))
            assertEquals(ScanStatus.HASHED to AppVerdict.HIGH, statusAndVerdict("b"))
            assertTrue("neither ran the tracker step", trackerStep.analyzed.isEmpty())
        }

    @Test
    fun rematch_and_rescore_still_complete_other_rows() =
        runTest {
            // The rule for the other statuses is as before: COMPLETE re-derived, PARTIAL kept.
            val complete = row("a")
            val hashes = checkNotNull(storedHashes(complete))
            val known = rematched(complete, hashes, booleanArrayOf(true), 200) as Rematch.Changed
            assertEquals(ScanStatus.COMPLETE, known.row.status)
            val partial = row("b", status = ScanStatus.PARTIAL).copy(trackerIssues = listOf("time_limit"))
            val rescored = rescored(partial, appFacts("b", accessibility = true)) as Rescored.Changed
            assertEquals(ScanStatus.PARTIAL, rescored.row.status)
        }
}
