// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScannedFile
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerRematchTest : AppScannerFixture() {
    // ---- reconcile ----

    @Test
    fun reconcile_deletes_uninstalled_and_scans_new() =
        runTest {
            apps.install(appFacts("kept"))
            apps.install(appFacts("new"))
            store(row("kept"))
            store(row("gone"))
            val s = scanner(this)

            assertEquals(1, s.reconcile())

            assertEquals(listOf(listOf("/data/app/new/base.apk")), engine.scans)
            assertEquals(setOf("kept", "new"), results.rows.keys)
            assertEquals(listOf(listOf("gone")), results.deletes)
            assertEquals(now, cursor.state.value.lastFullReconcileMs)
        }

    @Test
    fun reconcile_deletes_in_chunks_of_at_most_900() =
        runTest {
            repeat(1_901) { store(row("gone$it")) }

            scanner(this).reconcile()

            assertEquals(listOf(900, 900, 101), results.deletes.map { it.size })
            assertTrue(results.rows.isEmpty())
        }

    @Test
    fun new_hash_list_in_a_pass_is_rematched_not_reread() =
        runTest {
            apps.install(appFacts("a"))
            store(row("a", hashesListAt = 90))
            engine.malware += hashOf("/data/app/a/base.apk")

            assertEquals(1, scanner(this).scanAll())

            assertTrue(engine.scans.isEmpty())
            assertEquals(listOf(listOf(hashOf("/data/app/a/base.apk"))), engine.matched)
            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
            assertEquals(100L, r.hashesListAtUnix)
            assertTrue("rematch reads no facts", apps.factsCalls.isEmpty())
        }

    // ---- lists withdrawn while an app is read ----

    /** What was read of the apps before the lists were withdrawn, and is written after, is compared with none. */
    @Test
    fun a_scan_under_way_does_not_bring_back_the_date_of_withdrawn_lists() =
        runTest {
            apps.install(appFacts("clean"))
            apps.install(appFacts("match"))
            store(row("clean"))
            store(row("match", verdict = AppVerdict.KNOWN_MALWARE))
            engine.malware += hashOf("/data/app/match/base.apk")
            engine.onScan = { if (engine.scans.size == 1) withdrawLists(100) }

            scanner(this).scanPackages(listOf("clean", "match"), force = true)

            assertEquals(AppVerdict.LOW, results.rows.getValue("clean").verdict)
            assertNull(results.rows.getValue("clean").hashesListAtUnix)
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("match").verdict)
            assertEquals(99L, results.rows.getValue("match").hashesListAtUnix)

            engine.onScan = {}
            scanner(this).scanPackages(listOf("clean"), force = true)
            assertEquals("the next call stamps again", 100L, results.rows.getValue("clean").hashesListAtUnix)
        }

    // ---- rematchHashes ----

    @Test
    fun rematch_marks_known_without_rereading_apks() =
        runTest {
            store(row("a", hashesListAt = 90, verdict = AppVerdict.LOW))
            store(row("b", hashesListAt = 90, verdict = AppVerdict.LOW))
            store(row("current", hashesListAt = 100, verdict = AppVerdict.LOW))
            store(failedRow("failed", hashesListAt = 90))
            engine.malware += hashOf("/data/app/a/base.apk")
            engine.malware += hashOf("/data/app/current/base.apk")

            assertEquals(1, scanner(this).rematchHashes())

            assertTrue(engine.scans.isEmpty())
            assertTrue(apps.factsCalls.isEmpty())
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            assertTrue(
                results.rows
                    .getValue("a")
                    .files
                    .single()
                    .known,
            )
            assertEquals(100L, results.rows.getValue("a").hashesListAtUnix)
            assertEquals(AppVerdict.LOW, results.rows.getValue("b").verdict)
            assertEquals(100L, results.rows.getValue("b").hashesListAtUnix)
            assertEquals(AppVerdict.LOW, results.rows.getValue("current").verdict)
            assertEquals(90L, results.rows.getValue("failed").hashesListAtUnix)
            assertEquals(2, engine.matched.size)
            val alerted = alerts.single { it.current.packageName == "a" }
            assertEquals(AppVerdict.LOW, alerted.previous?.verdict)
        }

    @Test
    fun rematch_recomputes_known_per_file() =
        runTest {
            val paths = listOf("/data/app/a/base.apk", "/data/app/a/split_x.apk")
            val files =
                listOf(
                    ScannedFile("base.apk", hashOf(paths[0]), true, null),
                    ScannedFile("split_x.apk", hashOf(paths[1]), false, null),
                )
            store(row("a", paths = paths, files = files, hashesListAt = 90, verdict = AppVerdict.KNOWN_MALWARE))
            engine.malware += hashOf(paths[1])

            assertEquals(0, scanner(this).rematchHashes())

            assertTrue(engine.scans.isEmpty())
            val r = results.rows.getValue("a")
            assertEquals(listOf(false, true), r.files.map { it.known })
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
        }

    @Test
    fun rematch_delisted_app_is_rescanned_from_apks() =
        runTest {
            val known = listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), true, null))
            store(row("a", files = known, hashesListAt = 90, verdict = AppVerdict.KNOWN_MALWARE))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(0, scanner(this).rematchHashes())

            assertEquals(listOf(listOf("/data/app/a/base.apk")), engine.scans)
            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertFalse(r.files.single().known)
            assertEquals(1, engine.opens)
        }

    /** After a change of keys the phone may be back to an older list: what a newer one marked waits for the next. */
    @Test
    fun a_list_older_than_the_one_that_marked_an_app_takes_nothing_back() =
        runTest {
            val known = listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), true, null))
            val marked = row("a", files = known, hashesListAt = 300, verdict = AppVerdict.KNOWN_MALWARE)
            store(marked)
            apps.install(appFacts("a", accessibility = true))
            hashesAt = 299

            assertEquals(0, scanner(this).rematchHashes())
            assertEquals("no APK is read for it", emptyList<List<String>>(), engine.scans)
            scanner(this).reconcile()
            assertEquals(1, scanner(this).scanPackages(listOf("a"), force = true).let { engine.scans.size })
            assertEquals("whoever asks", marked, results.rows.getValue("a"))
            assertEquals("and nothing is told", emptyList<Alert>(), alerts)

            hashesAt = 300
            store(marked.copy(hashesListAtUnix = 299))
            scanner(this).rematchHashes()
            assertEquals("one of that date does", AppVerdict.HIGH, results.rows.getValue("a").verdict)
            store(marked)
            scanner(this).scanPackages(listOf("a"), force = true)
            assertEquals("read again with it", AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    /** Other bytes: nobody marked them. */
    @Test
    fun an_updated_app_does_not_keep_the_mark_of_a_newer_list() =
        runTest {
            val known = listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), true, null))
            store(row("a", files = known, hashesListAt = 300, verdict = AppVerdict.KNOWN_MALWARE).copy(versionCode = 0))
            apps.install(appFacts("a", accessibility = true))
            hashesAt = 299
            scanner(this).reconcile()
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    @Test
    fun rematch_rescans_a_row_whose_stored_hash_does_not_decode() =
        runTest {
            val bad = listOf(ScannedFile("base.apk", "zz".repeat(32), false, null))
            store(row("a", files = bad, hashesListAt = 90, verdict = AppVerdict.LOW))
            apps.install(appFacts("a"))
            engine.malware += hashOf("/data/app/a/base.apk")

            assertEquals(1, scanner(this).rematchHashes())

            assertEquals(1, engine.scans.size)
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
        }

    /** The count of a pass that waits is in its notification: in a known order it would tell which app it is at. */
    @Test
    fun rematch_and_rescore_take_the_rows_in_random_order() =
        runTest {
            val names = (1..64).map { "a$it" }
            names.forEach { apps.install(appFacts(it)) }
            val scanner = scanner(this)
            val passes =
                mapOf<String, suspend () -> List<String>>(
                    "rematch" to {
                        names.forEach { store(row(it, hashesListAt = 90)) }
                        results.upserts.clear()
                        scanner.rematchHashes()
                        results.upserts.map { it.packageName }
                    },
                    "rescore" to {
                        apps.factsCalls.clear()
                        scanner.rescore()
                        apps.factsCalls.toList()
                    },
                )
            for ((what, pass) in passes) {
                val first = pass()
                assertEquals("$what: every row, once", names.sorted(), first.sorted())
                assertNotEquals("$what: not as they are stored", names, first)
                assertNotEquals("$what: another order each time", first, pass())
            }
        }

    @Test
    fun rematch_without_hash_list_touches_nothing() =
        runTest {
            hashesAt = null
            store(row("a", hashesListAt = 90))

            assertEquals(0, scanner(this).rematchHashes())

            assertEquals(0, engine.opens)
            assertTrue(results.upserts.isEmpty())
        }
}
