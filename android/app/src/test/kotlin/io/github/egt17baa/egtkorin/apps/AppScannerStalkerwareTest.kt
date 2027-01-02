// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.lists.comparedWith
import io.github.egt17baa.egtkorin.ui.apps.SpyListGap
import io.github.egt17baa.egtkorin.ui.apps.spyListGap
import io.github.egt17baa.egtkorin.ui.apps.spyStamp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** The installed apps against the stalkerware list: when a row is compared, what it says, and what it never changes. */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerStalkerwareTest : AppScannerFixture() {
    private val spy = "com.example.spy"
    private val other = "com.example.other"

    /** The list installed ([listAt]; null: none), as the engine loads it: only hashes, whatever each stands for. */
    private var listAt: Long? = LIST
    private val listed = mutableSetOf<String>()
    private var refused: Throwable? = null
    private var opens = 0
    private var closes = 0
    private val asked = mutableListOf<List<String>>()
    private var duringMatch: () -> Unit = {}

    private val list =
        ScanEngine {
            opens++
            refused?.let { throw it }
            object : ScanSession {
                override fun hash(
                    paths: List<String>,
                    budgetMs: Long,
                ): NativeScan = error("no APK is read with this list")

                override fun match(hashes: List<ByteArray>): BooleanArray {
                    val hex = hashes.map(::hex)
                    asked += hex
                    duringMatch()
                    return BooleanArray(hex.size) { hex[it] in listed }
                }

                override fun close() {
                    closes++
                }
            }
        }

    init {
        second = StalkerwareMatcher(list) { listAt }
    }

    private fun pair(
        name: String,
        certificate: Int = 1,
    ): String = checkNotNull(PackageCertificate.value(name, byteArrayOf(certificate.toByte())))

    private fun file(name: String): String = hashOf("/data/app/$name/base.apk")

    private fun app(
        name: String,
        certificate: Int? = 1,
    ): AppFacts = appFacts(name).copy(pairValues = certificate?.let { listOf(pair(name, it)) })

    /** A row that nothing was compared with yet, of an app signed with certificate 1. */
    private fun plain(name: String): AppScanResultEntity = row(name).copy(pairValues = listOf(pair(name)))

    private fun AppScanResultEntity.with(
        match: StalkerwareMatch?,
        at: Long? = LIST,
    ) = copy(stalkerwareMatch = match, stalkerwareListAtUnix = at)

    private fun stored(name: String): AppScanResultEntity = results.rows.getValue(name)

    private fun match(name: String) = stored(name).run { stalkerwareMatch to stalkerwareListAtUnix }

    private suspend fun TestScope.scan(vararg names: String) = scanner(this).scanPackages(names.toList(), force = true)

    @Test
    fun identical_file_is_enough_alone() =
        runTest {
            listed += file(spy)
            apps.install(app(spy, certificate = 9))
            // The same file in a package of another name.
            apps.install(appFacts(other, paths = listOf("/data/app/$spy/base.apk")).copy(pairValues = null))
            scan(spy, other)
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
            assertEquals(StalkerwareMatch.FILE to LIST, match(other))
            assertEquals(WatchLevel.LISTED, shownLevel(stored(spy)))
        }

    @Test
    fun package_and_certificate_is_a_pair_match() =
        runTest {
            listed += pair(spy)
            apps.install(app(spy))
            // One of several certificates is enough.
            apps.install(app(other).copy(pairValues = listOf(pair(other, 7), pair(other, 8))))
            listed += pair(other, 8)
            scan(spy, other)
            assertEquals(StalkerwareMatch.PAIR to LIST, match(spy))
            assertEquals(StalkerwareMatch.PAIR to LIST, match(other))

            listed += file(spy)
            scan(spy)
            assertEquals("the file says more", StalkerwareMatch.FILE to LIST, match(spy))
        }

    @Test
    fun package_alone_or_certificate_alone_is_none() =
        runTest {
            listed += setOf(pair(spy, 1), pair(other, 2))
            apps.install(app(spy, certificate = 2))
            apps.install(app(other, certificate = 1))
            scan(spy, other)
            for (name in listOf(spy, other)) assertEquals(name, StalkerwareMatch.NONE to LIST, match(name))
        }

    /** «Not in the list» said by lists withdrawn meanwhile is no comparison; a match stays, a second older. */
    @Test
    fun a_comparison_under_way_does_not_bring_back_the_date_of_withdrawn_lists() =
        runTest {
            store(plain(spy))
            store(plain(other).with(StalkerwareMatch.FILE, LIST - 5))
            listed += file(other)
            duringMatch = { if (asked.size == 1) withdrawLists(LIST) }

            scanner(this).rematchStalkerware()

            assertEquals(StalkerwareMatch.NONE to null, match(spy))
            assertEquals(StalkerwareMatch.FILE to LIST - 1, match(other))
        }

    @Test
    fun no_list_leaves_the_row_not_compared() =
        runTest {
            listAt = null
            listed += file(spy)
            apps.install(app(spy))
            scan(spy)
            assertEquals(null to null, match(spy))
            assertEquals("nothing opened without a list", 0, opens)
            assertEquals(0, scanner(this).rematchStalkerware())

            second = null
            scan(spy)
            assertEquals(null to null, match(spy))
        }

    @Test
    fun unread_signer_or_file_is_not_none() =
        runTest {
            val noValue = "com.example.novalue"
            val half = "com.example.half"
            val paths = listOf("/data/app/$half/base.apk", "/data/app/$half/split.apk")
            apps.install(app(spy, certificate = null))
            apps.install(app(noValue).copy(pairValues = emptyList()))
            apps.install(appFacts(half, paths = paths).copy(pairValues = listOf(pair(half))))
            engine.issues[paths[1]] = "time_limit"
            scan(spy, noValue, half)
            for (name in listOf(spy, noValue, half)) assertEquals(name, null to null, match(name))
            assertTrue("each was asked for", asked.size >= 3)

            // What was read is enough to find it.
            listed += setOf(file(spy), file(noValue), pair(half))
            scan(spy, noValue, half)
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
            assertEquals(StalkerwareMatch.FILE to LIST, match(noValue))
            assertEquals(StalkerwareMatch.PAIR to LIST, match(half))
        }

    /** Android itself (`android`) never has a value with its certificate: its file is all there is to look up. */
    @Test
    fun android_itself_is_compared_by_its_file_alone() =
        runTest {
            val system = "android"
            val noValue = "com.example.novalue"
            val list = StalkerwareList(LIST, whole = ListWhole.WHOLE)

            fun gap() = spyListGap(results.rows.values.map(::spyStamp), list, LIST * 1000)
            apps.install(app(spy))
            apps.install(app(other))
            apps.install(appFacts(system).copy(pairValues = emptyList()))
            scan(spy, other, system)
            assertEquals(StalkerwareMatch.NONE to LIST, match(system))
            assertNull("every app was compared", gap())

            apps.install(app(noValue).copy(pairValues = emptyList()))
            scan(noValue)
            assertEquals("any other name", null to null, match(noValue))
            assertEquals(SpyListGap.NOT_COMPARED, gap())
        }

    @Test
    fun android_itself_is_not_compared_without_its_file_and_is_found_by_it() =
        runTest {
            val system = "android"
            apps.install(appFacts(system).copy(pairValues = emptyList()))
            val path = "/data/app/$system/base.apk"
            engine.issues[path] = "time_limit"
            scan(system)
            assertEquals("its file was not read", null to null, match(system))

            engine.issues.remove(path)
            listed += file(system)
            scan(system)
            assertEquals(StalkerwareMatch.FILE to LIST, match(system))
        }

    /** A stored value that is not a hash is one that was not looked up, and stops none of the others. */
    @Test
    fun a_stored_value_that_does_not_decode_is_not_none() =
        runTest {
            val files = listOf(ScannedFile("base.apk", "zz".repeat(32), false, null))
            store(plain(spy).copy(files = files))
            store(plain(other).copy(pairValues = listOf("zz")))
            val s = scanner(this)
            assertEquals(0, s.rematchStalkerware())
            for (name in listOf(spy, other)) assertEquals(name, null to null, match(name))
            listed += setOf(pair(spy), file(other))
            s.rematchStalkerware()
            assertEquals(StalkerwareMatch.PAIR to LIST, match(spy))
            assertEquals(StalkerwareMatch.FILE to LIST, match(other))
        }

    /** One row of each kind, compared with a list of before. Their hashes are those of the malware list of now. */
    private fun everyRow(): List<AppScanResultEntity> {
        val rows =
            listOf(
                plain("com.example.low"),
                plain("com.example.malware").copy(verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()),
                hashOnlyRow("com.example.system").copy(pairValues = listOf(pair("com.example.system"))),
                failedRow("com.example.failed").copy(pairValues = listOf(pair("com.example.failed"))),
                plain("com.example.trusted").copy(verdict = AppVerdict.HIGH),
            ).map { it.with(StalkerwareMatch.NONE, at = LIST - 1) }
        rows.forEach(::store)
        trusted.rows["com.example.trusted"] = TrustedAppEntity("com.example.trusted", "sig-1", 0)
        for (row in rows) apps.install(app(row.packageName).run { copy(summary = summary.copy(system = row.system)) })
        return rows
    }

    @Test
    fun new_list_compares_every_row_without_reading_apks() =
        runTest {
            val passes =
                listOf<suspend (AppScanner) -> Int>(
                    { it.rematchStalkerware() },
                    { it.rematchHashes() },
                    { it.reconcile() },
                    { it.scanAll() },
                )
            for ((i, pass) in passes.withIndex()) {
                // Also without a malware list: this one does not wait for it.
                for (malwareList in listOf(100L, null)) {
                    hashesAt = malwareList
                    val rows = everyRow()
                    listed.clear()
                    listed += rows.map { pair(it.packageName) }
                    pass(scanner(this))
                    val what = "pass $i, malware list $malwareList"
                    for (row in rows) assertEquals("$what ${row.packageName}", PAIR_NOW, match(row.packageName))
                    assertTrue(what, engine.scans.isEmpty())
                    assertEquals("$what: every context closed", opens, closes)
                }
            }
        }

    @Test
    fun a_row_compared_with_the_list_of_now_is_not_compared_again() =
        runTest {
            store(plain(spy).with(StalkerwareMatch.NONE))
            store(plain(other).with(StalkerwareMatch.FILE))
            val s = scanner(this)
            assertEquals(0, s.rematchStalkerware())
            s.reconcile()
            assertEquals(0, opens)
        }

    /** Rows that can never be whole are asked for once in each pass, and nothing is written for them. */
    @Test
    fun a_row_that_cannot_be_compared_is_tried_once_in_a_pass() =
        runTest {
            store(plain(spy).copy(pairValues = emptyList()))
            apps.install(app(spy).copy(pairValues = emptyList()))
            val s = scanner(this)
            s.reconcile()
            assertEquals(1, asked.size)
            assertTrue("${results.writes}", results.writes.none { it.startsWith("compared") })

            // Analysed in this very pass: not again at its end.
            asked.clear()
            s.scanAll(force = true)
            assertEquals(1, asked.size)
        }

    /** Only failures one after another give the list up: with an answer in between, every app is reached. */
    @Test
    fun failures_that_are_not_in_a_row_do_not_stop_the_pass() =
        runTest {
            repeat(20) { store(plain("com.example.a$it")) }
            var turn = 0
            val shaky =
                ScanEngine {
                    object : ScanSession by list.open() {
                        override fun match(hashes: List<ByteArray>): BooleanArray =
                            if (turn++ % 3 == 2) BooleanArray(hashes.size) else throw IOException("EIO")
                    }
                }
            second = StalkerwareMatcher(shaky) { listAt }
            assertEquals("one of each three", 6, scanner(this).rematchStalkerware())
            assertEquals("every app was tried", 20, turn)
        }

    /** A list that does not open is not loaded again for each of the apps. */
    @Test
    fun a_list_that_fails_is_given_up_for_the_pass() =
        runTest {
            val names = (1..20).map { "com.example.a$it" }
            names.forEach { store(plain(it)) }
            refused = IOException("EIO")
            val s = scanner(this)
            assertEquals(0, s.rematchStalkerware())
            assertEquals(3, opens)

            refused = null
            assertEquals("the next pass tries again", 20, s.rematchStalkerware())
            for (name in names) assertEquals(StalkerwareMatch.NONE to LIST, match(name))
        }

    @Test
    fun removed_from_the_list_only_after_a_whole_comparison() =
        runTest {
            answer = policyAnswer()
            listed += file(spy)
            apps.install(app(spy))
            scan(spy)
            val alerted = stored(spy)
            assertEquals(AlertKind.STALKERWARE_LIST.name, alerted.alertedKind)

            // A new list without it: no answer, or one that is not whole, takes nothing back.
            listAt = LIST + 1
            listed.clear()
            refused = IOException("EIO")
            scanner(this).rematchStalkerware()
            assertEquals(alerted, stored(spy))
            refused = null
            results.rows[spy] = alerted.copy(pairValues = null)
            apps.install(app(spy, certificate = null))
            scanner(this).rematchStalkerware()
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))

            apps.install(app(spy))
            assertEquals(1, scanner(this).rematchStalkerware())
            assertEquals(StalkerwareMatch.NONE to LIST + 1, match(spy))
            assertNull("and its alert goes", stored(spy).alertedKind)
            assertEquals("the signers were learnt", listOf(pair(spy)), stored(spy).pairValues)
        }

    /** After a change of keys the phone may be back to an older list: what a newer one marked waits for the next. */
    @Test
    fun a_list_older_than_the_one_of_a_match_does_not_take_it_back() =
        runTest {
            answer = policyAnswer()
            for (value in listOf(file(spy), pair(spy))) {
                listAt = LIST
                listed += value
                apps.install(app(spy))
                scan(spy)
                val alerted = stored(spy)
                val told = alerts.size
                listed.clear()

                listAt = LIST - 1
                assertEquals(0, scanner(this).rematchStalkerware())
                assertEquals(alerted, stored(spy))
                assertEquals("nothing is told", told, alerts.size)
                scan(spy)
                assertEquals(alerted.stalkerwareMatch to LIST, match(spy))
                assertEquals(alerted.alertedKind, stored(spy).alertedKind)

                listAt = LIST
                results.rows[spy] = stored(spy).copy(stalkerwareListAtUnix = LIST - 1)
                scanner(this).rematchStalkerware()
                assertEquals("one that is not older does", StalkerwareMatch.NONE to LIST, match(spy))
            }
        }

    /** Another analysis of the same app, of a new version too, does not lose the match while it cannot be compared. */
    @Test
    fun a_new_analysis_that_is_not_compared_keeps_the_match() =
        runTest {
            store(plain(spy).with(StalkerwareMatch.PAIR, at = LIST - 1))
            store(plain(other).with(StalkerwareMatch.PAIR, at = LIST - 1))
            refused = IOException("EIO")
            val newer = app(spy).run { copy(summary = summary.copy(versionCode = 2)) }
            apps.install(newer)
            apps.install(app(other).copy(signingDigest = "sig-2"))
            scan(spy, other)
            assertEquals(StalkerwareMatch.PAIR to LIST - 1, match(spy))
            assertEquals(2L, stored(spy).versionCode)
            assertEquals("another app with its name", null to null, match(other))
            assertTrue(alerts.none { it.current.packageName == spy && it.previous?.stalkerwareMatch == null })
        }

    /** The three things that tell one set of files of [spy] from another, each by itself. */
    private val updates =
        mapOf(
            "version" to appFacts(spy, version = 2),
            "update time" to appFacts(spy, updated = 11),
            "paths" to appFacts(spy, paths = listOf("/data/app/two/base.apk")),
        ).mapValues { (_, facts) -> facts.copy(pairValues = listOf(pair(spy))) }

    /** [spy], compared and alerted, and then with [facts] while the list does not answer. */
    private suspend fun TestScope.updatedUnanswered(facts: AppFacts) {
        answer = policyAnswer()
        results.rows.clear()
        results.writes.clear()
        refused = null
        listed.clear()
        listed += file(spy)
        apps.install(app(spy))
        scan(spy)
        assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
        refused = IOException("EIO")
        apps.install(facts)
        scanner(this).reconcile()
        val now = facts.summary
        assertEquals(now.versionCode to now.lastUpdateTime, stored(spy).run { versionCode to lastUpdateTime })
    }

    private fun marks() = results.writes.filter { it.startsWith("mark") }

    /** The match stays without it, and is still to be compared. */
    @Test
    fun a_date_is_only_of_what_was_compared() =
        runTest {
            for ((what, facts) in updates) {
                updatedUnanswered(facts)
                assertEquals(what, StalkerwareMatch.FILE to null, match(spy))
                assertEquals(what, WatchLevel.LISTED, shownLevel(stored(spy)))
                // Analysed again, with the same files and no answer: nothing gives the date back.
                scan(spy)
                scanner(this).rematchStalkerware()
                assertEquals("$what, twice", StalkerwareMatch.FILE to null, match(spy))

                refused = null
                listed += hashOf(facts.summary.apkPaths.single())
                assertEquals(what, 1, scanner(this).rematchStalkerware())
                assertEquals("$what, found", StalkerwareMatch.FILE to LIST, match(spy))
                assertEquals("$what, told once", listOf("mark $spy STALKERWARE_LIST"), marks())

                updatedUnanswered(facts)
                refused = null
                listed.clear()
                assertEquals(what, 1, scanner(this).rematchStalkerware())
                assertEquals("$what, not in it", StalkerwareMatch.NONE to LIST, match(spy))
                assertNull("$what, and its alert goes", stored(spy).alertedKind)
            }
        }

    /** Nor does a second one. */
    @Test
    fun a_failed_analysis_gives_no_date_either() =
        runTest {
            val facts = updates.getValue("version")
            updatedUnanswered(facts.copy(summary = facts.summary.copy(versionCode = 1)))
            // The same files: nothing is lost.
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
            apps.install(facts)
            engine.issues[facts.summary.apkPaths.single()] = "time_limit"
            engine.scanError = IOException("EIO")
            repeat(2) {
                scan(spy)
                assertEquals(ScanStatus.FAILED, stored(spy).status)
                assertEquals("failure $it", StalkerwareMatch.FILE to null, match(spy))
            }
            // One that answers, but of whose files nothing is known, takes nothing back.
            refused = null
            listed.clear()
            scanner(this).rematchStalkerware()
            assertEquals(StalkerwareMatch.FILE to null, match(spy))
            engine.issues.clear()
            engine.scanError = null
            scan(spy)
            assertEquals(StalkerwareMatch.NONE to LIST, match(spy))
            assertEquals("told once, and taken back", listOf("mark $spy STALKERWARE_LIST", "mark $spy null"), marks())
        }

    /** Of the same files, and of the same package and signer, the list still says what it said. */
    @Test
    fun a_match_that_is_still_of_the_app_keeps_its_date() =
        runTest {
            refused = IOException("EIO")
            for (facts in updates.values) {
                store(plain(spy).with(StalkerwareMatch.PAIR))
                apps.install(facts)
                scan(spy)
                assertEquals(StalkerwareMatch.PAIR to LIST, match(spy))
            }
            store(plain(spy).with(StalkerwareMatch.FILE))
            apps.install(app(spy))
            scan(spy)
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
            engine.scanError = IOException("EIO")
            store(failedRow(spy).with(StalkerwareMatch.FILE))
            scan(spy)
            assertEquals(ScanStatus.FAILED to (StalkerwareMatch.FILE to LIST), stored(spy).status to match(spy))
        }

    @Test
    fun list_uninstalled_keeps_the_match_with_its_date() =
        runTest {
            val before = listOf(plain(spy).with(StalkerwareMatch.FILE), plain(other).with(StalkerwareMatch.NONE))
            before.forEach(::store)
            for (row in before) apps.install(app(row.packageName))
            listAt = null
            val s = scanner(this)
            s.rematchStalkerware()
            s.rematchHashes()
            for (row in before) assertEquals(row.stalkerwareMatch to LIST, match(row.packageName))
            scan(spy)
            assertEquals("analysed again without a list", StalkerwareMatch.FILE to LIST, match(spy))
        }

    @Test
    fun updated_app_with_other_files_is_compared_again() =
        runTest {
            store(plain(spy).with(StalkerwareMatch.NONE))
            val paths = listOf("/data/app/$spy/two.apk")
            apps.install(appFacts(spy, version = 2, paths = paths).copy(pairValues = listOf(pair(spy))))
            refused = IOException("EIO")
            scanner(this).scanPackages(listOf(spy))
            assertEquals("not the answer of the old files", null to null, match(spy))

            refused = null
            listed += hashOf(paths.single())
            assertEquals(1, scanner(this).rematchStalkerware())
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
        }

    @Test
    fun list_match_does_not_change_the_verdict() =
        runTest {
            val names = listOf(spy, other)
            apps.install(app(spy))
            apps.install(app(other).copy(accessibilityEnabled = true))
            engine.malware += file(other)
            second = null
            scan(spy, other)
            val without = names.map(::stored)
            second = StalkerwareMatcher(list) { listAt }
            listed += names.map(::file)
            scan(spy, other)
            for ((name, before) in names zip without) {
                val now = stored(name)
                assertEquals(StalkerwareMatch.FILE to LIST, match(name))
                assertEquals(name, before, now.copy(stalkerwareMatch = null, stalkerwareListAtUnix = null))
            }
            assertEquals(AppVerdict.LOW to AppVerdict.KNOWN_MALWARE, stored(spy).verdict to stored(other).verdict)
        }

    /** Known before anything is stored: whatever an app merits, it is told once. */
    @Test
    fun an_app_of_high_risk_in_the_list_gets_one_alert() =
        runTest {
            answer = policyAnswer()
            listed += file(spy)
            apps.install(app(spy).copy(accessibilityEnabled = true))
            val s = scanner(this)
            s.scanPackages(listOf(spy))
            assertEquals(AppVerdict.HIGH, stored(spy).verdict)
            assertEquals(1, results.writes.count { it.startsWith("mark") })
            s.reconcile()
            s.rematchStalkerware()
            assertEquals(listOf("mark $spy STALKERWARE_LIST"), results.writes.filter { it.startsWith("mark") })
        }

    /** A comparison that changes no alert writes its own columns only, and tells nobody. */
    @Test
    fun a_new_date_alone_writes_only_the_comparison() =
        runTest {
            val rows = listOf(plain(spy).with(StalkerwareMatch.PAIR, LIST - 1), plain(other).with(null, null))
            rows.forEach(::store)
            listed += file(spy)
            assertEquals(2, scanner(this).rematchStalkerware())
            assertEquals(setOf("compared $spy", "compared $other"), results.writes.toSet())
            assertEquals(StalkerwareMatch.FILE to LIST, match(spy))
            assertEquals(StalkerwareMatch.NONE to LIST, match(other))
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun cancelled_comparison_stores_nothing_and_closes() =
        runTest {
            store(plain(spy))
            refused = CancellationException("stop")
            val s = scanner(this)
            assertThrows(CancellationException::class.java) { runBlocking { s.rematchStalkerware() } }
            assertEquals(null to null, match(spy))
            assertEquals(ScanStatus.COMPLETE, stored(spy).status)
        }

    /** What the row says, as the screens read it: a match with any list, «not in it» only with the one of now. */
    @Test
    fun the_date_stored_is_the_one_the_screens_ask_for() =
        runTest {
            apps.install(app(spy))
            scan(spy)
            val row = stored(spy)
            val matched = row.stalkerwareMatch != StalkerwareMatch.NONE
            val now = LIST * 1000
            assertEquals(Compared.NONE, comparedWith(matched, row.stalkerwareListAtUnix, LIST, now))
            assertEquals(Compared.NOT_COMPARED, comparedWith(matched, row.stalkerwareListAtUnix, LIST + 1, now))
        }

    private companion object {
        const val LIST = 1_700_000_000L
        val PAIR_NOW = StalkerwareMatch.PAIR to LIST
    }
}
