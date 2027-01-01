// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.reasonText
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.HASHES_KIND
import io.github.egt17baa.egtkorin.lists.ListFileNames
import io.github.egt17baa.egtkorin.lists.STALKERWARE_KIND
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.apps.LIST_AT
import io.github.egt17baa.egtkorin.ui.apps.WATCHED
import io.github.egt17baa.egtkorin.ui.apps.hiddenRow
import io.github.egt17baa.egtkorin.ui.apps.listed
import io.github.egt17baa.egtkorin.ui.apps.listedRow
import io.github.egt17baa.egtkorin.ui.apps.malwareRow
import io.github.egt17baa.egtkorin.ui.apps.scanRow
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.io.IOException

/** What is put in a report and how it is saved, over a phone of ours. Nothing is looked at but what it writes. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class, qualifiers = "es")
@Suppress("TooManyFunctions") // One test per claim.
class ReportSaverTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val document = Uri.parse("content://docs/1")
    private val other = Uri.parse("content://docs/2")
    private var now = LIST_AT * 1000 + DAY_MS

    /** What is stored of the app, and what the next scan writes of it: null, the scan stores nothing. */
    private var stored: AppScanResultEntity? = null
    private var found: AppScanResultEntity? = scanRow(WATCHED)
    private var installed: ReportData? = reportData()
    private val order = mutableListOf<String>()
    private val written = mutableListOf<Pair<Uri, String>>()
    private var scanning: suspend () -> Unit = {}
    private var writing: suspend () -> Saved = { Saved.Done(SHA) }
    private val lists by lazy { generation(LIST_AT) }
    private var active: ActiveLists? = null

    @Before
    fun setUp() {
        active = lists
        ShadowLog.clear()
    }

    private fun reportData() =
        ReportData(
            label = Read.Value("Made up"),
            packageName = WATCHED,
            versionCode = Read.Value(12),
            versionName = Read.Value("1.2"),
            files = Read.Value(listOf(ReportFileHash("base.apk", Read.Value("ab".repeat(32))))),
            certificates = Read.Value(listOf("cd".repeat(32))),
            firstInstall = Read.Value(1),
            lastUpdate = Read.Value(1),
            installer = Read.Value(null),
            installerConfirmed = true,
            granted = Read.Value(emptyList()),
            grantedUnread = emptyList(),
            active = Read.Value(emptyList()),
            activeUnread = emptyList(),
            declaresVpn = Read.Value(false),
            analysedAt = Read.Failed,
            level = Read.Failed,
            reasons = Read.Failed,
            lists = emptyList(),
            phoneModel = "Phone",
            androidVersion = "15",
            appVersion = "1.0",
            madeAtMs = now,
        )

    private fun generation(
        at: Long,
        spyLicence: String = ""","license":"CC BY 4.0"""",
    ): ActiveLists {
        val dir = tmp.newFolder()
        val files = mapOf(HASHES_KIND to "hashes-00.khs", STALKERWARE_KIND to "stalkerware-00.khs")
        val spy = """{"name":"Spy source","url":"https://example.org/s"$spyLicence}"""
        val one = """{"name":"First","url":"https://example.org/1","license":"BSD-2-Clause"}"""
        val two = """{"name":"Second","url":"https://example.org/2","license":"CC0-1.0"}"""
        val entries =
            listOf(
                """{"kind":"hashes","file":"hashes-00.khs","sources":[$one,$two]}""",
                """{"kind":"stalkerware","file":"stalkerware-00.khs","sources":[$spy]}""",
            )
        File(dir, ListFileNames.MANIFEST).writeText("""{"format":1,"lists":[${entries.joinToString(",")}]}""")
        val made = files.mapValues { File(dir, it.value).apply { createNewFile() } }
        return ActiveLists(at, made, named = files.keys, withheld = emptySet(), incomplete = emptySet())
    }

    private fun TestScope.saver() =
        ReportSaver(
            ReportSources(
                scan = { names, force ->
                    order += "scan $names $force"
                    scanning()
                    found?.let { stored = it.copy(firstInstallTime = 1, scannedAtMs = now) }
                    if (found == null) 0 else 1
                },
                row = { name ->
                    order += "row"
                    stored?.takeIf { it.packageName == name }
                },
                read = { name ->
                    order += "read"
                    installed?.takeIf { it.packageName == name }
                },
                lists = { active },
                write = { uri, bytes ->
                    order += "write"
                    written += uri to String(bytes)
                    writing()
                },
                resources = context::getResources,
                clock = { now },
                keep = { order += "keep $it" },
                release = { order += "release $it" },
            ),
            this,
        )

    /** The report of the app whose scan now finds [row]. */
    private fun report(row: AppScanResultEntity?): String {
        found = row
        written.clear()
        runTest {
            saver().save(WATCHED, document)
            advanceUntilIdle()
        }
        return written.single().second
    }

    private fun words(line: ReportLine) = ReportWordsForTests.ES.texts.getValue(line)

    /** What the report says of the level: each of its sentences. */
    private fun levels(row: AppScanResultEntity): List<String> {
        val start = words(ReportLine.LEVEL).substringBefore("%1")
        return report(row).lines().filter { it.startsWith(start) }.map { it.substringAfter(": ") }
    }

    private fun lists(row: AppScanResultEntity): List<String> {
        val start = words(ReportLine.LIST).substringBefore("%1")
        return report(row).lines().filter { it.startsWith(start) }
    }

    private fun listLine(
        source: String,
        licence: String,
        at: String,
    ) = words(ReportLine.LIST).replace("%1\$s", source).replace("%2\$s", licence).replace("%3\$s", at)

    private val day = "2023-11-14"

    @Test
    fun the_app_is_analysed_again_before_anything_is_read() {
        val text = report(hiddenRow())
        val steps = listOf("row", "scan [$WATCHED] true", "row", "read", "write")
        assertEquals(listOf("keep $document") + steps + "release $document", order)
        assertTrue(text, text.startsWith("Datos técnicos leídos por EgtKorin 1.0"))
        assertTrue(text, "Nivel en EgtKorin tras su análisis del " in text)
        assertEquals(document, written.single().first)
    }

    /** With the scan off, or with one that stores nothing, what is stored is of before: nothing of it is given. */
    @Test
    fun an_analysis_of_before_gives_no_level() {
        stored = listedRow().copy(firstInstallTime = 1, scannedAtMs = now - 1)
        val earlier = report(null)
        assertTrue(earlier, words(ReportLine.LEVEL_NOT_GIVEN) in earlier)
        assertTrue(earlier, words(ReportLine.EARLIER_MATCH) in earlier)
        assertFalse(earlier, "Spy source" in earlier)
        assertFalse(earlier, "Nivel en EgtKorin" in earlier)
        assertFalse(earlier, words(ReportLine.REASONS) + ":" in earlier)
        for (none in listOf(hiddenRow().copy(firstInstallTime = 1, scannedAtMs = now - 1), null)) {
            stored = none
            val text = report(null)
            assertTrue(text, words(ReportLine.LEVEL_NOT_GIVEN) in text)
            assertFalse(text, words(ReportLine.EARLIER_MATCH) in text)
        }
    }

    /**
     * The analysis made now failed, or the list went away: the match that its row keeps is of before, and is not given
     * as of this one beside the fingerprint of a file that nobody compared.
     */
    @Test
    fun a_match_kept_from_an_earlier_analysis_is_never_of_this_one() {
        val kept =
            mapOf(
                "failed" to listedRow().copy(status = ScanStatus.FAILED, failure = ScanFailure.FILE_TOO_LARGE),
                "with an earlier list" to listedRow().copy(stalkerwareListAtUnix = LIST_AT - 1),
                "with a list of no date" to listedRow().copy(stalkerwareListAtUnix = null),
                "known, with an earlier list" to malwareRow().copy(hashesListAtUnix = LIST_AT - 1),
            )
        for ((why, row) in kept) onlyTheEarlierMatch(why, report(row))
        active = null
        onlyTheEarlierMatch("with no list now", report(listedRow()))
        onlyTheEarlierMatch("with no date nor list", report(listedRow().copy(stalkerwareListAtUnix = null)))
    }

    /** What is installed is what [row] is of. */
    private fun of(row: AppScanResultEntity) =
        reportData().copy(versionCode = Read.Value(row.versionCode), lastUpdate = Read.Value(row.lastUpdateTime))

    /** The date of a match says what was compared: what was stored before changes nothing. */
    @Test
    fun a_match_with_the_list_of_now_is_given() {
        val updated = listedRow().copy(lastUpdateTime = 2)
        val signed = listedRow(StalkerwareMatch.PAIR)
        val cases =
            mapOf(
                "not updated" to (listedRow() to listedRow()),
                "updated" to (listedRow() to updated),
                "another version" to (listedRow() to listedRow().copy(versionCode = 13)),
                "its name and signer" to (signed to signed.copy(lastUpdateTime = 2)),
                "its name and signer before" to (signed to updated),
                "none before" to (null to updated),
                "not listed before" to (hiddenRow() to updated),
                "another list before" to (listedRow().copy(stalkerwareListAtUnix = LIST_AT - 1) to updated),
            )
        for ((why, rows) in cases) {
            val (before, row) = rows
            stored = before
            installed = of(row)
            val text = report(row)
            assertTrue("$why: $text", "Spy source" in text)
            assertFalse("$why: $text", words(ReportLine.EARLIER_MATCH) in text)
        }
    }

    /** What one list says of now is not left out by what the other kept: that one is only an earlier match. */
    @Test
    fun each_list_is_judged_by_itself() {
        val both = malwareRow().listed()
        val spy = "Spy source"
        val malware = "First"
        val cases =
            mapOf(
                both.copy(stalkerwareListAtUnix = LIST_AT - 1) to (malware to spy),
                both.copy(hashesListAtUnix = LIST_AT - 1) to (spy to malware),
            )
        for ((row, lists) in cases) {
            val (now, kept) = lists
            val text = report(row)
            assertTrue(text, now in text)
            assertFalse(text, kept in text)
            assertFalse(text, words(ReportLine.LEVEL_NOT_GIVEN) in text)
            assertTrue(text, "Nivel en EgtKorin" in text)
            assertEquals(text, 1, text.lines().count { it == words(ReportLine.EARLIER_MATCH) })
        }
        val known = report(both.copy(hashesListAtUnix = LIST_AT - 1))
        assertFalse(known, context.getString(R.string.apps_verdict_known_malware) in known)
        // That match was in the place of the risk, which is not known without it.
        for (risk in listOf("alto", "medio", "bajo")) assertFalse(known, "Riesgo $risk" in known)
        assertTrue(known, context.getString(R.string.apps_shield_not_rematched) in known)
        val listed = report(both.copy(stalkerwareListAtUnix = LIST_AT - 1))
        assertFalse(listed, context.getString(R.string.apps_watch_listed_title) in listed)
        assertTrue(listed, context.getString(R.string.apps_watch_not_compared) in listed)
        assertFalse("both of now", words(ReportLine.EARLIER_MATCH) in report(both))
        val neither = both.copy(stalkerwareListAtUnix = LIST_AT - 1, hashesListAtUnix = LIST_AT - 1)
        onlyTheEarlierMatch("neither", report(neither))
    }

    /** Said after all that the analysis says. */
    @Test
    fun a_list_that_no_longer_has_it_is_an_earlier_match() {
        val changed = listOf(hiddenRow().copy(lastUpdateTime = 2), hiddenRow().copy(versionCode = 13))
        for (before in listOf(listedRow(), malwareRow())) {
            for (row in changed) {
                stored = before
                installed = of(row)
                val said = report(row).lines()
                val earlier = said.indexOf(words(ReportLine.EARLIER_MATCH))
                assertFalse("$said", words(ReportLine.LEVEL_NOT_GIVEN) in said)
                assertTrue("$said", said.indexOfLast { it.startsWith("Nivel en EgtKorin") } in 0 until earlier)
                assertTrue("$said", said.indexOfLast { it.startsWith(words(ReportLine.REASONS)) } in 0 until earlier)
            }
            installed = of(hiddenRow())
            stored = before
            assertFalse("the same files", words(ReportLine.EARLIER_MATCH) in report(hiddenRow()))
        }
        // It was in both lists, and is in one: of the other the same is said.
        val both = malwareRow().listed()
        for (row in listOf(malwareRow(), listedRow(StalkerwareMatch.PAIR))) {
            for (updated in listOf(true, false)) {
                stored = both
                val now = if (updated) row.copy(lastUpdateTime = 2) else row
                installed = of(now)
                val said = report(now)
                assertFalse(said, words(ReportLine.LEVEL_NOT_GIVEN) in said)
                assertEquals(said, updated, words(ReportLine.EARLIER_MATCH) in said)
            }
        }
        stored = hiddenRow()
        installed = of(changed.first())
        assertFalse("none before", words(ReportLine.EARLIER_MATCH) in report(changed.first()))
    }

    /** The row is written again by the analysis that the report asks for, and may lose what it said. */
    @Test
    fun a_match_that_the_new_analysis_lost_is_said() {
        val failed = scanRow(WATCHED, AppVerdict.UNSCANNED, ScanStatus.FAILED, failure = ScanFailure.TIME_LIMIT)
        for (before in listOf(malwareRow(), listedRow())) {
            stored = before
            onlyTheEarlierMatch("$before", report(failed))
        }
        stored = hiddenRow()
        assertFalse("none before", words(ReportLine.EARLIER_MATCH) in report(failed))
        // Updated again before it was read.
        stored = malwareRow()
        installed = reportData().copy(versionCode = Read.Value(13))
        onlyTheEarlierMatch("updated", report(hiddenRow()))
    }

    private fun onlyTheEarlierMatch(
        why: String,
        text: String,
    ) {
        assertTrue("$why: $text", words(ReportLine.LEVEL_NOT_GIVEN) in text)
        assertTrue("$why: $text", words(ReportLine.EARLIER_MATCH) in text)
        for (never in listOf("Nivel en EgtKorin", words(ReportLine.REASONS), "Datos de la lista", "Spy source")) {
            assertFalse("$why, $never: $text", never in text)
        }
    }

    /** Updated between the analysis and the reading: the analysis is not of what is installed. */
    @Test
    fun an_analysis_of_another_version_gives_no_level() {
        installed = reportData().copy(versionCode = Read.Value(13))
        val text = report(listedRow())
        assertTrue(text, words(ReportLine.LEVEL_NOT_GIVEN) in text)
        assertTrue(text, words(ReportLine.EARLIER_MATCH) in text)
        assertFalse(text, "Nivel en EgtKorin" in text)
    }

    /** One that waits for a long scan to end, or that fails: the report is made without it. */
    @Test
    fun a_scan_that_does_not_end_or_fails_does_not_stop_the_report() {
        for (ends in listOf<suspend () -> Unit>({ awaitCancellation() }, { throw IOException(WATCHED) })) {
            scanning = ends
            stored = null
            val text = report(hiddenRow())
            assertTrue(text, words(ReportLine.LEVEL_NOT_GIVEN) in text)
        }
        assertEquals("nothing logged", emptyList<Any>(), ShadowLog.getLogs().filter { it.tag == "EgtKorin" })
    }

    @Test
    fun the_level_is_what_the_sheet_says() {
        val hidden = levels(hiddenRow())
        assertEquals(context.getString(R.string.apps_watch_hidden_title), hidden.first())
        assertTrue("$hidden", hidden.any { "Riesgo alto" in it })
        val child = scanRow(WATCHED).copy(watchLevel = WatchLevel.DECLARED, monitoringMark = MonitoringMark.CHILD)
        val declared = levels(child)
        assertTrue("$declared", declared.any { "control parental" in it })
        assertTrue("a low risk is not said: $declared", declared.none { "Riesgo" in it })
        val compared = scanRow(WATCHED).copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = LIST_AT)
        assertEquals("none", listOf(words(ReportLine.LEVEL_NONE)), levels(compared))
        val malware = levels(malwareRow())
        assertTrue("$malware", malware.any { "First y Second" in it })
    }

    @Test
    fun reasons_are_the_sentences_of_the_sheet() {
        val reasons = report(hiddenRow()).lines().filter { it.startsWith(words(ReportLine.REASONS)) }
        val said = reasonText(RiskReason.ACCESSIBILITY_ACTIVE)!!
        assertEquals(hiddenRow().reasons.size, reasons.size)
        assertTrue("$reasons", reasons.any { it.endsWith(": " + context.getString(said)) })
        val failed = scanRow(WATCHED, AppVerdict.HIGH, ScanStatus.FAILED, failure = ScanFailure.TIME_LIMIT)
        val none = report(failed.copy(reasons = hiddenRow().reasons))
        assertFalse(none, words(ReportLine.REASONS) + ":" in none)
        assertTrue(none, words(ReportLine.LEVEL_NOT_GIVEN) in none)
        assertFalse(none, "Riesgo alto" in none)
    }

    /** What is pending, not compared, half done or with old lists is said with the sentences of the sheet. */
    @Test
    fun what_is_not_known_is_never_silent() {
        fun says(
            id: Int,
            row: AppScanResultEntity,
        ) {
            val said = levels(row)
            assertTrue("${context.getString(id)} in $said", said.any { context.getString(id) in it })
            assertFalse("$said", words(ReportLine.LEVEL_NONE) in said)
        }
        val low = scanRow(WATCHED)
        val compared = low.copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = LIST_AT)
        says(R.string.apps_watch_pending, compared.copy(watchState = WatchState.PENDING))
        says(R.string.apps_watch_unknown, compared.copy(watchState = WatchState.UNKNOWN))
        says(
            R.string.apps_watch_unknown,
            hiddenRow().copy(watchState = WatchState.UNKNOWN),
        )
        says(R.string.apps_watch_not_compared, low.copy(stalkerwareListAtUnix = null))
        says(
            R.string.apps_watch_not_compared,
            compared.copy(stalkerwareListAtUnix = LIST_AT - 1),
        )
        says(
            R.string.apps_shield_not_rematched,
            compared.copy(hashesListAtUnix = LIST_AT - 1),
        )
        says(R.string.apps_partial_trackers, compared.copy(status = ScanStatus.PARTIAL))
        now = LIST_AT * 1000 + 8 * DAY_MS
        says(R.string.check_lists_old, compared)
        says(R.string.apps_watch_not_compared, compared)
    }

    @Test
    fun a_list_that_came_out_incomplete_is_said() {
        active = lists.copy(incomplete = setOf(STALKERWARE_KIND, HASHES_KIND))
        val none = scanRow(WATCHED).copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = LIST_AT)
        val said = levels(none)
        for (id in listOf(
            R.string.apps_watch_list_incomplete,
            R.string.hash_list_incomplete,
        )) {
            assertTrue("$said", context.getString(id) in said)
        }
    }

    /** One line for each source, with the licence and the date that the signed manifest gives of that very list. */
    @Test
    fun a_match_says_its_list_and_never_that_of_another() {
        assertEquals(listOf(listLine("Spy source", "CC BY 4.0", day)), lists(listedRow()))
        val both = malwareRow().listed()
        val malware = listOf(listLine("First", "BSD-2-Clause", day), listLine("Second", "CC0-1.0", day))
        assertEquals(malware, lists(malwareRow()))
        assertEquals(listOf(listLine("Spy source", "CC BY 4.0", day)) + malware, lists(both))
        assertEquals("no match, no list", emptyList<String>(), lists(hiddenRow()))

        val unread = words(ReportLine.NOT_READ)
        active = generation(LIST_AT + 1)
        assertEquals("that of another", emptyList<String>(), lists(both))
        active = generation(LIST_AT, spyLicence = "")
        assertEquals(listOf(listLine("Spy source", unread, day)), lists(listedRow()))
        File(lists.files.getValue(HASHES_KIND).parentFile, ListFileNames.MANIFEST).writeText("{")
        active = lists
        assertEquals("no manifest", listOf(listLine(unread, unread, day)), lists(malwareRow()))
    }

    @Test
    fun a_match_is_never_without_what_it_was_compared_with() {
        val said = levels(listedRow())
        assertTrue("$said", said.any { "Spy source" in it && Formats.date(LIST_AT) in it })
    }

    @Test
    fun the_result_waits_for_who_comes_back() =
        runTest {
            val saver = saver()
            val gate = CompletableDeferred<Saved>()
            writing = { gate.await() }
            saver.save(WATCHED, document)
            advanceUntilIdle()
            assertEquals(WATCHED, saver.state.value.saving)
            assertNull(saver.state.value.ended[WATCHED])

            gate.complete(Saved.Failed(leftBehind = true))
            advanceUntilIdle()
            val end = ReportEnd(Saved.Failed(leftBehind = true), document)
            assertEquals(ReportSaves(ended = mapOf(WATCHED to end)), saver.state.value)
            saver.seen(WATCHED, ReportEnd(Saved.NotTouched, document))
            saver.forgetSeen(WATCHED)
            assertEquals("another result", end, saver.state.value.ended[WATCHED])
            saver.seen(WATCHED, end)
            saver.forgetSeen(WATCHED)
            assertEquals(ReportSaves(), saver.state.value)
        }

    /** The document that the picker made for the one refused is there, empty: it is not left unsaid. */
    @Test
    fun a_second_save_does_not_begin_while_one_goes_on() =
        runTest {
            val saver = saver()
            val gate = CompletableDeferred<Saved>()
            writing = { gate.await() }
            saver.save(WATCHED, document)
            saver.save(WATCHED, other)
            saver.save("com.example.other", other)
            advanceUntilIdle()
            assertEquals(listOf(document), written.map { it.first })
            assertEquals(ReportEnd(Saved.NotMade, other), saver.state.value.ended["com.example.other"])
            gate.complete(Saved.Done(SHA))
            advanceUntilIdle()
            assertEquals(ReportEnd(Saved.Done(SHA), document), saver.state.value.ended[WATCHED])
            saver.save(WATCHED, other)
            assertNull("the earlier result is not that of this one", saver.state.value.ended[WATCHED])
            advanceUntilIdle()
            assertEquals(listOf(document, other), written.map { it.first })
        }

    @Test
    fun an_app_that_is_gone_or_cannot_be_read_writes_nothing() =
        runTest {
            val saver = saver()
            installed = null
            saver.save(WATCHED, document)
            advanceUntilIdle()
            val gone = ReportEnd(Saved.AppGone, document)
            assertEquals(ReportSaves(ended = mapOf(WATCHED to gone)), saver.state.value)
            assertEquals(emptyList<Any>(), written)
        }

    @Test
    fun a_failure_of_ours_is_a_result_too_and_is_not_logged() =
        runTest {
            val saver = saver()
            writing = { throw IOException(WATCHED) }
            saver.save(WATCHED, document)
            advanceUntilIdle()
            val end = ReportEnd(Saved.Failed(leftBehind = true), document)
            assertEquals(ReportSaves(ended = mapOf(WATCHED to end)), saver.state.value)
            stored = null
            val broken = ReportSaver(failing(), this)
            broken.save(WATCHED, document)
            advanceUntilIdle()
            assertEquals(ReportEnd(Saved.NotMade, document), broken.state.value.ended[WATCHED])
            assertEquals(emptyList<Any>(), ShadowLog.getLogs().filter { it.tag == "EgtKorin" })
        }

    /** The permission goes with the activity that chose the place, which may close before anything is written. */
    @Test
    fun the_document_is_kept_while_it_is_saved_and_let_go_whatever_happens() =
        runTest {
            val saver = saver()
            val gate = CompletableDeferred<Saved>()
            writing = { gate.await() }
            saver.save(WATCHED, document)
            assertEquals("before anything else, at once", listOf("keep $document"), order)
            advanceUntilIdle()
            saver.save("com.example.other", other)
            assertEquals("not written yet", "write", order.last())
            gate.complete(Saved.Done(SHA))
            advanceUntilIdle()
            assertEquals("release $document", order.last())

            order.clear()
            ReportSaver(failing(), this).save(WATCHED, document)
            advanceUntilIdle()
            assertEquals(listOf("keep $document", "release $document"), order)
        }

    /** «Salir ya» and the result: what the person saw is forgotten with the screen, and not what they did not. */
    @Test
    fun only_a_result_that_was_seen_is_forgotten() =
        runTest {
            val saver = saver()
            saver.save(WATCHED, document)
            advanceUntilIdle()
            val end = ReportEnd(Saved.Done(SHA), document)
            saver.forgetSeen(WATCHED)
            assertEquals(end, saver.state.value.ended[WATCHED])
            saver.seen(WATCHED, end)
            assertEquals(end, saver.state.value.ended[WATCHED])
            saver.forgetSeen("com.example.other")
            assertEquals(end, saver.state.value.ended[WATCHED])
            saver.forgetSeen(WATCHED)
            assertEquals(ReportSaves(), saver.state.value)
            // Another one of the same app, which nobody saw.
            saver.save(WATCHED, document)
            advanceUntilIdle()
            saver.forgetSeen(WATCHED)
            assertEquals(end, saver.state.value.ended[WATCHED])
        }

    /** The same result of the same document twice: having seen the first is not having seen the second. */
    @Test
    fun a_result_seen_before_is_not_the_one_of_a_new_save() =
        runTest {
            val saver = saver()
            val end = ReportEnd(Saved.Done(SHA), document)
            saver.save(WATCHED, document)
            advanceUntilIdle()
            saver.seen(WATCHED, end)
            saver.save(WATCHED, document)
            advanceUntilIdle()
            saver.forgetSeen(WATCHED)
            assertEquals(end, saver.state.value.ended[WATCHED])
        }

    private fun failing() =
        ReportSources(
            scan = { _, _ -> 0 },
            row = { null },
            read = { throw SecurityException(WATCHED) },
            lists = { null },
            write = { _, _ -> error("not written") },
            resources = context::getResources,
            clock = { now },
            keep = { order += "keep $it" },
            release = { order += "release $it" },
        )

    private companion object {
        const val DAY_MS = 86_400_000L
        const val SHA = "ef"
    }
}
