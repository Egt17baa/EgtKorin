// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.os.Bundle
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.apps.masked
import io.github.egt17baa.egtkorin.apps.walk
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSystemClock
import java.security.MessageDigest
import java.time.Duration
import java.util.Base64

/**
 * What an app that can read notifications gets from the alert of a file with a risk: that EgtKorin has something to say
 * of a file, and nothing else (Robolectric, API 35, English texts). The whole notification is walked, intents included.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class FileAlertNeutralTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val port = AppAlerts.managerPort(context)
    private val cutter = Cutter()
    private val results = FakeFileScanDao(cutter)
    private val qdao = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)

    private class Process(
        val alerts: FileAlerts,
        val ledger: FileAlertLedger,
        val sweeper: AlertSweeper,
    ) {
        fun sweep(): Int = runBlocking { sweeper.sweep(SweepReason.APP_START) }
    }

    /** A new process: new objects over what is on disk; what was only in memory is gone. */
    private fun process(
        over: Context = context,
        port: AlertPort = this.port,
        on: Boolean = true,
    ): Process {
        forgetMemory()
        val alerts = FileAlerts(over, port)
        val ledger = FileAlertLedger(results, qdao, restored, alerts) { on }
        return Process(alerts, ledger, AlertSweeper(listOf(ledger), port, alerts::canPost))
    }

    @Before
    @After
    fun forgetMemory() {
        FileAlertTags.forgetMemory()
    }

    @Before
    fun channel() = FileAlerts(context, port).createChannel()

    // ---- what is inside ----

    @Test
    fun no_part_of_the_alert_of_a_risk_tells_the_file_or_what_was_found() {
        val alerts = process().alerts
        for (row in listOf(listed(PATH), risky(OTHER))) assertEquals(Published.POSTED, alerts.publish(row, null))

        assertEquals(2, up().size)
        for (posted in up()) {
            val inside = walk(posted)
            assertTrue("the walk reaches the intents", inside.keys.any { it.startsWith("contentIntent.") })
            for (text in TELLING + listOf(PATH, OTHER).flatMap(::derived)) {
                val told = inside.filterValues { it.contains(text, ignoreCase = true) }
                assertTrue("$told tells $text", told.isEmpty())
            }
        }
    }

    @Test
    fun the_alert_says_only_to_open_the_app() {
        val alerts = process().alerts
        for (row in listOf(listed(PATH), risky(OTHER))) alerts.publish(row, null)
        for (posted in up()) {
            val n = posted.notification
            assertEquals("EgtKorin alert about a file", n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
            val text = n.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
            assertEquals("Open EgtKorin to see the details.", text)
            assertEquals(listOf("See details"), n.actions.map { it.title.toString() })
            assertNull(n.extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        }
    }

    @Test
    fun the_alerts_of_every_risk_are_equal() {
        val seen =
            listOf(listed(PATH), risky(OTHER), risky(PATH).copy(sha256 = null)).map { row ->
                up().forEach { manager.cancel(it.tag, it.id) }
                assertEquals(Published.POSTED, process().alerts.publish(row, null))
                masked(walk(up().single()))
            }
        assertEquals(seen[0], seen[1])
        assertEquals(seen[0], seen[2])
    }

    @Test
    fun the_alerts_of_every_risk_are_equal_in_a_sweep() {
        val seen =
            listOf(listed(PATH), risky(OTHER)).map { row ->
                up().forEach { manager.cancel(it.tag, it.id) }
                results.rows.value = emptyMap()
                store(row)
                assertEquals(1, process().sweep())
                masked(walk(up().single()))
            }
        assertEquals(seen[0], seen[1])
    }

    /** The alert of a known match says its name; what its intents carry does not name the file. */
    @Test
    fun the_intents_of_a_match_not_moved_do_not_name_the_file() {
        process().alerts.publish(notMoved(PATH), null)
        val inside = walk(up().single())
        assertTrue(inside.values.any { NAME in it })
        val outside = inside.filterKeys { "ntent" in it || it.startsWith("sbn.") }
        assertTrue("${outside.keys}", outside.keys.any { it.startsWith("deleteIntent.") })
        for (text in derived(PATH) + NAME) {
            val told = outside.filterValues { it.contains(text, ignoreCase = true) }
            assertTrue("$told tells $text", told.isEmpty())
        }
    }

    @Test
    fun the_tag_is_random_and_not_used_again_once_the_alert_is_withdrawn() {
        val alerts = process().alerts
        alerts.publish(listed(PATH), null)
        val first = up().single().tag
        assertTrue(first, Regex("[0-9a-f]{32}").matches(first))
        alerts.publish(listed(PATH).copy(sha256 = "b".repeat(64)), null)
        assertEquals("in its place", first, up().single().tag)

        alerts.publish(risky(PATH).copy(verdict = FileVerdict.NO_MATCH, findings = emptyList()), null)
        assertTrue(up().isEmpty())
        alerts.publish(listed(PATH), null)
        assertFalse("not worked out from the path", up().single().tag == first)
    }

    // ---- a file already alerted that enters the list ----

    /** What an app that reads notifications gets while [block] runs: every alert posted or taken down, in order. */
    private fun told(block: (AlertPort) -> Unit): List<String> {
        val all = mutableListOf<String>()
        block(
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    all += "posted $tag ${notification.groupAlertBehavior}"
                    port.notify(tag, id, notification)
                }

                override fun cancel(
                    tag: String?,
                    id: Int,
                ) {
                    if (port.active().any { it.tag == tag && it.id == id }) all += "down $tag"
                    port.cancel(tag, id)
                }
            },
        )
        return all
    }

    private fun enters(
        path: String,
        row: FileScanResultEntity = listed(path),
    ) = store(row.copy(alertedKind = results.rows.value[path]?.alertedKind))

    /** The other risk, [OTHER], goes through the same steps, and nothing is told of either. */
    @Test
    fun a_file_that_enters_the_list_with_its_alert_up_tells_nothing() {
        store(risky(PATH), risky(OTHER))
        process().sweep()
        val before = up().associate { it.tag to masked(walk(it)) to it.postTime }
        enters(PATH)

        val told = told { process(port = it).sweep() }

        assertEquals("the same as the other risk", emptyList<String>(), told)
        assertEquals(before, up().associate { it.tag to masked(walk(it)) to it.postTime })
        assertEquals("STALKERWARE_LIST", results.rows.value[PATH]!!.alertedKind)
        assertEquals("once", emptyList<String>(), told { process(port = it).sweep() })
    }

    /** What is told is what a file seen for the first time tells: no tag is posted twice. */
    @Test
    fun a_file_that_enters_the_list_with_its_alert_dismissed_is_as_one_never_seen() {
        store(risky("$DIR/a.docm"), risky("$DIR/b.docm"))
        process().sweep()
        val others = tags()

        fun dismiss() = up().filter { it.tag !in others }.forEach { manager.cancel(it.tag, it.id) }
        store(risky(PATH), risky(OTHER))
        process().sweep()
        val earlier = tags() - others
        dismiss()
        val late =
            told {
                enters(PATH)
                process(port = it).sweep()
            }
        assertEquals("$late", 3, up().size)
        assertTrue("$late", late.none { said -> earlier.any { it in said } })
        dismiss()

        val first =
            told {
                store(risky(THIRD))
                process(port = it).sweep()
            }

        fun form(said: List<String>) = said.map { it.replace(Regex("[0-9a-f]{32}"), "tag") }
        assertEquals(form(first), form(late))
        assertEquals("STALKERWARE_LIST", results.rows.value[PATH]!!.alertedKind)
        assertEquals("once", emptyList<String>(), told { process(port = it).sweep() })
    }

    /** One that the system dropped, or the user took away, before its mark was stored. */
    @Test
    fun a_file_that_enters_the_list_before_its_mark_is_stored_tells_no_more_than_another_risk() {
        val silent =
            object : AlertPort by port {
                override fun active() = emptyList<StatusBarNotification>()
            }
        val seen =
            listOf(false, true).map { inList ->
                val path = if (inList) PATH else OTHER
                store(risky(path))
                process(port = silent).sweep()
                assertNull("not listed yet", results.rows.value[path]!!.alertedKind)
                if (inList) enters(path)
                val shown = told { process(port = it).sweep() }
                up().forEach { manager.cancel(it.tag, it.id) }
                store(risky(path))
                process(port = silent).sweep()
                val tag = checkNotNull(FileAlertTags(context).get(path))
                manager.cancel(tag, FileAlerts.ID)
                if (inList) enters(path)
                val dropped = told { process(port = it).sweep() }
                up().forEach { manager.cancel(it.tag, it.id) }
                results.rows.value = emptyMap()
                process().sweep()
                (shown + dropped).map { it.replace(tag, "same") }
            }
        assertEquals(seen[0], seen[1])
    }

    /** One not listed yet when the app closed is posted again in silence, in the list or not. */
    @Test
    fun an_alert_left_waiting_is_posted_again_in_silence_in_the_list_or_not() {
        val silent =
            object : AlertPort by port {
                override fun active() = emptyList<StatusBarNotification>()
            }
        for (row in listOf(listed(PATH), risky(OTHER))) {
            assertEquals(Published.NOTHING, process(port = silent).alerts.publish(risky(row.path), null))
            val tag = FileAlertTags(context).get(row.path)
            manager.cancel(tag, FileAlerts.ID)
            assertEquals(Published.POSTED, process().alerts.publish(row, null))
            val posted = up().single { it.tag == tag }.notification
            assertEquals(row.path, Notification.GROUP_ALERT_SUMMARY, posted.groupAlertBehavior)
        }
    }

    /** The user took it away and then the app learnt that it is in the list: a new one, not the same one again. */
    @Test
    fun an_alert_seen_before_its_mark_is_stored_is_not_posted_twice() {
        store(risky(PATH))
        val tag = FileAlertTags(context).getOrCreate(PATH)
        val disk = context.getSharedPreferences("file_alerts_pending", Context.MODE_PRIVATE)
        disk.edit().putString(tag, "RISK:$POST|${FileAlerts.versionOf(risky(PATH))}|seen").commit()
        enters(PATH)
        process().sweep()
        assertEquals(1, up().size)
        assertFalse(tag in tags())
    }

    /** A new one that the system does not list yet is the same one until it is up, as any other's. */
    @Test
    fun the_new_alert_of_a_file_in_the_list_keeps_its_tag_until_it_is_up() {
        store(risky(PATH))
        process().sweep()
        val earlier = tags().single()
        manager.cancel(earlier, FileAlerts.ID)
        enters(PATH)
        val dropping =
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) = Unit
            }
        process(port = dropping).sweep()
        val tag = FileAlertTags(context).get(PATH)
        assertFalse(tag == earlier)
        process().sweep()
        assertEquals(setOf(tag), tags())
    }

    /** One taken off the shade to keep room is still counted in the summary: nothing is told of it either. */
    @Test
    fun a_file_that_enters_the_list_with_its_alert_only_counted_tells_nothing() {
        store(risky(PATH))
        val first = process()
        first.sweep()
        store(*(1..FileAlerts.MAX_LIVE_RISK).map { risky("$DIR/$it.docm") }.toTypedArray())
        first.sweep()
        assertFalse(FileAlertTags(context).get(PATH) in tags())
        val before = tags()
        enters(PATH)
        first.sweep()
        assertEquals(before, tags())
        assertEquals("STALKERWARE_LIST", results.rows.value[PATH]!!.alertedKind)
    }

    /** The first of more risks than the shade keeps: only counted in the summary. */
    private fun counted(port: AlertPort = this.port): Process {
        store(risky(PATH))
        val first = process(port = port)
        first.sweep()
        store(*(1..FileAlerts.MAX_LIVE_RISK).map { risky("$DIR/$it.docm") }.toTypedArray())
        first.sweep()
        assertEquals("6 files with risk", summary())
        assertFalse(FileAlertTags(context).get(PATH) in tags())
        return first
    }

    /** [PATH] enters the list: it has an alert, and its tag is not [earlier]. */
    private fun assertToldAnew(
        app: Process,
        earlier: String?,
    ) {
        enters(PATH)
        assertEquals(1, app.sweep())
        val tag = FileAlertTags(context).get(PATH)
        assertTrue(tag in tags())
        assertFalse(tag == earlier)
        assertEquals("once", 0, app.sweep())
    }

    /** The user took everything off the shade, the summary too: what it counted is not shown any more. */
    @Test
    fun a_file_only_counted_that_enters_the_list_after_all_was_cleared_is_told() {
        val app = counted()
        val earlier = FileAlertTags(context).get(PATH)
        manager.cancelAll()
        assertToldAnew(app, earlier)
        assertEquals(1, up().size)
        assertNull(summary())
    }

    /** Also when it was cleared before the app saw the summary listed: one alert more is better than none. */
    @Test
    fun a_file_counted_in_a_summary_never_seen_is_told_when_it_enters_the_list() {
        val late =
            object : AlertPort by port {
                override fun active() = port.active().filter { it.id != FileAlerts.SUMMARY_ID }
            }
        val app = counted(late)
        val earlier = FileAlertTags(context).get(PATH)
        up().forEach { manager.cancel(it.tag, it.id) }
        assertToldAnew(app, earlier)
        store(risky(OTHER))
        app.sweep()
        assertEquals("not counted twice", "2 files with risk", summary())
    }

    /** A summary posted after that counts only what came after. */
    @Test
    fun a_later_summary_does_not_count_what_was_cleared() {
        val app = counted()
        val earlier = FileAlertTags(context).get(PATH)
        manager.cancelAll()
        store(risky(OTHER))
        app.sweep()
        assertNull("one alert", summary())
        store(risky(THIRD))
        app.sweep()
        assertEquals("2 files with risk", summary())
        assertToldAnew(app, earlier)
        assertEquals("3 files with risk", summary())
    }

    /** Only the summary goes, and the next risk brings another one: it has what is on the shade, and what it folds. */
    @Test
    fun what_a_cleared_summary_counted_is_told_when_it_enters_the_list() {
        val app = counted()
        val earlier = FileAlertTags(context).get(PATH)
        manager.cancel(null, FileAlerts.SUMMARY_ID)
        store(risky(OTHER))
        app.sweep()
        assertEquals("6 files with risk", summary())
        assertToldAnew(app, earlier)
    }

    /** The system lists a summary a moment after it is posted: meanwhile what it counts is not lost. */
    @Test
    fun a_summary_not_listed_yet_still_counts() {
        var listed = false
        val late =
            object : AlertPort by port {
                override fun active() = port.active().filter { listed || it.id != FileAlerts.SUMMARY_ID }
            }
        val app = process(port = late)
        store(*(1..FileAlerts.MAX_LIVE_RISK + 3).map { risky("$DIR/$it.docm") }.toTypedArray())
        app.sweep()
        assertEquals("8 files with risk", summary())
        listed = true
        store(risky(OTHER))
        app.sweep()
        assertEquals("9 files with risk", summary())
        // Never listed, for as long as the system may take: it is not there.
        listed = false
        manager.cancel(null, FileAlerts.SUMMARY_ID)
        store(risky(PATH))
        app.sweep()
        assertEquals("6 files with risk", summary())
        ShadowSystemClock.advanceBy(Duration.ofSeconds(10))
        store(risky(THIRD))
        app.sweep()
        assertEquals("6 files with risk", summary())
    }

    /** The list of what is shown cannot be read once, with some only counted: what was asked for is done. */
    @Test
    fun a_read_of_the_alerts_that_fails_stops_no_cancel_and_no_alert() {
        var fails = false
        val failing =
            object : AlertPort by port {
                override fun active(): List<StatusBarNotification> {
                    check(!fails) { "not now".also { fails = false } }
                    return port.active()
                }
            }
        val alerts = counted(failing).alerts
        val newest = FileAlertTags(context).get("$DIR/${FileAlerts.MAX_LIVE_RISK}.docm")!!
        assertTrue(newest in tags())
        fails = true
        alerts.cancel(newest)
        assertFalse("it was read", fails)
        assertFalse("cancelled", newest in tags())

        fails = true
        assertEquals(Published.POSTED, alerts.publish(risky(OTHER), null))
        assertFalse("it was read", fails)
        assertTrue("posted", FileAlertTags(context).get(OTHER) in tags())

        fails = true
        assertEquals(Published.POSTED, alerts.publish(null, held()))
        assertFalse("it was read", fails)
    }

    private fun held(): QuarantineEntity {
        val id = "0".repeat(32)
        return QuarantineEntity(
            id = id,
            storedName = "$id.q",
            originalName = NAME,
            originalDir = DIR,
            origin = QuarantineOrigin.PATH,
            addedMs = 1,
            reason = QuarantineReason.KNOWN_MALWARE,
            findings = emptyList(),
            sha256 = "a".repeat(64),
            size = 10,
            state = QuarantineState.HELD,
            restoreTarget = null,
            restoreDev = null,
            restoreIno = null,
            alertedKind = null,
        )
    }

    /** Other content at the same path is posted in its place, in the list or not. */
    @Test
    fun new_content_is_posted_in_place_in_the_list_or_not() {
        for (row in listOf(listed(PATH), risky(OTHER))) {
            val alerts = process().alerts
            alerts.publish(risky(row.path), null)
            val tag = FileAlertTags(context).get(row.path)
            val post =
                up()
                    .single { it.tag == tag }
                    .notification.extras
                    .getString(EXTRA_POST)
            assertEquals(Published.POSTED, alerts.publish(row.copy(sha256 = "b".repeat(64)), null))
            assertFalse(
                post ==
                    up()
                        .single { it.tag == tag }
                        .notification.extras
                        .getString(EXTRA_POST),
            )
        }
    }

    // ---- what a new process still knows ----

    @Test
    fun a_new_process_repeats_no_alert_and_withdraws_the_one_of_a_file_that_is_gone() {
        store(listed(PATH), risky(OTHER), notMoved(THIRD))
        assertEquals(3, process().sweep())
        val before = tags()

        assertEquals("nothing again", 0, process().sweep())
        assertEquals(before, tags())

        manager.cancel(FileAlertTags(context).get(OTHER), FileAlerts.ID)
        assertEquals("dismissed stays so", 0, process().sweep())
        assertEquals(2, up().size)

        runBlocking { results.delete(listOf(PATH, OTHER)) }
        process().sweep()
        assertEquals(setOf(FileAlertTags(context).get(THIRD)), tags())
        assertEquals("nothing kept of the files that are gone", setOf(THIRD), FileAlertTags(context).paths())
    }

    @Test
    fun the_record_of_a_tag_keeps_any_name_whole() {
        val odd = "$DIR/ñ é 😀 <&\"'>\u0001\n\t.pdf"
        val tag = FileAlertTags(context).getOrCreate(odd)
        FileAlertTags.forgetMemory()
        assertEquals(odd, FileAlertTags(context).pathOf(tag))
        assertEquals(tag, FileAlertTags(context).getOrCreate(odd))
        assertNull("only tags of now", FileAlertTags(context).pathOf(FileAlertTags.oldTag(odd)))
    }

    /** The record of whose each alert is was lost with the process: none is doubled, and none is left over. */
    @Test
    fun alerts_whose_record_was_lost_are_neither_doubled_nor_left_over() {
        store(listed(PATH), risky(OTHER))
        process().sweep()
        val before = tags()
        FileAlertTags(context).apply {
            remove(PATH)
            remove(OTHER)
        }
        assertEquals(0, process().sweep())
        assertEquals(before, tags())

        runBlocking { results.delete(listOf(PATH)) }
        process().sweep()
        assertEquals(1, up().size)
        // The mark was lost too: posted again, and the one without an owner goes.
        runBlocking { results.setAlerted(OTHER, null) }
        assertEquals(1, process().sweep())
        assertEquals(setOf(FileAlertTags(context).get(OTHER)), tags())
    }

    /** An alert that cannot be told whose it is never takes that of a known match away. */
    @Test
    fun a_match_not_moved_keeps_its_alert_when_the_record_is_lost() {
        for (order in listOf(listOf(notMoved(THIRD), risky(OTHER)), listOf(risky(OTHER), notMoved(THIRD)))) {
            order.forEach {
                store(it)
                process().sweep()
            }
            listOf(THIRD, OTHER).forEach(FileAlertTags(context)::remove)
            runBlocking { results.delete(listOf(OTHER)) }

            process().sweep()

            assertEquals(1, up().size)
            assertTrue("red-elk" in up().single().title())
            runBlocking { results.delete(listOf(THIRD)) }
            process().sweep()
            assertTrue(up().isEmpty())
        }
    }

    /** Of two matches one is gone: which alert was its is not known, so the one left is posted again, once. */
    @Test
    fun a_match_not_moved_is_posted_again_when_its_alert_cannot_be_told() {
        store(risky(PATH, mark = "RISK"), notMoved(THIRD))
        process().sweep()
        store(notMoved(OTHER))
        process().sweep()
        listOf(THIRD, OTHER).forEach(FileAlertTags(context)::remove)
        runBlocking { results.delete(listOf(OTHER)) }

        process().sweep()

        assertEquals(setOf(FileAlertTags(context).get(THIRD)), tags())
        assertTrue("red-elk" in up().single().title())
        assertEquals("NOT_MOVED", results.rows.value[THIRD]!!.alertedKind)
        assertEquals("once", emptyList<String>(), told { process(port = it).sweep() })
    }

    // ---- alerts an earlier version left ----

    @Test
    fun the_alerts_of_an_earlier_version_are_replaced_once_in_silence() {
        store(listed(PATH, mark = "STALKERWARE_LIST"), risky(OTHER, mark = "RISK"), notMoved(THIRD, mark = "NOT_MOVED"))
        listOf(PATH, OTHER).forEach { postOld(it, "RISK") }
        postOld(THIRD, "NOT_MOVED")

        val first = process()
        first.sweep()

        assertEquals(3, up().size)
        assertEquals("with tags of now", setOf(PATH, OTHER, THIRD), tags().map(first.alerts::pathOf).toSet())
        for (posted in up()) {
            assertEquals("silent", Notification.GROUP_ALERT_SUMMARY, posted.notification.groupAlertBehavior)
        }
        assertEquals("2 files with risk", summary())
        val risks = tags().filter { first.alerts.pathOf(it) != THIRD }
        val told = up().filter { it.tag in risks }.flatMap { walk(it).values }
        for (text in TELLING + listOf(PATH, OTHER).flatMap(::derived)) {
            assertTrue(text, told.none { it.contains(text, ignoreCase = true) })
        }
        val marks = results.rows.value.mapValues { it.value.alertedKind }
        assertEquals(mapOf(PATH to "STALKERWARE_LIST", OTHER to "RISK", THIRD to "NOT_MOVED"), marks)

        val now = tags()
        assertEquals("once", 0, process().sweep())
        assertEquals(now, tags())
    }

    @Test
    fun an_alert_of_an_earlier_version_goes_when_its_file_merits_none() {
        val back = risky(OTHER, mark = "RISK")
        store(risky(PATH, mark = "RISK").copy(verdict = FileVerdict.NO_MATCH, findings = emptyList()), back)
        runBlocking { restored.put(RestoredFileEntity(OTHER, back.sha256!!, 1, QuarantineReason.RISK_BY_USER)) }
        listOf(PATH, OTHER, THIRD).forEach { postOld(it, "RISK") }

        process().sweep()

        assertTrue("${tags()}", up().isEmpty())
        assertNull(results.rows.value[PATH]!!.alertedKind)
    }

    /** An analysis not finished takes back no alert: the one of an earlier version is replaced all the same. */
    @Test
    fun the_alert_of_a_file_still_being_analysed_is_replaced() {
        val half = risky(PATH, mark = "RISK").copy(verdict = FileVerdict.UNSCANNED, findings = emptyList())
        store(half.copy(status = FileStatus.HASHED))
        postOld(PATH, "RISK")

        process().sweep()

        assertEquals(setOf(FileAlertTags(context).get(PATH)), tags())
        assertEquals("RISK", results.rows.value[PATH]!!.alertedKind)
    }

    /** With the module off its ledger is not swept, and the start replaces them all the same. */
    @Test
    fun the_alerts_of_an_earlier_version_are_replaced_with_the_module_off() {
        store(risky(PATH, mark = "RISK"))
        postOld(PATH, "RISK")
        val off = process(on = false)
        off.sweep()
        assertEquals("not swept", setOf(FileAlertTags.oldTag(PATH)), tags())
        runBlocking { off.ledger.replaceOld() }
        assertEquals(setOf(FileAlertTags(context).get(PATH)), tags())
    }

    /** The queue may write a file before any sweep. */
    @Test
    fun a_file_alerted_again_before_the_sweep_has_one_alert() {
        postOld(PATH, "RISK")
        assertEquals(Published.POSTED, process().alerts.publish(listed(PATH), null))
        assertEquals(setOf(FileAlertTags(context).get(PATH)), tags())

        postOld(OTHER, "RISK")
        process().alerts.publish(risky(OTHER).copy(verdict = FileVerdict.NO_MATCH, findings = emptyList()), null)
        assertEquals("withdrawn", setOf(FileAlertTags(context).get(PATH)), tags())
    }

    /** One that the system does not show is posted by the next sweep: the mark did not stay. */
    @Test
    fun a_replacement_that_the_system_drops_is_posted_by_the_next_sweep() {
        store(risky(PATH, mark = "RISK"))
        postOld(PATH, "RISK")
        val dropping =
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) = Unit
            }
        process(port = dropping).sweep()
        assertTrue(up().isEmpty())
        assertNull(results.rows.value[PATH]!!.alertedKind)

        assertEquals(1, process().sweep())
        assertEquals(1, up().size)
    }

    /** Seen and taken away by the user in the earlier version, before its mark was stored. */
    @Test
    fun an_alert_of_an_earlier_version_that_was_seen_does_not_come_back() {
        store(risky(PATH))
        val version = FileAlerts.versionOf(risky(PATH))
        val disk = context.getSharedPreferences("file_alerts_pending", Context.MODE_PRIVATE)
        disk.edit().putString(FileAlertTags.oldTag(PATH), "RISK:$POST|$version|seen").commit()

        process().sweep()

        assertTrue(up().isEmpty())
        assertEquals("RISK", results.rows.value[PATH]!!.alertedKind)
    }

    // ---- helpers ----

    private fun up(): List<StatusBarNotification> = port.active().filter { it.id == FileAlerts.ID }

    private fun StatusBarNotification.title(): String {
        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE)
        return title.toString()
    }

    private fun tags(): Set<String> = up().mapTo(HashSet()) { it.tag }

    private fun summary(): String? =
        shadowOf(manager)
            .getNotification(null, FileAlerts.SUMMARY_ID)
            ?.extras
            ?.getCharSequence(Notification.EXTRA_TITLE)
            ?.toString()

    /** An alert as an earlier version posted it. */
    private fun postOld(
        path: String,
        kind: String,
    ) {
        val old =
            Notification
                .Builder(context, FileAlerts.CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("File alert")
                .setGroup(FileAlerts.GROUP_RISK.takeIf { kind == "RISK" })
                .addExtras(
                    Bundle().apply { putString(EXTRA_POST, "$kind:$POST") },
                )
        manager.notify(FileAlertTags.oldTag(path), FileAlerts.ID, old.build())
        assertNotNull(port.active().firstOrNull { it.tag == FileAlertTags.oldTag(path) })
    }

    private fun store(vararg rows: FileScanResultEntity) = runBlocking { rows.forEach { results.upsert(it) } }

    private fun listed(
        path: String,
        mark: String? = null,
    ) = risky(path, mark).copy(findings = BOTH.map { FileFinding(it, null) })

    private fun notMoved(
        path: String,
        mark: String? = null,
    ) = risky(path, mark).copy(verdict = FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.NO_SPACE)

    private fun risky(
        path: String,
        mark: String? = null,
    ) = FileScanResultEntity(
        path = path,
        size = 10,
        mtimeMs = 20,
        sha256 = SHA,
        verdict = FileVerdict.RISK,
        status = FileStatus.COMPLETE,
        findings = listOf(FileFinding("embedded_executable", null)),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 7,
        hashesListAtUnix = 1,
        scannedAtMs = 1,
        moveFailure = null,
        alertedKind = mark,
    )

    /** [path], and its usual digests and encoding. */
    private fun derived(path: String): List<String> {
        val bytes = path.toByteArray()
        val digests = listOf("SHA-256", "SHA-1", "MD5").map { MessageDigest.getInstance(it).digest(bytes) }
        return digests.map { d -> d.take(6).joinToString("") { "%02x".format(it) } } +
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(bytes)
                .take(20) +
            path
    }

    private companion object {
        const val DIR = "/storage/emulated/0/Download/Heron"
        const val NAME = "grey-fox"
        const val PATH = "$DIR/$NAME.apk"
        const val OTHER = "$DIR/brown-owl.docm"
        const val THIRD = "$DIR/red-elk.apk"
        const val EXTRA_POST = "io.github.egt17baa.egtkorin.file_alert_post"
        const val POST = "0b6a1c7e-1111-4c1a-9e7a-000000000001"
        val BOTH = listOf("embedded_executable", "stalkerware_list_match")
        val SHA = "ab".repeat(32)

        /** What no part of the alert may hold. */
        val TELLING =
            listOf("Heron", NAME, "brown-owl", "storage/emulated", SHA, "stalker", "spy", "listed") +
                "embedded_executable"
    }
}
