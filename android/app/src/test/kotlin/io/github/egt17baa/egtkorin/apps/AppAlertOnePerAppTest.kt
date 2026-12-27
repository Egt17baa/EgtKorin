// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import kotlin.concurrent.thread

/**
 * One alert in sight for each app that merits one: never repeated while it is up, never lost, replaced when there is
 * something new, and heard (Robolectric, API 35).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
internal class AppAlertOnePerAppTest : AppAlertFixture() {
    // ---- storage that takes no write ----

    @Test
    fun an_alert_that_is_up_is_not_posted_again_when_storage_is_full() =
        runTest {
            store(malware(APP))

            repeat(6) { process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START) }

            assertEquals("one post in six starts", 1, shade.posts.size)
            assertEquals(1, alerts().size)
        }

    @Test
    fun with_storage_full_each_app_that_merits_an_alert_has_one() =
        runTest {
            store(malware(APP))
            process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START)

            // Stored by a process that died before its alert.
            store(high(OTHER))
            repeat(4) { process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START) }

            assertEquals(2, alerts().size)
            assertEquals(2, shade.posts.size)
            assertEquals("the new one sounds", 2, shade.sounded)
        }

    @Test
    fun an_older_record_left_on_a_full_disk_does_not_repeat_the_alert() =
        runTest {
            store(high(APP))
            process().sweeper.sweep(SweepReason.APP_START)
            // Known malware now, and from here on nothing is written: the disk still has the first alert's tag.
            store(malware(APP))

            repeat(5) { process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START) }

            assertEquals("one for each finding", 2, shade.posts.size)
            assertEquals(1, alerts().size)
        }

    @Test
    fun an_alert_that_may_be_of_a_marked_app_is_not_taken_from_it() =
        runTest {
            // One alert up, of one of the two; which one is not known any more.
            store(malware(APP))
            process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START)
            store(malware(APP, mark = "KNOWN_MALWARE"), high(OTHER))

            repeat(4) { process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START) }

            assertEquals("each has one", 2, alerts().size)
            assertEquals("posted once more, not at every start", 2, shade.posts.size)
            assertEquals("in silence", 1, shade.sounded)
        }

    @Test
    fun an_alert_just_taken_down_and_still_listed_stands_for_no_app() =
        runTest {
            store(malware(APP))
            process(FullDisk(context), unmarked).sweeper.sweep(SweepReason.APP_START)
            results.rows.clear()
            shade.cancelsUnlisted = true
            val next = process(FullDisk(context), unmarked)
            next.sweeper.sweep(SweepReason.APP_START)
            assertTrue("taken down", alerts().isEmpty())

            store(high(OTHER))
            next.sweeper.sweep(SweepReason.PASS_START)

            assertEquals(1, alerts().size)
        }

    // ---- one thing at a time ----

    @Test
    fun an_alert_cancelled_while_it_is_being_posted_does_not_stay() =
        runTest {
            store(high(APP))
            lateinit var cancelling: Thread
            lateinit var posting: AppAlerts
            val port =
                object : AlertPort by shade {
                    override fun notify(
                        tag: String?,
                        id: Int,
                        notification: android.app.Notification,
                    ) {
                        if (id == AppAlerts.ID_BASE) {
                            // The person trusts the app now.
                            cancelling = thread { posting.cancel(APP) }
                            cancelling.join(RACE_MS)
                        }
                        shade.notify(tag, id, notification)
                    }
                }
            posting = process(port = port).alerts

            posting.publish(high(APP), false)
            cancelling.join(JOIN_MS)

            assertTrue("no alert left, owned or not", alerts().isEmpty())
        }

    @Test
    fun an_app_trusted_while_its_earlier_alert_is_replaced_keeps_none() {
        postOld(APP, "HIGH_RISK:e:1")
        var cancelling: Thread? = null
        lateinit var replacing: AppAlerts
        val port =
            object : AlertPort by shade {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: android.app.Notification,
                ) {
                    if (id == AppAlerts.ID_BASE && cancelling == null) {
                        cancelling = thread { replacing.cancel(APP) }.also { it.join(RACE_MS) }
                    }
                    shade.notify(tag, id, notification)
                }
            }
        replacing = process(port = port).alerts

        replacing.replaceOld()
        cancelling?.join(JOIN_MS)

        assertTrue(alerts().isEmpty())
    }

    // ---- alerts of an earlier version ----

    @Test
    fun an_earlier_alert_stays_until_its_replacement_is_up() {
        val names = (1..5).map { "org.fixture.a$it" }
        names.forEach { postOld(it, "HIGH_RISK:e:$it") }
        shade.limit = 5
        val alerts = process().alerts

        alerts.replaceOld()
        letTimePass()
        assertEquals("none is lost", names.toSet(), alerts().map { it.tag }.toSet())

        shade.limit = 10
        alerts.replaceOld()
        letTimePass()
        assertEquals(5, alerts().size)
        assertTrue("replaced on the next call", alerts().all { AppAlertTags.isTag(it.tag) })
        assertEquals(summaryOf(5), summary())
    }

    @Test
    fun a_replacement_listed_late_is_posted_once_and_the_earlier_one_goes() {
        postOld(APP, "HIGH_RISK:e:1")
        shade.postsUnlisted = true
        process().alerts.replaceOld()
        assertEquals("both, until the new one is listed", 2, alerts().size)

        shade.catchUp()
        letTimePass()

        assertTrue(AppAlertTags.isTag(alerts().single().tag))
        assertEquals(1, shade.posts.size)
    }

    @Test
    fun a_replacement_has_an_identifier_of_its_own_and_is_not_repeated() =
        runTest {
            val row = high(APP)
            val token = "HIGH_RISK:${AlertPolicy.evidence(row, AlertKind.HIGH_RISK)}:0123456789abcdef0123456789abcdef"
            postOld(APP, token)
            // Up, and its mark was lost with an earlier process.
            store(row)
            PendingAlerts(context).put(APP, PendingAlert(token, confirmed = false))

            process().sweeper.sweep(SweepReason.APP_START)

            assertEquals(1, shade.posts.size)
            assertEquals("in silence", 0, shade.sounded)
            val now = alerts().single()
            assertNotEquals("0123456789abcdef0123456789abcdef", postIdOf(now))
            assertTrue(AppAlertTags.isTag(postIdOf(now)!!))
            assertEquals("HIGH_RISK", results.rows.getValue(APP).alertedKind)
            process().sweeper.sweep(SweepReason.APP_START)
            assertEquals("not repeated", 1, shade.posts.size)
        }

    @Test
    fun a_replacement_the_user_dismissed_is_not_posted_again() =
        runTest {
            val row = high(APP)
            val token = "HIGH_RISK:${AlertPolicy.evidence(row, AlertKind.HIGH_RISK)}:0123456789abcdef0123456789abcdef"
            postOld(APP, token)
            store(row)
            PendingAlerts(context).put(APP, PendingAlert(token, confirmed = false))
            val now = process()
            now.alerts.replaceOld()

            alerts().forEach { manager.cancel(it.tag, it.id) }
            now.sweeper.sweep(SweepReason.APP_START)

            assertEquals(1, shade.posts.size)
            assertTrue(alerts().isEmpty())
        }

    /** What is posted and taken down says neither which new alert replaces which earlier one, nor whose it is. */
    @Test
    fun earlier_alerts_are_replaced_in_random_order_and_go_once_all_the_new_ones_are_up() {
        val names = (1..16).map { "org.fixture.a$it" }
        val orders =
            (1..2).map {
                names.forEach { postOld(it, "HIGH_RISK:e:$it") }
                val listed = shade.active().mapNotNull { it.tag }
                val events = mutableListOf<String>()
                val port =
                    object : AlertPort by shade {
                        override fun notify(
                            tag: String?,
                            id: Int,
                            notification: android.app.Notification,
                        ) {
                            if (tag != null) events += "new ${AppAlertTags(context).packageOf(tag)}"
                            shade.notify(tag, id, notification)
                        }

                        override fun cancel(
                            tag: String?,
                            id: Int,
                        ) {
                            if (tag != null) events += "gone $tag"
                            shade.cancel(tag, id)
                        }
                    }
                val alerts = process(port = port).alerts

                alerts.replaceOld()

                val order = events.take(names.size).map { it.removePrefix("new ") }
                assertEquals("all the new ones first", names.sorted(), order.sorted())
                assertEquals(names.map { "gone $it" }.sorted(), events.drop(names.size).sorted())
                assertNotEquals("not as they are listed", listed, order)
                names.forEach(alerts::retire)
                order
            }
        assertNotEquals("another order each time", orders[0], orders[1])
    }

    /** The app's alerts are handled by more than one object: the receiver of a dismissal has its own. */
    @Test
    fun an_earlier_alert_just_taken_down_is_brought_back_by_no_one() {
        postOld(APP, "HIGH_RISK:e:1")
        val alerts = process().alerts
        shade.cancelsUnlisted = true
        alerts.cancel(APP)
        assertTrue(alerts().isEmpty())

        AppAlerts(context, shade, later) { nowMs }.replaceOld()
        shade.catchUp()
        letTimePass()

        assertTrue(alerts().isEmpty())
    }

    // ---- something new about an app whose alert is up ----

    @Test
    fun high_risk_that_becomes_known_malware_is_a_new_alert_that_sounds() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        val first = alerts().single().tag

        assertEquals(Published.POSTED, alerts.publish(malware(APP), false))

        assertNotEquals("Android mutes an alert posted over another", first, alerts().single().tag)
        assertEquals(2, shade.sounded)
        assertNull("one app, no summary", summary())
        alerts.retire(APP)
        assertTrue(alerts().isEmpty())
    }

    @Test
    fun the_earlier_alert_of_an_app_stays_until_the_new_one_is_listed() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        val first = alerts().single().tag
        shade.postsUnlisted = true

        assertEquals(Published.NOTHING, alerts.publish(malware(APP), false))
        assertTrue("still in sight", alerts().any { it.tag == first })
        assertEquals(APP, alerts.packageOf(alerts().first { it.tag == first }))

        shade.catchUp()
        letTimePass()
        assertEquals("only the new one", 1, alerts().size)
        assertNotEquals(first, alerts().single().tag)
        assertEquals(Published.POSTED, alerts.publish(malware(APP), false))
        assertEquals("not posted again", 2, shade.posts.size)
    }

    @Test
    fun a_new_alert_that_android_drops_leaves_the_earlier_one_up() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        val first = alerts().single().tag
        shade.limit = 1

        alerts.publish(malware(APP), false)
        letTimePass()
        assertEquals(listOf(first), alerts().map { it.tag })

        alerts.retire(APP)
        assertTrue("and it goes with its app", alerts().isEmpty())
    }

    @Test
    fun an_app_counts_once_while_its_earlier_alert_waits_for_the_new_one() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        alerts.publish(high(OTHER), false)
        shade.postsUnlisted = true

        alerts.publish(malware(APP), false)

        assertEquals("three are up, of two apps", 3, alerts().size)
        assertEquals(summaryOf(2), summary())
    }

    @Test
    fun the_earlier_alert_goes_when_the_user_has_dismissed_the_new_one() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        val first = alerts().single().tag
        shade.postsUnlisted = true
        alerts.publish(malware(APP), false)
        val new = alerts().single { it.tag != first }

        manager.cancel(new.tag, new.id)
        AppAlertSeenReceiver().onReceive(context, shadowOf(new.notification.deleteIntent).savedIntent)
        letTimePass()

        assertTrue("the user has seen what it said, and more", alerts().isEmpty())
    }

    /** The same when the next look at the app is a sweep's, before the count. */
    @Test
    fun the_earlier_alert_of_a_dismissed_one_goes_with_the_next_sweep() =
        runTest {
            val now = process()
            store(high(APP))
            now.sweeper.sweep(SweepReason.APP_START)
            val first = alerts().single().tag
            shade.postsUnlisted = true
            store(malware(APP))
            now.sweeper.sweep(SweepReason.PASS_START)
            val new = alerts().single { it.tag != first }
            manager.cancel(new.tag, new.id)
            PendingAlerts(context).confirm(APP, postIdOf(new)!!)

            now.sweeper.sweep(SweepReason.PASS_START)

            assertTrue(alerts().isEmpty())
            assertEquals("KNOWN_MALWARE", results.rows.getValue(APP).alertedKind)
            assertEquals(2, shade.posts.size)
        }

    @Test
    fun the_earlier_alert_is_remembered_through_two_new_ones_in_a_row() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        shade.postsUnlisted = true
        alerts.publish(malware(APP), false)
        val other = malware(APP).let { it.copy(files = it.files.map { f -> f.copy(sha256 = "b".repeat(64)) }) }
        alerts.newAlertMerited(APP)
        alerts.publish(other, false)
        assertEquals(3, alerts().size)
        val last = shade.posts.last().first

        shade.catchUp()
        letTimePass()

        assertEquals(listOf(last), alerts().map { it.tag })
    }

    /** Not listed yet is not gone: the first of the three goes too once the last one is up. */
    @Test
    fun three_alerts_in_a_row_before_android_lists_the_first_leave_only_the_last() {
        val alerts = process().alerts
        shade.postsUnlisted = true
        alerts.publish(high(APP), false)
        alerts.publish(malware(APP), false)
        val other = malware(APP).let { it.copy(files = it.files.map { f -> f.copy(sha256 = "b".repeat(64)) }) }
        alerts.newAlertMerited(APP)
        alerts.publish(other, false)
        assertEquals(3, alerts().size)
        val last = shade.posts.last().first

        shade.catchUp()
        letTimePass()

        assertEquals(listOf(last), alerts().map { it.tag })
    }

    /** What was recorded of the new alert was dropped, and Android never showed it: nobody has seen it. */
    @Test
    fun a_dropped_record_does_not_take_the_earlier_alert_down() {
        val alerts = process().alerts
        alerts.publish(high(APP), false)
        val first = alerts().single().tag
        shade.limit = 1
        alerts.publish(malware(APP), false)

        alerts.newAlertMerited(APP)
        alerts.recountSoon()
        letTimePass()

        assertEquals(listOf(first), alerts().map { it.tag })
    }

    @Test
    fun a_process_that_dies_between_the_two_leaves_one_after_the_next_sweep() =
        runTest {
            store(high(APP))
            process().sweeper.sweep(SweepReason.APP_START)
            val first = alerts().single().tag
            store(malware(APP))
            val dying =
                object : AlertPort by shade {
                    override fun cancel(
                        tag: String?,
                        id: Int,
                    ) = if (tag == first) throw ProcessDied() else shade.cancel(tag, id)
                }
            assertTrue(runCatching { process(port = dying).alerts.publish(malware(APP), false) }.isFailure)
            assertEquals("both up", 2, alerts().size)

            process().sweeper.sweep(SweepReason.APP_START)

            assertEquals(1, alerts().size)
            assertNotEquals(first, alerts().single().tag)
            assertEquals(2, shade.posts.size)
        }

    // ---- what is heard ----

    @Test
    fun in_a_run_an_alert_sounds_again_after_a_minute_without_one() =
        runTest {
            val rows = listOf<(String) -> AppScanResultEntity>({ high(it) }, { malware(it) })
            for ((first, second) in listOf(rows, rows.reversed())) {
                shade.posts.clear()
                val alerts = process().alerts
                alerts.batch {
                    alerts.publish(first(APP), false)
                    nowMs += 59_999
                    alerts.publish(second(OTHER), false)
                    nowMs += 1
                    alerts.publish(second(THIRD), false)
                    alerts.publish(first(FOURTH), false)
                }
                assertEquals(listOf(true, false, true, false), shade.posts.map { it.second })
                listOf(APP, OTHER, THIRD, FOURTH).forEach(alerts::retire)
            }
        }

    @Test
    fun an_alert_from_outside_the_run_counts_for_its_minute() =
        runTest {
            val alerts = process().alerts
            alerts.batch {
                alerts.publish(high(APP), false)
                nowMs += 30_000
                // An app installed meanwhile, on another coroutine.
                thread { alerts.publish(high(OTHER), false) }.join()
                nowMs += 59_999
                alerts.publish(high(THIRD), false)
            }
            assertEquals(listOf(true, true, false), shade.posts.map { it.second })
        }

    private class ProcessDied : Error("killed")

    private companion object {
        const val FOURTH = "org.fixture.hen"
        const val RACE_MS = 300L
        const val JOIN_MS = 5_000L
    }
}
