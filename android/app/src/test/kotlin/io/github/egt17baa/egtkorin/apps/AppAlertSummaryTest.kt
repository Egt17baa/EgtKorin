// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.app.Notification
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Looper
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** The summary of the app alerts ends up true, whatever Android's list said meanwhile (Robolectric, API 35). */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
internal class AppAlertSummaryTest : AppAlertFixture() {
    private val names = (1..5).map { "org.fixture.a$it" }

    @Test
    fun alerts_taken_down_in_a_row_leave_no_summary() =
        runTest {
            store(*names.map { high(it) }.toTypedArray())
            val now = process()
            now.sweeper.sweep(SweepReason.APP_START)
            assertEquals(summaryOf(5), summary())

            shade.cancelsUnlisted = true
            names.forEach(now.alerts::retire)

            assertTrue(alerts().isEmpty())
            assertNull("none left, no summary", summary())
        }

    @Test
    fun the_number_is_counted_again_once_the_list_is_right() {
        val alerts = process().alerts
        shade.postsUnlisted = true
        names.take(3).forEach { alerts.publish(high(it), false) }

        shade.catchUp()
        letTimePass()

        assertEquals(summaryOf(3), summary())
    }

    @Test
    fun alerts_android_dropped_are_not_counted() {
        shade.limit = 1
        val alerts = process().alerts
        names.take(2).forEach { alerts.publish(high(it), false) }
        letTimePass()

        assertEquals(1, alerts().size)
        assertNull(summary())
    }

    @Test
    fun a_summary_left_by_a_process_that_died_goes_with_the_next_sweep() =
        runTest {
            val alerts = process().alerts
            names.take(2).forEach { alerts.publish(high(it), false) }
            alerts().forEach { manager.cancel(it.tag, it.id) }
            assertEquals(summaryOf(2), summary())

            process().sweeper.sweep(SweepReason.PASS_START)
            letTimePass()

            assertNull(summary())
        }

    @Test
    fun a_dismissed_alert_is_counted_out_even_if_its_app_is_not_known() {
        val alerts = process(FullDisk(context)).alerts
        names.take(3).forEach { alerts.publish(high(it), false) }
        forgetOwners()
        val gone = alerts().first()
        manager.cancel(gone.tag, gone.id)
        AppAlertSeenReceiver().onReceive(context, shadowOf(gone.notification.deleteIntent).savedIntent)
        letTimePass()

        assertEquals(summaryOf(2), summary())
    }

    @Test
    fun it_is_counted_again_a_few_times_and_no_more() {
        val alerts = process().alerts
        names.forEach { alerts.publish(high(it), false) }
        letTimePass()
        val before = shade.reads

        alerts.recountSoon()
        letTimePass()

        assertTrue("${shade.reads - before} reads", shade.reads - before in 1..12)
    }

    @Test
    fun many_changes_at_once_are_counted_as_one() {
        val alerts = process().alerts
        names.forEach { alerts.publish(high(it), false) }
        letTimePass()
        val before = shade.reads

        repeat(20) { alerts.recountSoon() }
        letTimePass()

        assertTrue("${shade.reads - before} reads", shade.reads - before in 1..12)
    }

    /** The app's broadcasts wait in line: clearing many alerts must not leave the last one waiting for a minute. */
    @Test
    fun a_dismissal_holds_its_broadcast_until_the_first_count_and_the_others_still_come() {
        val alerts = process().alerts
        names.take(2).forEach { alerts.publish(high(it), false) }
        letTimePass()
        val gone = alerts().first()
        val dismissal = shadowOf(gone.notification.deleteIntent).savedIntent
        var over = false
        val last =
            object : BroadcastReceiver() {
                override fun onReceive(
                    context: Context,
                    intent: Intent,
                ) {
                    over = true
                }
            }
        context.sendOrderedBroadcast(dismissal, null, last, null, 0, null, null)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("held until something is counted", !over)

        later.testScheduler.advanceTimeBy(FIRST_COUNT_MS)
        later.testScheduler.runCurrent()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("over after the first count", over)

        // Android's list was late: only a later count finds it right.
        manager.cancel(gone.tag, gone.id)
        letTimePass()
        assertNull(summary())
    }

    @Test
    fun a_dismissal_does_not_wait_for_an_alert_being_posted() {
        val posting = CountDownLatch(1)
        val go = CountDownLatch(1)
        val slow =
            object : AlertPort by shade {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    posting.countDown()
                    go.await(WAIT_S, TimeUnit.SECONDS)
                    shade.notify(tag, id, notification)
                }
            }
        val alerts = process(port = slow).alerts
        val post = thread { alerts.publish(high(names[0]), false) }
        assertTrue(posting.await(WAIT_S, TimeUnit.SECONDS))

        val dismissal = Intent(AppAlertSeenReceiver.ACTION_SEEN).putExtra(AppIntents.EXTRA_ALERT_TAG, "0".repeat(32))
        val main = thread { AppAlertSeenReceiver().onReceive(context, dismissal) }
        main.join(WAIT_S * 500)
        val waited = main.isAlive
        go.countDown()
        post.join()
        main.join()

        assertTrue("the main thread did not wait", !waited)
    }

    private fun forgetOwners() {
        AppAlertTags.MEMORY.forget()
        PendingAlerts.MEMORY.forget()
    }

    private companion object {
        const val WAIT_S = 10L
        const val FIRST_COUNT_MS = 300L
    }
}
