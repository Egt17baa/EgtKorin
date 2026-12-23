// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Looper
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.filter.FilterNotifications
import io.github.egt17baa.egtkorin.lists.HashSources
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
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
import java.util.concurrent.Executors

/**
 * Task 12: the app alerts on the real notification objects (Robolectric, API 35, English texts).
 * A plain `Application` (no app graph): the graph's start-up alert sweep runs on another thread and touches the
 * same notification state (it creates a missing alert channel), which made these tests depend on its timing.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
@Suppress("LargeClass") // One test per rule of rulings C, D and F, with their doubles.
class AppAlertsTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val real = AppAlerts.managerPort(context)

    /** Every notification call the alerts make, in order ("notify tag id", "cancel tag id", "active"). */
    private val calls = mutableListOf<String>()
    private var failure: RuntimeException? = null
    private val port =
        object : AlertPort {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                calls += "notify $tag $id"
                failure?.let { throw it }
                real.notify(tag, id, notification)
            }

            override fun cancel(
                tag: String?,
                id: Int,
            ) {
                calls += "cancel $tag $id"
                failure?.let { throw it }
                real.cancel(tag, id)
            }

            override fun active(): List<StatusBarNotification> {
                calls += "active"
                failure?.let { throw it }
                return real.active()
            }
        }
    private val alerts = AppAlerts(context, port)

    @Before
    fun channel() = alerts.createChannel()

    private fun file(
        name: String,
        known: Boolean,
    ) = ScannedFile(name, name.padEnd(64, '0').take(64), known, null)

    private fun row(
        name: String,
        verdict: AppVerdict,
        label: String = "Label $name",
        reasons: List<String> = listOf("SMS", "OVERLAY", "CONTACTS"),
        known: Boolean = verdict == AppVerdict.KNOWN_MALWARE,
    ) = AppScanResultEntity(
        packageName = name,
        label = label,
        versionName = "1",
        versionCode = 1,
        lastUpdateTime = 1,
        pathsKey = "/data/app/$name/base.apk",
        files = listOf(file("a", known)),
        system = false,
        fullAnalysis = true,
        status = ScanStatus.COMPLETE,
        failure = null,
        verdict = verdict,
        reasons = reasons,
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = "sig-1",
        hashesListAtUnix = 100,
        scannedAtMs = 1,
    )

    private fun malware(name: String) = row(name, AppVerdict.KNOWN_MALWARE)

    private fun high(name: String) = row(name, AppVerdict.HIGH)

    private fun postMalware(name: String) = alerts.publish(malware(name), false)

    private fun postHigh(name: String) = alerts.publish(high(name), false)

    /**
     * As the scanner writes [current] over [previous] (whose alert, if it merited one, was posted and marked): the mark
     * [AlertPolicy.carriedMark] gives, then the publish.
     */
    private fun write(
        previous: AppScanResultEntity?,
        current: AppScanResultEntity,
        trusted: Boolean,
    ): Published {
        val before = previous?.let { it.copy(alertedKind = AlertPolicy.standing(it, false)?.name) }
        return alerts.publish(current.copy(alertedKind = AlertPolicy.carriedMark(before, current, trusted)), trusted)
    }

    private fun alertOf(name: String): Notification? = shadowOf(manager).getNotification(name, AppAlerts.ID_BASE)

    private fun titleOf(name: String): String =
        alertOf(name)!!
            .extras
            .getCharSequence(Notification.EXTRA_TITLE)
            .toString()

    private fun summary(): Notification? = shadowOf(manager).getNotification(null, AppAlerts.SUMMARY_ID)

    private fun Notification.texts(): String =
        listOfNotNull(
            extras.getCharSequence(Notification.EXTRA_TITLE),
            extras.getCharSequence(Notification.EXTRA_TEXT),
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT),
            extras.getCharSequence(Notification.EXTRA_SUB_TEXT),
            tickerText,
        ).joinToString("\n")

    private fun Notification.actionTitles(): List<String> = actions.orEmpty().map { it.title.toString() }

    private fun Notification.isSummary(): Boolean = flags and Notification.FLAG_GROUP_SUMMARY != 0

    // ---- ids, channel, permission ----

    @Test
    fun alert_id_avoids_filter_range_and_tag_is_package() {
        // The filter's danger ids: a random start below DANGER_ID_BASE + 2^16, then at most 2^20 more.
        val filterMax = FilterNotifications.DANGER_ID_BASE + (1 shl 16) + (1 shl 20)
        assertEquals(0x200000, AppAlerts.ID_BASE)
        assertTrue(AppAlerts.ID_BASE > filterMax)
        assertEquals(AppAlerts.ID_BASE + 1, AppAlerts.SUMMARY_ID)

        postMalware("com.a")

        assertEquals(listOf("notify com.a ${AppAlerts.ID_BASE}"), calls.filter { it.startsWith("notify") })
        assertNotNull(alertOf("com.a"))
        assertEquals("app_alerts", alertOf("com.a")!!.channelId)
    }

    /**
     * General audit A-I6: Android drops a notification past its per-app limit without telling the caller. An alert
     * that is not among the active notifications after posting is not marked as posted: it stays pending, and the
     * next sweep posts it again.
     */
    @Test
    fun alert_the_system_did_not_show_is_not_marked_posted() {
        val dropping =
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    calls += "dropped $tag $id"
                }
            }
        val refused = AppAlerts(context, dropping, confirmations)

        assertEquals(Published.NOTHING, refused.publish(malware("com.a"), false))
        assertEquals(Published.POSTED, alerts.publish(malware("com.a"), false))
        assertNotNull(alertOf("com.a"))
    }

    /**
     * Review andc M3: a live alert of another kind (the superseded HIGH_RISK one) does not confirm a KNOWN_MALWARE
     * alert the system dropped: only the alert just posted counts as shown.
     */
    @Test
    fun a_live_alert_of_another_kind_does_not_confirm_a_dropped_one() {
        assertEquals(Published.POSTED, postHigh("com.a"))
        val dropping =
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    calls += "dropped $tag $id"
                }
            }

        assertEquals(Published.NOTHING, AppAlerts(context, dropping, confirmations).publish(malware("com.a"), false))
    }

    /**
     * Review andc M4: the check after posting never waits (no sleep in the scan's path). An alert the system lists
     * only later is not marked at once; the next publish of the same alert finds it live and confirms it without
     * posting it again (no second sound).
     */
    @Test
    fun an_alert_listed_late_is_confirmed_on_the_next_publish_without_a_repost() {
        var lagging = true
        val late =
            object : AlertPort by port {
                override fun active(): List<StatusBarNotification> {
                    val all = port.active()
                    return if (lagging) all.filter { it.id != AppAlerts.ID_BASE } else all
                }
            }
        val slow = AppAlerts(context, late, confirmations)

        assertEquals(Published.NOTHING, slow.publish(malware("com.a"), false))
        lagging = false

        assertEquals(Published.POSTED, slow.publish(malware("com.a"), false))
        assertEquals(1, calls.count { it == "notify com.a ${AppAlerts.ID_BASE}" })
    }

    /** An [AlertPort] over [port] whose active list hides the app alerts while [lagging] says so. */
    private inner class LaggingPort(
        var lagging: Boolean = true,
    ) : AlertPort by port {
        override fun active(): List<StatusBarNotification> {
            val all = port.active()
            return if (lagging) all.filter { it.id != AppAlerts.ID_BASE } else all
        }
    }

    /** A scope whose delayed confirmations run only when the test advances it. */
    private val confirmations = TestScope()

    private fun notifies(name: String) = calls.count { it == "notify $name ${AppAlerts.ID_BASE}" }

    /**
     * Re-review andc N1: the user dismisses the alert before it is confirmed (the active list lagged). Its delete
     * intent records it as seen, so the next publish confirms it and never posts it again as if it had been dropped.
     */
    @Test
    fun an_alert_dismissed_before_confirmation_is_not_posted_again() {
        val late = LaggingPort()
        val slow = AppAlerts(context, late, confirmations)
        assertEquals(Published.NOTHING, slow.publish(malware("com.a"), false))
        val shown = alertOf("com.a")!!
        assertNotNull("the alert records a dismissal", shown.deleteIntent)

        shown.deleteIntent.send()
        shadowOf(Looper.getMainLooper()).idle()
        manager.cancel("com.a", AppAlerts.ID_BASE) // the user swiped it away
        late.lagging = false

        assertEquals(Published.POSTED, slow.publish(malware("com.a"), false))
        assertEquals(1, notifies("com.a"))
    }

    /**
     * Re-review andc m2: new evidence (a new known hash, a changed signer) merits a new alert, and gets one, sounding,
     * even while the older alert of the same kind is still up: the token carries the evidence, not only the kind.
     */
    @Test
    fun new_evidence_posts_a_new_alert_even_with_the_old_one_up() {
        val first = malware("com.a")
        val more = first.copy(files = listOf(file("a", true), file("b", true)))
        assertEquals(Published.POSTED, write(null, first, false))
        assertEquals(Published.POSTED, write(first, more, false))
        assertEquals("a new known hash", 2, notifies("com.a"))
        assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.a")!!.groupAlertBehavior)
        assertNull(alertOf("com.a")!!.group)

        val risky = high("com.b")
        val repackaged = risky.copy(signingDigest = "sig-2")
        assertEquals(Published.POSTED, write(null, risky, false))
        assertEquals(Published.POSTED, write(risky, repackaged, false))
        assertEquals("a changed signer", 2, notifies("com.b"))
        assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.b")!!.groupAlertBehavior)
    }

    /**
     * Re-review andc m4: the record is written before `notify`, so an alert that went out just before a failure (or a
     * process death) is still recorded: its dismissal confirms it and the next publish posts nothing.
     */
    @Test
    fun an_alert_that_went_out_before_a_failure_keeps_its_record() {
        val failing =
            object : AlertPort by port {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    port.notify(tag, id, notification)
                    if (id == AppAlerts.ID_BASE) error("gone after notify")
                }
            }
        assertEquals(Published.NOTHING, AppAlerts(context, failing, confirmations).publish(malware("com.a"), false))

        alertOf("com.a")!!.deleteIntent.send()
        shadowOf(Looper.getMainLooper()).idle()
        manager.cancel("com.a", AppAlerts.ID_BASE) // the user swiped it away

        assertEquals(Published.POSTED, alerts.publish(malware("com.a"), false))
        assertEquals(1, notifies("com.a"))
    }

    /** Re-review andc N1: opening the alert (its tap reaches `MainActivity` with the token) confirms it too. */
    @Test
    fun an_alert_opened_before_confirmation_is_not_posted_again() {
        val late = LaggingPort()
        val slow = AppAlerts(context, late, confirmations)
        slow.publish(malware("com.a"), false)
        val tap = shadowOf(alertOf("com.a")!!.contentIntent).savedIntent

        val request = AppIntents.requestOf(tap)!!
        PendingAlerts.confirmShown(context, request.packageName, request.token!!)
        manager.cancel("com.a", AppAlerts.ID_BASE) // auto-cancelled by the tap
        late.lagging = false

        assertEquals(Published.POSTED, slow.publish(malware("com.a"), false))
        assertEquals(1, notifies("com.a"))
        // A token that is not the alert's confirms nothing.
        PendingAlerts.confirmShown(context, "com.b", "KNOWN_MALWARE:forged")
        assertNull(PendingAlerts(context).get("com.b"))
    }

    /**
     * Re-review andc N1: the confirmation runs off the scan's path, a moment later. Once confirmed, a later dismissal
     * is not taken for a drop: the next publish posts nothing.
     */
    @Test
    fun a_late_listed_alert_is_confirmed_off_the_scan_path() {
        val late = LaggingPort()
        val slow = AppAlerts(context, late, confirmations)
        assertEquals(Published.NOTHING, slow.publish(malware("com.a"), false))

        late.lagging = false
        confirmations.advanceUntilIdle()
        manager.cancel("com.a", AppAlerts.ID_BASE) // tapped: auto-cancel removes it, no delete intent

        assertEquals(Published.POSTED, slow.publish(malware("com.a"), false))
        assertEquals(1, notifies("com.a"))
    }

    /**
     * Re-review andc N1: while the list lags, posting again updates the live alert without a second sound: every app
     * alert only alerts once while it is up, and a high-risk one posted again is silent too.
     */
    @Test
    fun posting_again_while_the_list_lags_does_not_sound_twice() {
        val slow = AppAlerts(context, LaggingPort(), confirmations)

        for (row in listOf(high("com.a"), malware("com.b"))) {
            slow.publish(row, false)
            slow.publish(row, false)
            val again = alertOf(row.packageName)!!
            assertEquals(2, notifies(row.packageName))
            assertTrue("only alerts once", again.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
        }
        assertEquals(Notification.GROUP_ALERT_SUMMARY, alertOf("com.a")!!.groupAlertBehavior)
    }

    /**
     * Re-review andc m3, ruling on invariant 1: a known-malware alert that is gone and was never confirmed (never
     * tapped, dismissed or listed: Android's per-app limit, a force-stop) is posted again sounding, once per publish,
     * at most three times; then silently. Other kinds are posted again silently (above and below).
     */
    @Test
    fun a_gone_unconfirmed_malware_alert_sounds_again_a_bounded_number_of_times() {
        val slow = AppAlerts(context, LaggingPort(), confirmations)
        slow.publish(malware("com.a"), false)

        repeat(3) {
            manager.cancel("com.a", AppAlerts.ID_BASE)
            slow.publish(malware("com.a"), false)
            val again = alertOf("com.a")!!
            assertEquals("sounding re-post ${it + 1}", Notification.GROUP_ALERT_ALL, again.groupAlertBehavior)
            assertNull(again.group)
        }
        manager.cancel("com.a", AppAlerts.ID_BASE)
        slow.publish(malware("com.a"), false)

        assertEquals(5, notifies("com.a"))
        assertEquals("then silent", Notification.GROUP_ALERT_SUMMARY, alertOf("com.a")!!.groupAlertBehavior)
    }

    /**
     * Re-review andc N1: the record of an unconfirmed alert outlives the process. After a restart, an alert that is
     * still up is confirmed without posting; a high-risk one that is gone is posted once more, silently (a
     * known-malware one sounds: see the m3 test).
     */
    @Test
    fun after_a_restart_a_pending_alert_is_confirmed_or_posted_once_silently() {
        AppAlerts(context, LaggingPort(), confirmations).publish(malware("com.a"), false)
        AppAlerts(context, LaggingPort(), confirmations).publish(high("com.b"), false)
        manager.cancel("com.b", AppAlerts.ID_BASE) // dropped, or dismissed while the process was gone

        val restarted = AppAlerts(context, port, confirmations)

        assertEquals(Published.POSTED, restarted.publish(malware("com.a"), false))
        assertEquals("still up: not posted again", 1, notifies("com.a"))
        assertEquals(Published.POSTED, restarted.publish(high("com.b"), false))
        assertEquals("gone: posted once more", 2, notifies("com.b"))
        assertEquals(Notification.GROUP_ALERT_SUMMARY, alertOf("com.b")!!.groupAlertBehavior)
    }

    @Test
    fun channel_is_high_and_private_on_the_lock_screen() {
        val channel = manager.getNotificationChannel(AppAlerts.CHANNEL)

        assertEquals("app_alerts", AppAlerts.CHANNEL)
        assertEquals("App alerts", channel.name.toString())
        assertEquals(NotificationManager.IMPORTANCE_HIGH, channel.importance)
        assertEquals(Notification.VISIBILITY_PRIVATE, channel.lockscreenVisibility)
    }

    /** Rereview n3: a missing channel (never created, or its creation failed) is «cannot post», never «can». */
    @Test
    fun a_missing_channel_cannot_post() {
        // No app graph in this class: its start-up alert sweep reads canPost on another thread, and its own alerts
        // create a missing channel, so it could put the channel back between the delete and the assertions below.
        assertFalse(context is EgtKorinApplication)
        manager.deleteNotificationChannel(AppAlerts.CHANNEL)
        assertNull(manager.getNotificationChannel(AppAlerts.CHANNEL))
        assertFalse(alerts.canPost())

        alerts.createChannel()
        assertTrue(alerts.canPost())
    }

    @Test
    fun post_creates_the_channel_if_missing() {
        manager.deleteNotificationChannel(AppAlerts.CHANNEL)
        val fresh = AppAlerts(context, port)

        fresh.publish(malware("com.a"), false)

        assertNotNull(manager.getNotificationChannel(AppAlerts.CHANNEL))
        assertNotNull(alertOf("com.a"))
    }

    @Test
    fun missing_notification_permission_is_contained() =
        runTest {
            failure = SecurityException("POST_NOTIFICATIONS not granted")

            alerts.batch {
                postMalware("com.a")
                postHigh("com.b")
                write(high("com.b"), row("com.b", AppVerdict.LOW), false)
                alerts.cancel("com.a")
                alerts.retire("com.b")
            }

            assertTrue(calls.isNotEmpty())
            assertNull(alertOf("com.a"))
            shadowOf(manager).setNotificationsEnabled(false)
            assertFalse(alerts.canPost())
            shadowOf(manager).setNotificationsEnabled(true)
            assertTrue(alerts.canPost())
        }

    // ---- alert on a change only (ruling D) ----

    @Test
    fun unchanged_write_makes_no_notification_call() {
        val rewrites =
            listOf(
                malware("com.a") to malware("com.a").copy(scannedAtMs = 9),
                high("com.b") to high("com.b").copy(hashesListAtUnix = 200),
                row("com.c", AppVerdict.LOW) to row("com.c", AppVerdict.LOW),
                null to row("com.d", AppVerdict.MEDIUM),
                row("com.e", AppVerdict.MEDIUM) to row("com.e", AppVerdict.UNSCANNED),
            )
        for ((previous, current) in rewrites) {
            write(previous, current, false)
        }
        // A trusted app that was never high: nothing either.
        write(row("com.f", AppVerdict.MEDIUM), high("com.f"), true)

        assertEquals(emptyList<String>(), calls)
    }

    @Test
    fun alert_is_cancelled_when_the_verdict_leaves() {
        postHigh("com.a")
        write(high("com.a"), row("com.a", AppVerdict.MEDIUM), false)
        assertNull(alertOf("com.a"))

        postHigh("com.b")
        write(high("com.b"), high("com.b"), true)
        assertNull(alertOf("com.b"))

        postMalware("com.c")
        write(malware("com.c"), row("com.c", AppVerdict.UNSCANNED), false)
        assertNull(alertOf("com.c"))
    }

    @Test
    fun removed_package_cancels_its_alert() {
        postMalware("com.a")
        postHigh("com.b")

        alerts.retire("com.a")
        alerts.retire("com.b")

        assertNull(alertOf("com.a"))
        assertNull(alertOf("com.b"))
    }

    @Test
    fun dismissed_alert_is_not_reposted() {
        postHigh("com.a")
        manager.cancel("com.a", AppAlerts.ID_BASE) // the user swipes it away
        calls.clear()

        write(high("com.a"), high("com.a").copy(scannedAtMs = 5), false)

        assertNull(alertOf("com.a"))
        assertEquals(emptyList<String>(), calls)
    }

    // ---- grouping and sound (ruling C) ----

    @Test
    fun malware_alert_is_never_grouped_or_muted() =
        runTest {
            alerts.batch {
                postHigh("com.h")
                postMalware("com.a")
                postMalware("com.b")
            }

            for (name in listOf("com.a", "com.b")) {
                val n = alertOf(name)!!
                assertNull(n.group)
                assertEquals(Notification.GROUP_ALERT_ALL, n.groupAlertBehavior)
            }
        }

    @Test
    fun first_high_in_a_batch_sounds_and_later_ones_are_muted() =
        runTest {
            alerts.batch {
                postHigh("com.a")
                postHigh("com.b")
                postHigh("com.c")
            }

            val (a, b, c) = listOf("com.a", "com.b", "com.c").map { alertOf(it)!! }
            listOf(a, b, c).forEach { assertEquals(AppAlerts.GROUP_HIGH, it.group) }
            assertEquals(Notification.GROUP_ALERT_ALL, a.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_SUMMARY, b.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_SUMMARY, c.groupAlertBehavior)
        }

    @Test
    fun high_outside_a_batch_always_sounds() {
        postHigh("com.a")
        postHigh("com.b")

        assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.a")!!.groupAlertBehavior)
        assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.b")!!.groupAlertBehavior)
    }

    @Test
    fun new_batch_sounds_again() =
        runTest {
            alerts.batch {
                postHigh("com.a")
                // A nested batch is the same run.
                alerts.batch { postHigh("com.b") }
            }
            alerts.batch { postHigh("com.c") }

            assertEquals(Notification.GROUP_ALERT_SUMMARY, alertOf("com.b")!!.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.c")!!.groupAlertBehavior)
        }

    @Test
    fun batch_ends_when_the_block_throws_or_is_cancelled() =
        runTest {
            val thrown =
                runCatching {
                    alerts.batch {
                        postHigh("com.a")
                        error("scan failed")
                    }
                }
            assertTrue(thrown.isFailure)
            postHigh("com.b")
            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.b")!!.groupAlertBehavior)

            val job =
                launch {
                    alerts.batch {
                        postHigh("com.c")
                        awaitCancellation()
                    }
                }
            runCurrent()
            job.cancel()
            job.join()
            postHigh("com.d")
            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.d")!!.groupAlertBehavior)
        }

    @Test
    fun write_from_outside_a_running_batch_sounds() =
        runTest {
            val gate = CompletableDeferred<Unit>()
            val run =
                launch {
                    alerts.batch {
                        postHigh("com.a")
                        gate.await()
                        postHigh("com.c")
                    }
                }
            runCurrent()
            // A package event: another coroutine, while the run waits.
            postHigh("com.b")
            gate.complete(Unit)
            run.join()

            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.a")!!.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.b")!!.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_SUMMARY, alertOf("com.c")!!.groupAlertBehavior)
        }

    @Test
    fun batch_follows_its_run_onto_another_dispatcher() =
        runTest {
            val other = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
            try {
                alerts.batch {
                    withContext(other) {
                        postHigh("com.a")
                        postHigh("com.b")
                    }
                }
                // The same thread, after the run: the flag did not stay on it.
                withContext(other) { postHigh("com.c") }
            } finally {
                other.close()
            }

            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.a")!!.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_SUMMARY, alertOf("com.b")!!.groupAlertBehavior)
            assertEquals(Notification.GROUP_ALERT_ALL, alertOf("com.c")!!.groupAlertBehavior)
        }

    @Test
    fun two_batches_at_once_each_sound_once() =
        runTest {
            val gates = listOf(CompletableDeferred<Unit>(), CompletableDeferred<Unit>())
            val runs =
                listOf("com.a", "com.b").mapIndexed { i, name ->
                    launch {
                        alerts.batch {
                            postHigh("${name}1")
                            gates[i].await()
                            postHigh("${name}2")
                        }
                    }
                }
            runCurrent() // both runs are open and each has posted its first alert
            gates.forEach { it.complete(Unit) }
            runs.joinAll()

            for (name in listOf("com.a", "com.b")) {
                assertEquals(name, Notification.GROUP_ALERT_ALL, alertOf("${name}1")!!.groupAlertBehavior)
                assertEquals(name, Notification.GROUP_ALERT_SUMMARY, alertOf("${name}2")!!.groupAlertBehavior)
            }
        }

    // ---- the summary ----

    @Test
    fun summary_appears_at_two_and_goes_below_two() {
        postHigh("com.a")
        assertNull(summary())
        postMalware("com.m") // never counts
        assertNull(summary())

        postHigh("com.b")
        assertEquals("2 apps with high risk", summary()!!.texts())

        postHigh("com.c")
        assertEquals("3 apps with high risk", summary()!!.texts())

        alerts.cancel("com.a")
        assertEquals("2 apps with high risk", summary()!!.texts())
        alerts.retire("com.b")
        assertNull(summary())
    }

    @Test
    fun summary_never_sounds_and_names_no_app() {
        postHigh("com.a")
        postHigh("com.b")

        val s = summary()!!
        assertTrue(s.isSummary())
        assertEquals(AppAlerts.GROUP_HIGH, s.group)
        assertEquals(Notification.GROUP_ALERT_CHILDREN, s.groupAlertBehavior)
        assertTrue(s.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
        assertTrue(s.actions.isNullOrEmpty())
        assertEquals(Notification.VISIBILITY_PRIVATE, s.visibility)
        val shown = s.texts() + "\n" + s.publicVersion!!.texts()
        listOf("com.a", "com.b", "Label").forEach { assertFalse(it, shown.contains(it)) }
        assertNotNull(s.contentIntent)
    }

    @Test
    fun summary_tap_reuses_the_open_activity() {
        postHigh("com.a")
        postHigh("com.b")
        val tap = shadowOf(summary()!!.contentIntent)

        val intent = tap.savedIntent
        assertEquals(ComponentName(context, MainActivity::class.java), intent.component)
        val reuse = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        assertEquals(reuse, intent.flags and reuse)
        assertNull("no alert action: MainActivity.onNewIntent ignores it", intent.action)
        assertTrue(tap.isActivity)
        assertEquals(0, tap.requestCode)
        assertEquals(PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT, tap.flags)
    }

    // ---- texts and actions (rulings E6 and F) ----

    @Test
    fun no_alert_offers_uninstall() {
        // Task 29 (legal opinion C1 (i), director decisions 6 §18): «Desinstalar» only in the details screen, after
        // «Antes de eliminar»; a known match's alert has «Ver detalles» only.
        postMalware("com.a")
        postHigh("com.b")

        val m = alertOf("com.a")!!
        val h = alertOf("com.b")!!
        assertEquals(listOf("View details"), m.actionTitles())
        assertEquals(listOf("View details"), h.actionTitles())
        for (action in m.actions.toList() + h.actions.toList()) {
            assertEquals(AppIntents.ACTION_APP_DETAILS, shadowOf(action.actionIntent).savedIntent.action)
        }
        (m.actions.toList() + h.actions.toList()).forEach { assertTrue(it.isAuthenticationRequired) }
        assertTrue(m.flags and Notification.FLAG_AUTO_CANCEL != 0)
        assertTrue(h.flags and Notification.FLAG_AUTO_CANCEL != 0)
        assertNotNull(m.contentIntent)
        assertNotNull(h.contentIntent)
    }

    @Test
    fun malware_body_is_the_sentence_without_sources_when_none_are_known() {
        postMalware("com.a")

        val n = alertOf("com.a")!!
        assertEquals("Known-malware match: Label com.a", n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        // Line 1 is the sentence (no sources known: no parenthesis, Task 23b); line 2 the package name, as given.
        val body = "One of its files matches a sample in the known-malware list\nPackage: com.a"
        assertEquals(body, n.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        assertEquals(body, n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString())
    }

    /** Task 23b (R-144): the alert names only the sources the installed hash list's signed manifest gives. */
    @Test
    fun malware_body_names_the_installed_manifest_sources() {
        // The row matched with the list of 100 (hashesListAtUnix), the one installed now.
        val named = AppAlerts(context, port, knownMatchSources = { HashSources(100, listOf("ESET")) })
        named.publish(malware("com.a"), false)

        val text = alertOf("com.a")!!.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
        assertEquals(
            "One of its files matches a sample in the known-malware list (list sources: ESET)\nPackage: com.a",
            text,
        )
        assertTrue(text, "Talos" !in text && "Echap" !in text)
    }

    /**
     * Review M-4: a match made with another generation than the one installed now, or with an unknown one, names no
     * source: the installed list's sources may not be the ones the match came from.
     */
    @Test
    fun malware_body_names_no_source_for_a_match_of_another_or_unknown_generation() {
        val named = AppAlerts(context, port, knownMatchSources = { HashSources(200, listOf("ESET")) })
        named.publish(malware("com.a"), false)
        named.publish(malware("com.b").copy(hashesListAtUnix = null), false)

        for (name in listOf("com.a", "com.b")) {
            assertEquals(
                "One of its files matches a sample in the known-malware list\nPackage: $name",
                alertOf(name)!!.extras.getCharSequence(Notification.EXTRA_TEXT).toString(),
            )
        }
    }

    @Test
    fun malware_body_without_sources_when_their_read_fails() {
        val failing = AppAlerts(context, port, knownMatchSources = { throw java.io.IOException("unreadable") })
        failing.publish(malware("com.a"), false)

        assertEquals(
            "One of its files matches a sample in the known-malware list\nPackage: com.a",
            alertOf("com.a")!!.extras.getCharSequence(Notification.EXTRA_TEXT).toString(),
        )
    }

    @Test
    fun malware_body_shows_the_package_name_as_given_not_through_the_label_cleaner() {
        // A label that the cleaner changes must not change the package line.
        alerts.publish(row("com.my_app.x", AppVerdict.KNOWN_MALWARE, label = "Evil‮\nBank"), false)

        val n = alertOf("com.my_app.x")!!
        assertEquals("Known-malware match: Evil Bank", titleOf("com.my_app.x"))
        val big = n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()
        val lines = big.lines()
        assertEquals(2, lines.size)
        assertEquals("Package: com.my_app.x", lines[1])
    }

    @Test
    fun a_255_character_package_name_does_not_break_the_notification() {
        val name = "com." + "a".repeat(251)
        assertEquals(255, name.length)

        postMalware(name)

        // The system ellipsises a long text; the text is set and ends with the whole name.
        val n = alertOf(name)
        assertNotNull(n)
        val text = n!!.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
        assertTrue(text.endsWith("Package: $name"))
        assertNotNull(n.extras.getCharSequence(Notification.EXTRA_TITLE))
    }

    @Test
    fun high_risk_body_has_no_package_line() {
        postHigh("com.a")

        val text = alertOf("com.a")!!.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()
        assertFalse(text, text.contains("Package", ignoreCase = true))
    }

    @Test
    fun high_body_is_the_first_two_reasons_and_never_says_malware() {
        val reasons = listOf("SMS", "GONE", "OVERLAY", "CONTACTS")
        alerts.publish(row("com.a", AppVerdict.HIGH, reasons = reasons), false)
        alerts.publish(row("com.b", AppVerdict.HIGH, reasons = emptyList()), false)

        val a = alertOf("com.a")!!
        assertEquals("High risk: Label com.a", a.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        val body = "Can read, receive or send SMS messages\nCan appear on top of other apps"
        assertEquals(body, a.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString())
        assertEquals("High risk", alertOf("com.b")!!.extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString())
        for (n in listOf(a, alertOf("com.b")!!)) {
            assertFalse(n.texts().contains("malware", ignoreCase = true))
        }
    }

    @Test
    fun every_reason_has_its_alert_text() {
        for (reason in RiskReason.entries) {
            val id = reasonText(reason)
            assertNotNull("$reason", id)
            assertEquals("apps_reason_${reason.name.lowercase()}", context.resources.getResourceEntryName(id!!))
        }
    }

    @Test
    fun label_is_one_clean_line() {
        alerts.publish(row("com.a", AppVerdict.HIGH, label = "Evil‮\nBank⁦"), false)
        alerts.publish(row("com.b", AppVerdict.KNOWN_MALWARE, label = " ‏ "), false)
        alerts.publish(row("com.c", AppVerdict.HIGH, label = "z".repeat(80)), false)

        assertEquals("High risk: Evil Bank", titleOf("com.a"))
        assertEquals("Known-malware match: com.b", titleOf("com.b"))
        val long = titleOf("com.c")
        assertEquals("High risk: " + "z".repeat(39) + "…", long)
    }

    @Test
    fun public_version_hides_label_package_reasons_and_actions() {
        postMalware("com.a")
        postHigh("com.b")
        postHigh("com.c")

        for (n in listOf(alertOf("com.a")!!, alertOf("com.b")!!, summary()!!)) {
            assertEquals(Notification.VISIBILITY_PRIVATE, n.visibility)
            val public = n.publicVersion!!
            assertEquals("EgtKorin", public.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
            val text = public.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
            assertEquals("EgtKorin alert about an app", text)
            assertTrue(public.actions.isNullOrEmpty())
            val shown = public.texts()
            listOf("Label", "com.", "SMS", "top of other apps", "malware", "High risk").forEach {
                assertFalse("$it in $shown", shown.contains(it, ignoreCase = true))
            }
        }
    }
}
