// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppVerdict
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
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

/**
 * The record of a posted app alert ([PendingAlerts]) stands only for the alert it was written for (CI run 50164693217,
 * `AppScanEndToEndTest.new_hash_list_rematch_turns_known_and_alerts`): a write that merits a new alert
 * ([AlertPolicy.decide]) posts it even when an earlier alert of the same kind and evidence was confirmed and is gone.
 * The scanner with the real [AppAlerts] (Robolectric, API 35); the system lists each alert only a moment after it is
 * posted, so its record is kept and confirmed off the scan's path, as on a device.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppScannerAlertRecordTest : AppScannerFixture() {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val real = AppAlerts.managerPort(context)

    /** Every alert posted for an app, in order. */
    private val notified = mutableListOf<String>()

    /** While true, the system does not list the app alerts yet (it lists them a moment after `notify`). */
    private var lagging = true
    private val port =
        object : AlertPort {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                if (id == AppAlerts.ID_BASE) notified += "$tag"
                real.notify(tag, id, notification)
            }

            override fun cancel(
                tag: String?,
                id: Int,
            ) = real.cancel(tag, id)

            override fun active(): List<StatusBarNotification> {
                val all = real.active()
                return if (lagging) all.filter { it.id != AppAlerts.ID_BASE } else all
            }
        }

    /** The delayed confirmations, run when the test advances them. */
    private val confirmations = TestScope()
    private val appAlerts = AppAlerts(context, port, confirmations)

    @Before
    fun realSink() {
        appAlerts.createChannel()
        sink = appAlerts
    }

    private fun alertOf(name: String): Notification? = shadowOf(manager).getNotification(name, AppAlerts.ID_BASE)

    /** [name]'s alert is listed a moment after its post and confirmed; then the user opens it (auto-cancel). */
    private fun shownThenOpened(name: String) {
        assertNotNull(alertOf(name))
        lagging = false
        confirmations.advanceUntilIdle()
        assertEquals("confirmed, not marked yet", true, PendingAlerts(context).get(name)?.confirmed)
        manager.cancel(name, AppAlerts.ID_BASE)
        lagging = true
    }

    @Test
    fun a_match_that_leaves_the_list_and_comes_back_alerts_again() =
        runTest {
            val hash = hashOf("/data/app/a/base.apk")
            apps.install(appFacts("a"))
            engine.malware += hash
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            shownThenOpened("a")

            // A newer list without the hash: the row leaves KNOWN_MALWARE (read again from its APK).
            engine.malware -= hash
            hashesAt = 200
            s.rematchHashes()
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
            assertNull(alertOf("a"))

            // A newer list with it again: a new match, matched from the stored hash, is a new alert.
            engine.malware += hash
            hashesAt = 300
            assertEquals(1, s.rematchHashes())
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)

            assertEquals("the match alerts again", listOf("a", "a"), notified)
            assertNotNull(alertOf("a"))
        }

    /** The match of `a` was alerted, confirmed and opened, then left the list: its row is LOW with no mark. */
    private suspend fun matchedThenDelisted(s: AppScanner) {
        apps.install(appFacts("a"))
        engine.malware += HASH_A
        s.scanPackages(listOf("a"))
        shownThenOpened("a")
        engine.malware -= HASH_A
        hashesAt = 200
        s.rematchHashes()
        assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
        assertNull(results.rows.getValue("a").alertedKind)
    }

    /**
     * Review I1: the process dies right after the new verdict is stored, before it is alerted (`after-verdict-write`).
     * The next start's sweep posts it: the record of the earlier alert went before the row was written.
     */
    @Test
    fun a_death_after_the_row_write_is_alerted_by_the_next_start_sweep() =
        runTest {
            matchedThenDelisted(scanner(this))

            engine.malware += HASH_A
            hashesAt = 300
            results.afterUpsert = { throw ProcessDied() }
            val died = runCatching { scanner(this).rematchHashes() }
            assertTrue(died.exceptionOrNull() is ProcessDied)
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            assertEquals("not alerted before the death", listOf("a"), notified)

            // The next start: a new process sweeps.
            results.afterUpsert = {}
            val restarted = AppAlerts(context, port, confirmations)
            AlertSweeper(listOf(AppAlertLedger(results, trusted, restarted)), port, restarted::canPost)
                .sweep(SweepReason.APP_START)

            assertEquals("the sweep posts the new match", listOf("a", "a"), notified)
            assertNotNull(alertOf("a"))
        }

    /**
     * Review I1: a record that cannot be dropped must not win. The write stores nothing (as a row that cannot be
     * written), so the next pass derives the new alert again and posts it.
     */
    @Test
    fun a_record_that_cannot_be_dropped_stores_no_verdict_and_the_next_pass_alerts() =
        runTest {
            matchedThenDelisted(scanner(this))
            var failing = true
            sink =
                object : AppAlertSink by appAlerts {
                    override fun newAlertMerited(packageName: String) {
                        if (failing) error("storage refused the drop")
                        appAlerts.newAlertMerited(packageName)
                    }
                }

            engine.malware += HASH_A
            hashesAt = 300
            val s = scanner(this)
            assertTrue(runCatching { s.rematchHashes() }.isFailure)
            assertEquals("nothing stored", AppVerdict.LOW, results.rows.getValue("a").verdict)
            assertEquals(listOf("a"), notified)

            failing = false
            assertEquals(1, s.rematchHashes())
            assertEquals("the next pass alerts", listOf("a", "a"), notified)
        }

    @Test
    fun another_install_of_a_matched_app_alerts_afresh() =
        runTest {
            apps.install(appFacts("a", firstInstall = 1))
            engine.malware += hashOf("/data/app/a/base.apk")
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            shownThenOpened("a")

            // Uninstalled while the process was gone (its row kept, audit I2) and installed again: the same APK.
            apps.install(appFacts("a", updated = 20, firstInstall = 2))
            s.scanPackages(listOf("a"))

            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            assertEquals("another install is alerted afresh", listOf("a", "a"), notified)
            assertNotNull(alertOf("a"))
        }

    @Test
    fun the_same_match_written_again_is_not_posted_again() =
        runTest {
            apps.install(appFacts("a"))
            engine.malware += hashOf("/data/app/a/base.apk")
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            shownThenOpened("a")

            // The same install, the same known hash: no new alert is merited; the confirmed record only marks it.
            s.scanPackages(listOf("a"), force = true)

            assertEquals("posted once", listOf("a"), notified)
            assertNull(alertOf("a"))
            assertEquals("KNOWN_MALWARE", results.rows.getValue("a").alertedKind)
            assertNull(PendingAlerts(context).get("a"))
        }

    private class ProcessDied : RuntimeException("killed")

    private companion object {
        val HASH_A = hashOf("/data/app/a/base.apk")
    }
}
