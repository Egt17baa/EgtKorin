// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.OldDatabases
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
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

/**
 * Plan 5b Task 5 (spec §5.2 points 4–6, §5.12): the alert sweep over the app alerts' stored marks, with the real
 * [AppAlerts] and notifications (Robolectric, API 35, English texts) and the scanner's doubles.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AlertSweeperTest : AppScannerFixture() {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val real = AppAlerts.managerPort(context)

    /** Every notification call, in order ("notify tag id", "cancel tag id"). */
    private val calls = mutableListOf<String>()
    private val port =
        object : AlertPort {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                calls += "notify $tag $id"
                real.notify(tag, id, notification)
            }

            override fun cancel(
                tag: String?,
                id: Int,
            ) {
                calls += "cancel $tag $id"
                real.cancel(tag, id)
            }

            override fun active(): List<StatusBarNotification> = real.active()
        }
    private var appAlerts = AppAlerts(context, port)
    private var database: AppDatabase? = null

    @Before
    fun realSink() {
        appAlerts.createChannel()
        sink = appAlerts
        sweeper = sweeperOver(AppAlertLedger(results, trusted, appAlerts))
    }

    @After
    fun closeDatabase() {
        database?.close()
        context.deleteDatabase(AppDatabase.NAME)
    }

    private fun sweeperOver(ledger: AlertLedger) = AlertSweeper(listOf(ledger), port, appAlerts::canPost)

    private fun alertOf(name: String): Notification? = shadowOf(manager).getNotification(name, AppAlerts.ID_BASE)

    private fun summary(): Notification? = shadowOf(manager).getNotification(null, AppAlerts.SUMMARY_ID)

    private fun title(n: Notification?): String? = n?.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()

    private fun mark(name: String): String? = results.rows.getValue(name).alertedKind

    private fun malwareApp(name: String) {
        apps.install(appFacts(name))
        engine.malware += hashOf("/data/app/$name/base.apk")
    }

    private fun highApp(name: String) = apps.install(appFacts(name, accessibility = true))

    @Test
    fun killed_between_write_and_post_is_posted_by_sweep() =
        runTest {
            malwareApp("a")
            // The process dies right after the row is stored, before the alert is posted.
            results.afterUpsert = { throw ProcessDied() }
            val died = runCatching { scanner(this).scanPackages(listOf("a")) }
            assertTrue(died.exceptionOrNull() is ProcessDied)
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            assertNull(mark("a"))
            assertNull(alertOf("a"))

            // The next start: a new process sweeps.
            results.afterUpsert = {}
            appAlerts = AppAlerts(context, port)
            val posted = sweeperOver(AppAlertLedger(results, trusted, appAlerts)).sweep(SweepReason.APP_START)

            assertEquals(1, posted)
            assertNotNull(alertOf("a"))
            assertEquals("KNOWN_MALWARE", mark("a"))
        }

    /**
     * Director decisions-7 §83.2, the slow path of a sweep's post: the system lists the alert only a moment after
     * `notify`, so the sweep that posted it writes no mark and leaves it pending. The next sweep finds it listed and
     * writes the mark without posting it again: one `notify`, the same notification, no second sound.
     */
    @Test
    fun an_alert_listed_late_is_marked_by_the_next_sweep_without_a_second_post() =
        runTest {
            malwareApp("a")
            results.afterUpsert = { throw ProcessDied() }
            assertTrue(runCatching { scanner(this).scanPackages(listOf("a")) }.exceptionOrNull() is ProcessDied)
            results.afterUpsert = {}
            var lagging = true
            val late =
                object : AlertPort by port {
                    override fun active(): List<StatusBarNotification> =
                        port
                            .active()
                            .filter { !lagging || it.id != AppAlerts.ID_BASE }
                }
            // Its delayed confirmations never run: only the next sweep can find the alert listed.
            appAlerts = AppAlerts(context, late, TestScope())
            val sweeper = AlertSweeper(listOf(AppAlertLedger(results, trusted, appAlerts)), late, appAlerts::canPost)

            assertEquals(0, sweeper.sweep(SweepReason.APP_START))
            val posted = checkNotNull(alertOf("a")) { "the first sweep posted the alert" }
            assertNull("not listed yet: no mark", mark("a"))

            lagging = false
            assertEquals(1, sweeper.sweep(SweepReason.PASS_START))

            assertEquals("KNOWN_MALWARE", mark("a"))
            assertEquals(listOf("notify a ${AppAlerts.ID_BASE}"), calls.filter { it.startsWith("notify a ") })
            assertEquals("the same notification, not posted again", posted.`when`, alertOf("a")?.`when`)
        }

    @Test
    fun dismissed_alert_does_not_return() =
        runTest {
            highApp("a")
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertNotNull(alertOf("a"))
            assertEquals("HIGH_RISK", mark("a"))
            manager.cancel("a", AppAlerts.ID_BASE) // the user swipes it away
            calls.clear()

            assertEquals(0, sweeper!!.sweep(SweepReason.APP_START))
            s.scanPackages(listOf("a"), force = true)
            s.reconcile()

            assertNull(alertOf("a"))
            assertEquals(emptyList<String>(), calls.filter { it.startsWith("notify") })
            assertEquals("HIGH_RISK", mark("a"))
        }

    @Test
    fun sweep_cancels_own_notification_without_row() =
        runTest {
            // Two high-risk alerts whose rows are gone (the process died between retiring and deleting is the other
            // order; this is an alert left from before Task 5), and one with its row.
            for (name in listOf("gone1", "gone2", "live")) appAlerts.publish(high(name), false)
            store(high("live").copy(alertedKind = "HIGH_RISK"))
            assertNotNull(summary())

            assertEquals(0, sweeper!!.sweep(SweepReason.APP_START))

            assertNull(alertOf("gone1"))
            assertNull(alertOf("gone2"))
            assertNotNull(alertOf("live"))
            // One high-risk alert left: its summary goes too.
            assertNull(summary())
            assertEquals("HIGH_RISK", mark("live"))
        }

    @Test
    fun sweep_ignores_notifications_it_does_not_own() =
        runTest {
            val other =
                Notification.Builder(context, AppAlerts.CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
            // The filter's alert ids, a future file alert, and an app alert's id without a tag.
            manager.notify(null, 0x110000, other.build())
            manager.notify("f:0123456789abcdef", 0x210000, other.build())
            manager.notify(null, AppAlerts.ID_BASE, other.build())

            assertEquals(0, sweeper!!.sweep(SweepReason.APP_START))

            assertNotNull(shadowOf(manager).getNotification(null, 0x110000))
            assertNotNull(shadowOf(manager).getNotification("f:0123456789abcdef", 0x210000))
            assertNotNull(shadowOf(manager).getNotification(null, AppAlerts.ID_BASE))
            assertEquals(emptyList<String>(), calls)
        }

    @Test
    fun grant_posts_pending_risk_grouped_silent_and_malware_each_with_sound() =
        runTest {
            // Found without the notification permission: stored, not posted, not marked.
            shadowOf(manager).setNotificationsEnabled(false)
            listOf("m1", "m2").forEach(::malwareApp)
            listOf("h1", "h2").forEach(::highApp)
            assertEquals(4, scanner(this).scanAll())
            assertEquals(emptyList<String>(), calls)
            assertEquals(0, sweeper!!.sweep(SweepReason.APP_START))
            listOf("m1", "m2", "h1", "h2").forEach { assertNull(it, mark(it)) }

            // The user grants it.
            shadowOf(manager).setNotificationsEnabled(true)
            assertEquals(4, sweeper!!.sweep(SweepReason.PERMISSION_GRANTED))

            for (name in listOf("m1", "m2")) {
                val n = alertOf(name)!!
                assertNull(name, n.group)
                assertEquals(name, Notification.GROUP_ALERT_ALL, n.groupAlertBehavior)
                assertEquals("KNOWN_MALWARE", mark(name))
            }
            for (name in listOf("h1", "h2")) {
                val n = alertOf(name)!!
                assertEquals(name, AppAlerts.GROUP_HIGH, n.group)
                assertEquals(name, Notification.GROUP_ALERT_SUMMARY, n.groupAlertBehavior)
                assertEquals("HIGH_RISK", mark(name))
            }
            assertEquals("2 apps with high risk", title(summary()))
            // Posted once: the next sweep has nothing to do.
            calls.clear()
            assertEquals(0, sweeper!!.sweep(SweepReason.PERMISSION_GRANTED))
            assertEquals(emptyList<String>(), calls)
        }

    @Test
    fun trusted_high_retires_and_clears_mark() =
        runTest {
            highApp("a")
            scanner(this).scanPackages(listOf("a"))
            assertNotNull(alertOf("a"))
            // «Confío en esta app»: the trust row, then its alert cancelled (AppDetailViewModel.trust).
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            appAlerts.cancel("a")
            assertEquals("HIGH_RISK", mark("a"))
            calls.clear()

            assertEquals(0, sweeper!!.sweep(SweepReason.PASS_START))

            assertNull(alertOf("a"))
            assertNull(mark("a"))
            assertEquals(emptyList<String>(), calls.filter { it.startsWith("notify") })
        }

    @Test
    fun sweep_without_permission_retires_but_asks_no_post() =
        runTest {
            // A ledger that would post anything it is asked to: the sweeper itself must not ask without permission.
            val asked = mutableListOf<String>()
            val ledger =
                object : AlertLedger {
                    override suspend fun pending() =
                        listOf(
                            LedgerEntry("p", AlertAction.Post("KNOWN_MALWARE"), quietGroup = false),
                            LedgerEntry("r", AlertAction.Retire, quietGroup = false),
                        )

                    override suspend fun publish(
                        entry: LedgerEntry,
                        quiet: Boolean,
                    ): Published {
                        asked += entry.key
                        return if (entry.action == AlertAction.Retire) Published.RETIRED else Published.POSTED
                    }

                    override suspend fun mark(
                        key: String,
                        kind: String?,
                    ) {
                        asked += "mark $key $kind"
                    }

                    override suspend fun liveKeys() = setOf("p", "r")

                    override fun owns(n: StatusBarNotification): String? = null
                }

            assertEquals(0, AlertSweeper(listOf(ledger), port) { false }.sweep(SweepReason.APP_START))
            assertEquals(listOf("r", "mark r null"), asked)

            asked.clear()
            assertEquals(1, AlertSweeper(listOf(ledger), port) { true }.sweep(SweepReason.PERMISSION_GRANTED))
            assertEquals(listOf("r", "mark r null", "p", "mark p KNOWN_MALWARE"), asked)
        }

    // ---- the first sweep after an upgrade from schema 2 (director ruling B2; review T4-M4) ----

    /** Version-2 rows migrated by MIGRATION_2_3 and a sweeper over the real DAOs. */
    private fun upgraded(): AlertSweeper {
        OldDatabases.create(context, 2)
        OldDatabases.insertVersion2App(context, "p.malware", "KNOWN_MALWARE")
        OldDatabases.insertVersion2App(context, "p.high", "HIGH")
        OldDatabases.insertVersion2App(context, "p.low", "LOW")
        // Trusted in version 2 (OldDatabases stores the trust row t.app / "d"): its HIGH never alerted.
        OldDatabases.insertVersion2App(context, "t.app", "HIGH", signingDigest = "d")
        val db = AppDatabase.build(context).also { database = it }
        return sweeperOver(AppAlertLedger(db.appScans(), db.trustedApps(), appAlerts))
    }

    private suspend fun storedMarks(): Map<String, String?> {
        val rows = database!!.appScans().all()
        return rows.associate { it.packageName to it.alertedKind }
    }

    @Test
    fun first_sweep_after_upgrade_posts_nothing() =
        runTest {
            val sweep = upgraded()

            assertEquals(0, sweep.sweep(SweepReason.APP_START))

            assertEquals(emptyList<String>(), calls.filter { it.startsWith("notify") })
            assertTrue(real.active().isEmpty())
            // The trusted HIGH is retired in silence (its back-filled mark cleared); the others keep theirs.
            val expected =
                mapOf("p.malware" to "KNOWN_MALWARE", "p.high" to "HIGH_RISK", "p.low" to null, "t.app" to null)
            assertEquals(expected, storedMarks())
            assertEquals(0, sweep.sweep(SweepReason.APP_START))
        }

    @Test
    fun untrusting_a_trusted_high_app_after_the_upgrade_posts_nothing() =
        runTest {
            val sweep = upgraded()
            sweep.sweep(SweepReason.APP_START)
            assertEquals(null, storedMarks()["t.app"])

            // «Ya no confío» (Plan 5a D9): the trust row goes, its high risk is stored as shown, nothing is posted.
            untrustWithoutAlert("t.app", database!!.trustedApps(), database!!.appScans(), sweep)
            assertNull(database!!.trustedApps().get("t.app"))
            assertEquals("HIGH_RISK", storedMarks()["t.app"])
            assertEquals(0, sweep.sweep(SweepReason.PASS_START))

            assertNull(alertOf("t.app"))
            assertEquals(emptyList<String>(), calls.filter { it.startsWith("notify") })
        }

    @Test
    fun untrust_posts_nothing_with_or_without_an_earlier_sweep_and_a_new_signer_still_alerts() =
        runTest {
            val s = scanner(this)
            for (swept in listOf(false, true)) {
                val name = if (swept) "swept" else "unswept"
                highApp(name)
                s.scanPackages(listOf(name))
                // «Confío en esta app»: the trust row, then its alert cancelled (AppDetailViewModel.trust).
                trusted.rows[name] = TrustedAppEntity(name, "sig-1", 1)
                appAlerts.cancel(name)
                // A sweep in between clears the trusted app's mark; without one it is still HIGH_RISK.
                if (swept) sweeper!!.sweep(SweepReason.PASS_START)
                assertEquals(name, if (swept) null else "HIGH_RISK", mark(name))
                calls.clear()

                untrustWithoutAlert(name, trusted, results, sweeper!!)

                assertNull(name, trusted.rows[name])
                assertEquals(name, "HIGH_RISK", mark(name))
                assertEquals(name, 0, sweeper!!.sweep(SweepReason.PASS_START))
                s.scanPackages(listOf(name), force = true)
                assertNull(name, alertOf(name))
                assertEquals(name, emptyList<String>(), calls.filter { it.startsWith("notify") })
            }

            // The stored mark silences nothing new: a repackaged app (another signer) alerts again.
            apps.install(appFacts("swept", version = 2, signing = "sig-2", accessibility = true))
            s.scanPackages(listOf("swept"))
            assertEquals("High risk: Label swept", title(alertOf("swept")))
            assertEquals("HIGH_RISK", mark("swept"))
        }

    @Test
    fun first_permission_read_that_finds_it_allowed_sweeps() {
        // The process's first read: allowed ⇒ sweep (stored meanwhile by a background process); not allowed ⇒ none.
        assertTrue(sweepsOnPermissionRead(before = null, now = true))
        assertFalse(sweepsOnPermissionRead(before = null, now = false))
        // Later reads: only a change from not allowed to allowed.
        assertTrue(sweepsOnPermissionRead(before = false, now = true))
        assertFalse(sweepsOnPermissionRead(before = true, now = true))
        assertFalse(sweepsOnPermissionRead(before = true, now = false))
        assertFalse(sweepsOnPermissionRead(before = false, now = false))
    }

    private fun high(name: String): AppScanResultEntity = row(name, verdict = AppVerdict.HIGH, reasons = listOf("SMS"))

    private class ProcessDied : RuntimeException("killed")
}
