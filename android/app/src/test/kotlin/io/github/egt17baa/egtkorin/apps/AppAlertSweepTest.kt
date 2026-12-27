// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What a sweep leaves up: an alert for each app that merits one, and no other (Robolectric, API 35). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
internal class AppAlertSweepTest : AppAlertFixture() {
    // ---- an older record left on a full disk ----

    /** [APP]'s first alert is on disk; that of known malware, only in the memory of a process that then dies. */
    private suspend fun malwareFoundWithTheDiskFull() {
        store(high(APP))
        process().sweeper.sweep(SweepReason.APP_START)
        val full = process(FullDisk(context))
        store(malware(APP))
        full.sweeper.sweep(SweepReason.PASS_START)
        letTimePass()
        assertEquals("the mark is written", "KNOWN_MALWARE", results.rows.getValue(APP).alertedKind)
        assertEquals(1, alerts().size)
    }

    @Test
    fun an_alert_whose_record_did_not_reach_the_disk_stays_up() =
        runTest {
            malwareFoundWithTheDiskFull()
            val up = alerts().single().tag

            repeat(3) {
                process(FullDisk(context)).sweeper.sweep(SweepReason.APP_START)
                letTimePass()
                assertEquals("start $it", listOf(up), alerts().map { a -> a.tag })
            }
        }

    @Test
    fun an_alert_whose_record_did_not_reach_the_disk_is_not_given_to_another_app() =
        runTest {
            malwareFoundWithTheDiskFull()
            // Stored by a process that died before its alert.
            store(malware(OTHER))

            repeat(3) {
                process(FullDisk(context)).sweeper.sweep(SweepReason.APP_START)
                letTimePass()
                assertEquals("start $it", 2, alerts().size)
            }

            assertEquals("the other app's, once", 3, shade.posts.size)
        }

    // ---- alerts without an owner ----

    /** [APP] and [OTHER] have an alert each, and the record of [OTHER]'s is lost. */
    private suspend fun oneOfTwoWithoutAnOwner() {
        store(high(APP), high(OTHER))
        process().sweeper.sweep(SweepReason.APP_START)
        AppAlertTags(context).remove(OTHER)
        assertEquals(2, alerts().size)
    }

    @Test
    fun an_app_with_its_own_alert_up_keeps_no_other() =
        runTest {
            oneOfTwoWithoutAnOwner()
            results.rows.remove(OTHER)

            process().sweeper.sweep(SweepReason.APP_START)

            assertEquals(APP, AppAlertTags(context).packageOf(alerts().single().tag))
        }

    @Test
    fun an_alert_without_an_owner_is_not_kept_back_for_an_app_that_has_its_own() =
        runTest {
            oneOfTwoWithoutAnOwner()
            // Its mark is lost too.
            store(high(OTHER))

            process().sweeper.sweep(SweepReason.APP_START)

            assertEquals("no other is posted", 2, shade.posts.size)
            assertEquals(setOf(APP, OTHER), alerts().map { AppAlertTags(context).packageOf(it.tag) }.toSet())
        }

    /** The doubt that silences an alert is of one sweep: an alert merited later is heard. */
    @Test
    fun an_alert_sounds_after_a_sweep_that_was_cut_half_way() =
        runTest {
            store(malware(APP))
            process(FullDisk(context)).sweeper.sweep(SweepReason.APP_START)
            store(high(OTHER))
            val next = process(FullDisk(context))
            val cut =
                object : AppScanDao by results {
                    override suspend fun get(packageName: String): AppScanResultEntity? = throw CancellationException()
                }
            val ledger = AppAlertLedger(cut, trusted, next.alerts)
            val sweep =
                runCatching {
                    AlertSweeper(listOf(ledger), shade, next.alerts::canPost).sweep(SweepReason.PASS_START)
                }
            assertTrue(sweep.exceptionOrNull() is CancellationException)
            val before = shade.sounded

            next.alerts.publish(malware(OTHER), false)

            assertEquals(1, shade.sounded - before)
        }

    // ---- alerts that are not merited any more ----

    @Test
    fun an_alert_whose_mark_was_not_written_goes_when_its_app_is_cured() =
        runTest {
            store(high(APP), high(OTHER))
            process(rows = unmarked).sweeper.sweep(SweepReason.APP_START)
            assertEquals(2, alerts().size)
            store(high(APP).copy(verdict = AppVerdict.LOW))

            process(rows = unmarked).sweeper.sweep(SweepReason.APP_START)

            assertEquals("the one still merited stays", OTHER, AppAlertTags(context).packageOf(alerts().single().tag))
            assertEquals("not posted again", 2, shade.posts.size)
        }

    /** The stored row of [name] scored again from [facts], as a pass does; its alert is left to the sweep. */
    private fun scoredAgain(
        name: String,
        facts: AppFacts,
    ) {
        val row = results.rows.getValue(name)
        store((rescored(row, facts.copy(summary = appFacts(name).summary)) as Rescored.Changed).row)
    }

    @Test
    fun the_alert_of_a_declared_parental_control_goes_with_the_next_sweep() =
        runTest {
            store(high(APP), high(OTHER))
            process().sweeper.sweep(SweepReason.APP_START)
            assertEquals(2, alerts().size)
            val screenAndSms = setOf(SensitivePermission.READ_SMS)
            val parental = facts(accessibilityEnabled = true, overlayAllowed = true, granted = screenAndSms)
            scoredAgain(APP, parental.copy(monitoring = MonitoringMark.CHILD, fromGooglePlay = true))
            scoredAgain(OTHER, parental)

            process().sweeper.sweep(SweepReason.APP_START)

            assertEquals(AppVerdict.MEDIUM to null, results.rows.getValue(APP).run { verdict to alertedKind })
            assertEquals("the other stays", OTHER, AppAlertTags(context).packageOf(alerts().single().tag))
            assertEquals("not posted again", 2, shade.posts.size)
        }

    @Test
    fun an_app_whose_risk_becomes_high_gets_an_alert_with_the_next_sweep_and_only_one() =
        runTest {
            store(high(APP).copy(verdict = AppVerdict.LOW))
            process().sweeper.sweep(SweepReason.APP_START)
            assertTrue(alerts().isEmpty())
            val keyboard = facts(keyboardSelected = true, hiddenFromLauncher = true, origin = InstallOrigin.UNKNOWN)
            scoredAgain(APP, keyboard)

            repeat(2) { process().sweeper.sweep(SweepReason.APP_START) }

            assertEquals(APP, AppAlertTags(context).packageOf(alerts().single().tag))
            assertEquals(1, shade.posts.size)
        }

    /** The app was trusted between the decision to alert and the alert, which was listed late: there is no mark. */
    @Test
    fun an_alert_posted_just_after_its_app_was_trusted_goes_with_the_next_sweep() =
        runTest {
            val now = process()
            store(high(APP))
            trusted.rows[APP] = TrustedAppEntity(APP, "sig-1", 1)
            now.alerts.cancel(APP)
            shade.postsUnlisted = true
            assertEquals(Published.NOTHING, now.alerts.publish(high(APP), false))
            shade.catchUp()
            letTimePass()
            assertEquals(1, alerts().size)

            now.sweeper.sweep(SweepReason.PASS_START)

            assertTrue(alerts().isEmpty())
        }

    /** What the rows said when they were read is not said of an alert posted after that. */
    @Test
    fun an_alert_posted_while_the_sweep_reads_the_rows_stays() =
        runTest {
            val now = process().alerts
            now.publish(high(APP), false)
            assertEquals(1, alerts().size)

            now.trimStrays {
                now.publish(malware(APP), false)
                now.publish(high(OTHER), false)
                emptyList()
            }

            assertEquals(setOf(APP, OTHER), alerts().map { AppAlertTags(context).packageOf(it.tag) }.toSet())
        }
}
