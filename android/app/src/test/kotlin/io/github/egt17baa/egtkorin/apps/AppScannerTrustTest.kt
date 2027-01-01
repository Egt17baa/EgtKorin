// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.IOException
import kotlin.coroutines.CoroutineContext

/**
 * «Confío en esta app» goes with the app: what is kept of a trusted one is deleted once Android, asked for that app,
 * says that it does not know it, and for no other reason.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppScannerTrustTest : AppScannerFixture() {
    private fun trust(vararg names: String) = names.forEach { trusted.rows[it] = TrustedAppEntity(it, "sig-1", 1) }

    private fun trustAt(
        name: String,
        at: Long,
    ) {
        trusted.rows[name] = TrustedAppEntity(name, "sig-1", at)
    }

    private val kept: Set<String> get() = trusted.rows.keys.toSet()

    /** The two full passes, each from the same start. */
    private fun everyFullPass(block: suspend (pass: suspend () -> Unit) -> Unit) =
        runTest {
            val s = scanner(this)
            for (pass in listOf<suspend () -> Unit>({ s.scanAll() }, { s.reconcile() })) {
                apps.installed.clear()
                apps.known.clear()
                apps.asked.clear()
                results.rows.clear()
                trusted.rows.clear()
                block(pass)
            }
        }

    // ---- full passes ----

    @Test
    fun an_app_that_is_gone_is_forgotten_by_a_full_pass_with_and_without_its_result() =
        everyFullPass { pass ->
            apps.install(appFacts("here"))
            store(row("gone"))
            trust("here", "gone", "gone.without.result")
            pass()
            assertEquals(setOf("here"), kept)
            assertEquals(setOf("here"), results.rows.keys)
            assertEquals("those not in the list, one by one", setOf("gone", "gone.without.result"), apps.asked.toSet())
        }

    @Test
    fun an_update_keeps_it_and_asks_nothing() =
        everyFullPass { pass ->
            apps.install(appFacts("a", firstInstall = 1))
            trust("a")
            pass()
            apps.install(appFacts("a", version = 2, updated = 20, firstInstall = 1))
            pass()
            assertEquals(setOf("a"), kept)
            assertTrue(alerts.last().trusted)
            assertEquals(emptyList<String>(), apps.asked)
        }

    /** Android still knows an app that is archived, hidden, or came with the phone and was taken away. */
    @Test
    fun an_app_that_android_still_knows_keeps_it_and_is_trusted_when_it_comes_back() =
        everyFullPass { pass ->
            apps.install(appFacts("a", firstInstall = 1))
            trust("a")
            pass()
            apps.installed.clear()
            apps.known["a"] = true
            pass()
            pass()
            assertEquals(setOf("a"), kept)
            assertNull("its result goes, as always", results.rows["a"])
            assertEquals("asked each time", listOf("a", "a"), apps.asked)

            apps.install(appFacts("a", firstInstall = 1))
            pass()
            assertEquals(setOf("a"), kept)
            assertTrue("still trusted", alerts.last().trusted)
        }

    @Test
    fun a_read_that_fails_keeps_it_and_is_asked_again_by_the_next_pass() =
        everyFullPass { pass ->
            store(row("a"))
            trust("a", "b")
            apps.known += mapOf("a" to null, "b" to null)
            pass()
            assertEquals(setOf("a", "b"), kept)
            apps.known.clear()
            pass()
            assertEquals(emptySet<String>(), kept)
        }

    @Test
    fun a_list_of_apps_that_fails_or_comes_short_or_empty_forgets_nobody() =
        everyFullPass { pass ->
            trust("a", "b")
            apps.installed += mapOf("a" to appFacts("a"), "b" to appFacts("b"))
            apps.listing = { throw IllegalStateException("no list") }
            assertTrue(runCatching { pass() }.exceptionOrNull() is IllegalStateException)
            assertEquals(emptyList<String>(), apps.asked)
            for (short in listOf(listOf(appFacts("a").summary), emptyList())) {
                apps.listing = { short }
                pass()
                assertEquals("${short.size}", setOf("a", "b"), kept)
            }
            apps.listing = null
        }

    @Test
    fun with_the_module_off_nothing_is_asked_or_forgotten() =
        everyFullPass { pass ->
            settings.state.value = Settings(appScanEnabled = false)
            trust("a")
            pass()
            assertEquals(setOf("a"), kept)
            assertEquals(emptyList<String>(), apps.asked)
            settings.state.value = Settings(appScanEnabled = true)
            pass()
            assertEquals(emptySet<String>(), kept)
        }

    /** What is trusted cannot be read: the pass goes on with the apps. */
    @Test
    fun trust_that_cannot_be_read_forgets_nobody_and_stops_nothing() =
        everyFullPass { pass ->
            apps.install(appFacts("here"))
            store(row("gone"))
            trust("gone", "other")
            trusted.failGet = true
            pass()
            trusted.failGet = false
            assertEquals(setOf("gone", "other"), kept)
            assertEquals(setOf("here"), results.rows.keys)
        }

    // ---- one app ----

    @Test
    fun one_app_scanned_that_is_gone_is_forgotten_with_and_without_its_result() =
        runTest {
            store(row("gone"))
            trust("gone", "gone.without.result", "never.asked")
            scanner(this).scanPackages(listOf("gone", "gone.without.result"))
            assertEquals(setOf("never.asked"), kept)
            assertEquals(listOf("gone", "gone.without.result"), apps.asked)
        }

    @Test
    fun one_app_scanned_that_android_still_knows_or_that_cannot_be_asked_keeps_it() =
        runTest {
            store(row("known"))
            store(row("unread"))
            trust("known", "unread")
            apps.known += mapOf("known" to true, "unread" to null)
            scanner(this).scanPackages(listOf("known", "unread"))
            assertEquals(setOf("known", "unread"), kept)
            assertEquals(emptySet<String>(), results.rows.keys)
        }

    // ---- uninstalled and installed again between two passes ----

    @Test
    fun another_install_of_it_is_not_trusted_and_its_alert_is_decided_without_it() =
        runTest {
            store(row("a").copy(firstInstallTime = 1))
            trust("a")
            apps.install(appFacts("a", version = 2, updated = 30, firstInstall = 30))
            var whenAlerted: Set<String>? = null
            answer = { _, _ ->
                whenAlerted = kept
                Published.NOTHING
            }
            scanner(this).reconcile()
            assertEquals("forgotten before the alert is decided", emptySet<String>(), whenAlerted)
            assertFalse(alerts.single().trusted)
            assertEquals("installed: nothing to ask", emptyList<String>(), apps.asked)
        }

    @Test
    fun an_install_time_that_is_not_known_takes_no_trust_away() =
        runTest {
            store(row("a"))
            trustAt("a", 30)
            apps.install(appFacts("a", version = 2, updated = 30, firstInstall = 30))
            val s = scanner(this)
            s.reconcile()
            apps.install(appFacts("a", version = 3, updated = 40, firstInstall = null))
            s.reconcile()
            assertEquals(setOf("a"), kept)
            assertTrue(alerts.all { it.trusted })
        }

    /** Its result may be gone, or never have been of the one before: the dates say it alone. */
    @Test
    fun a_trust_given_before_the_install_goes_without_a_result_of_before() =
        runTest {
            trust("a")
            apps.install(appFacts("a", firstInstall = 30))
            scanner(this).reconcile()
            assertEquals(emptySet<String>(), kept)
            assertFalse(alerts.single().trusted)
        }

    /** The person trusted the new one before its first analysis. */
    @Test
    fun a_trust_given_after_the_install_is_of_it() =
        runTest {
            store(row("a").copy(firstInstallTime = 1))
            trustAt("a", 31)
            apps.install(appFacts("a", version = 2, updated = 30, firstInstall = 30))
            scanner(this).reconcile()
            assertEquals(setOf("a"), kept)
            assertTrue(alerts.single().trusted)
        }

    /** Another install was seen: the trust is of it only if it came after the stored one, and the trust in between. */
    @Test
    fun of_another_install_the_trust_stays_only_if_every_date_is_in_order() =
        runTest {
            val cases =
                listOf(
                    Triple(30L, 30L, true),
                    Triple(30L, now, true),
                    Triple(30L, 29L, false),
                    Triple(30L, now + 1, false),
                    // Installed again with a clock that had gone back.
                    Triple(5L, 31L, false),
                )
            for ((installedAt, trustedAt, stays) in cases) {
                val why = "installed $installedAt, trusted $trustedAt"
                alerts.clear()
                store(row("a").copy(firstInstallTime = 10))
                trustAt("a", trustedAt)
                apps.install(appFacts("a", version = 2, updated = 30, firstInstall = installedAt))
                scanner(this).reconcile()
                assertEquals(why, if (stays) setOf("a") else emptySet(), kept)
                assertEquals(why, stays, alerts.single().trusted)
            }
        }

    /** The same install, whatever its dates: a clock that goes back takes nothing away. */
    @Test
    fun of_the_same_install_a_trust_of_a_later_date_than_now_stays() =
        everyFullPass { pass ->
            apps.install(appFacts("a", firstInstall = 1))
            trustAt("a", now + 1)
            pass()
            apps.install(appFacts("a", version = 2, updated = 20, firstInstall = 1))
            pass()
            assertEquals(setOf("a"), kept)
            assertTrue(alerts.last().trusted)
        }

    /** Its result does not change, so it is not written: the trust that does not count goes all the same. */
    @Test
    fun a_trust_of_an_earlier_install_goes_in_a_full_pass_that_writes_nothing() =
        everyFullPass { pass ->
            apps.install(appFacts("a", firstInstall = 30))
            apps.install(appFacts("counts", firstInstall = 30))
            apps.install(appFacts("undated", firstInstall = 30))
            apps.install(appFacts("unknown", firstInstall = null))
            pass()
            val written = alerts.size
            trustAt("a", 29)
            trustAt("counts", 30)
            trustAt("undated", 0)
            trustAt("unknown", 1)
            pass()
            assertEquals(setOf("counts", "undated", "unknown"), kept)
            assertEquals("nothing written", written, alerts.size)
            assertEquals("nobody is asked", emptyList<String>(), apps.asked)
        }

    /** Of a trust with no date, only another install between two analyses says something. */
    @Test
    fun a_trust_without_date_goes_only_with_another_install() =
        runTest {
            trustAt("a", 0)
            apps.install(appFacts("a", firstInstall = 30))
            val s = scanner(this)
            s.reconcile()
            assertEquals(setOf("a"), kept)
            assertTrue(alerts.last().trusted)
            apps.install(appFacts("a", version = 2, updated = 40, firstInstall = 40))
            s.reconcile()
            assertEquals(emptySet<String>(), kept)
            assertFalse(alerts.last().trusted)
        }

    /** «Confío» tapped while the analysis is about to delete the earlier one. */
    @Test
    fun a_trust_given_meanwhile_is_not_deleted() =
        runTest {
            store(row("a").copy(firstInstallTime = 1))
            trust("a")
            apps.install(appFacts("a", version = 2, updated = 30, firstInstall = 30))
            var reads = 0
            trusted.beforeGet = { if (++reads == 2) trustAt("a", 31) }
            scanner(this).reconcile()
            assertEquals(31L, trusted.rows["a"]?.addedMs)
        }

    /** The one that could not be deleted never silences the alert, and goes with the next result that is written. */
    @Test
    fun a_trust_that_stays_by_a_failure_does_not_count_afterwards() =
        runTest {
            answer = policyAnswer()
            store(row("a").copy(firstInstallTime = 1))
            trust("a")
            apps.install(appFacts("a", version = 2, updated = 30, firstInstall = 30, accessibility = true))
            trusted.beforeUntrust = { throw IOException("locked") }
            val s = scanner(this)
            s.reconcile()
            assertEquals(setOf("a"), kept)
            val told = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH to AlertKind.HIGH_RISK.name, told.verdict to told.alertedKind)
            assertEquals(emptyList<LedgerEntry>(), AppAlertLedger(results, trusted, recordingSink).pending())
            trusted.beforeUntrust = {}
            s.scanPackages(listOf("a"), force = true)
            assertEquals(emptySet<String>(), kept)
            assertEquals("told once", AlertKind.HIGH_RISK.name, results.rows.getValue("a").alertedKind)
        }

    // ---- deleting ----

    /** A cut leaves an app that is trusted and gone, which the next pass deletes; never an alert of no app. */
    @Test
    fun the_alert_goes_first_then_the_result_and_the_trust_last_with_nothing_in_between() =
        runTest {
            val steps = mutableListOf<String>()
            val lock = AlertSweeper(emptyList(), NoNotifications) { true }
            sweeper = lock
            sink =
                object : AppAlertSink by recordingSink {
                    override fun retire(packageName: String) {
                        steps += "alert"
                    }
                }
            store(row("gone", verdict = AppVerdict.HIGH))
            trust("gone")
            results.afterDelete = {
                steps += "result"
                scanning?.cancel() // «Pausar» in the middle
            }
            trusted.beforeUntrust = {
                // A sweep that wants to begin now has to wait.
                launch(start = CoroutineStart.UNDISPATCHED) { lock.exclusive { steps += "another" } }
                steps += "trust"
            }
            val s = scanner(this)
            val job =
                launch {
                    scanning = currentCoroutineContext()
                    s.scanPackages(listOf("gone"))
                }
            job.join()
            assertTrue(job.isCancelled)
            assertEquals(listOf("alert", "result", "trust", "another"), steps)
            assertEquals(emptySet<String>(), kept)
        }

    private var scanning: CoroutineContext? = null

    @Test
    fun the_process_that_dies_before_the_last_step_leaves_it_to_the_next_pass() =
        runTest {
            store(row("gone"))
            trust("gone")
            results.afterDelete = { throw IOException("died") }
            assertTrue(runCatching { scanner(this).reconcile() }.isFailure)
            assertEquals(setOf("gone"), kept)
            results.afterDelete = {}
            scanner(this).reconcile()
            assertEquals(emptySet<String>(), kept)
        }

    @Test
    fun a_deletion_that_fails_is_logged_without_the_app_and_the_queue_goes_on() =
        runTest {
            val name = "com.example.secret"
            ShadowLog.clear()
            store(row(name))
            store(row("com.example.back").copy(firstInstallTime = 1))
            trust(name, "com.example.back", "other.gone")
            apps.install(appFacts("com.example.back", version = 2, updated = 30, firstInstall = 30))
            apps.install(appFacts("here"))
            trusted.beforeUntrust = { if (it.startsWith("com.example.")) throw IOException("cannot delete $it") }
            scanner(this).reconcile()
            assertEquals(setOf(name, "com.example.back"), kept)
            assertEquals("the rest is done", setOf("com.example.back", "here"), results.rows.keys)
            assertFalse("not trusted all the same", alerts.first { it.current.packageName != "here" }.trusted)
            val logged = ShadowLog.getLogs().filter { it.tag == "EgtKorin" }
            assertEquals(2, logged.count { "trust" in it.msg })
            val said = logged.joinToString("\n") { it.msg + it.throwable?.stackTraceToString().orEmpty() }
            assertFalse(said, "com.example." in said)
        }

    @Test
    fun a_cancellation_is_never_taken_for_a_failure() =
        runTest {
            trust("gone")
            trusted.beforeUntrust = { throw CancellationException("stop") }
            assertTrue(runCatching { scanner(this).reconcile() }.exceptionOrNull() is CancellationException)
        }

    private object NoNotifications : AlertPort {
        override fun notify(
            tag: String?,
            id: Int,
            notification: Notification,
        ) = Unit

        override fun cancel(
            tag: String?,
            id: Int,
        ) = Unit

        override fun active(): List<StatusBarNotification> = emptyList()
    }
}
