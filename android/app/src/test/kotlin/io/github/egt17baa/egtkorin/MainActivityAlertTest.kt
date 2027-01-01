// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.Looper
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.PendingAlerts
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.apps.stopRecounts
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.files.FileAlertTags
import io.github.egt17baa.egtkorin.files.FileAlerts
import io.github.egt17baa.egtkorin.files.FileScreenRequest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Re-review andc, round 3 item 6: an app alert's own tap, delivered to `MainActivity`, confirms that alert. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MainActivityAlertTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val real = AppAlerts.managerPort(context)

    /** The system's list without the app alerts: they stay pending until something confirms them. */
    private val lagging =
        object : AlertPort by real {
            override fun active(): List<StatusBarNotification> = real.active().filter { it.id != AppAlerts.ID_BASE }
        }

    /**
     * Starting `MainActivity` starts the app's graph, which loads `libkorin_jni`. A library belongs to the first class
     * loader that loads it, and the plain JVM tests (`KorinNativeHostTest`) load it from the test class path's loader,
     * not from this Robolectric sandbox. So that loader loads it first; the sandbox's own attempt then fails and is
     * contained (the engine reads as unavailable here, which this test does not need).
     */
    @Before
    fun hostLoaderOwnsTheEngine() {
        val loader = Class.forName(NATIVE_LOADER, true, Test::class.java.classLoader)
        // `ensureLoaded` returns a `Result`, an inline class: its JVM name carries a suffix.
        val ensureLoaded = loader.methods.single { it.name.startsWith("ensureLoaded") }
        ensureLoaded.invoke(loader.getDeclaredConstructor().newInstance())
    }

    private fun malware(name: String) =
        AppScanResultEntity(
            packageName = name,
            label = "Label $name",
            versionName = "1",
            versionCode = 1,
            lastUpdateTime = 1,
            pathsKey = "/data/app/$name/base.apk",
            files = listOf(ScannedFile("a", "a".repeat(64), true, null)),
            system = false,
            fullAnalysis = true,
            status = ScanStatus.COMPLETE,
            failure = null,
            verdict = AppVerdict.KNOWN_MALWARE,
            reasons = emptyList(),
            trackers = emptyList(),
            trackerIssues = emptyList(),
            signingDigest = "sig-1",
            hashesListAtUnix = 100,
            scannedAtMs = 1,
        )

    private fun tapOf(name: String): Intent {
        val alert = shadowOf(manager).getNotification(AppAlertTags(context).get(name)!!.tag, AppAlerts.ID_BASE)
        return shadowOf(alert.contentIntent).savedIntent
    }

    private fun confirmed(name: String) = PendingAlerts(context).get(name)!!.confirmed

    private fun asked() =
        (context as EgtKorinApplication)
            .graph.appDetailRequests.pending.value

    @Test
    fun main_activity_confirms_the_tapped_alert() {
        val alerts = AppAlerts(context, lagging, TestScope())
        alerts.createChannel()
        alerts.publish(malware("com.a"), false)
        alerts.publish(malware("com.b"), false)
        assertFalse(confirmed("com.a"))

        val activity = Robolectric.buildActivity(MainActivity::class.java, tapOf("com.a")).create()
        assertTrue("tapped at start", confirmed("com.a"))
        assertEquals("the tag opens its app's details", "com.a", asked())
        assertFalse(confirmed("com.b"))

        activity.newIntent(tapOf("com.b"))
        assertTrue("tapped while open", confirmed("com.b"))
        assertEquals("com.b", asked())
    }

    // ---- the summary and the alerts of an earlier version, with the app as it runs ----

    private val graph get() = (context as EgtKorinApplication).graph

    private fun alerts() = real.active().filter { it.id == AppAlerts.ID_BASE }

    private fun summary() =
        shadowOf(manager)
            .getNotification(null, AppAlerts.SUMMARY_ID)
            ?.extras
            ?.getCharSequence(Notification.EXTRA_TITLE)
            ?.toString()

    /** What runs in the app's own background threads. */
    private fun eventually(
        what: String,
        done: () -> Boolean,
    ) {
        val until = System.nanoTime() + WAIT_NS
        while (!done()) {
            assertTrue(what, System.nanoTime() < until)
            Thread.sleep(20)
        }
    }

    /** What the start of the app counts again is over: only the tap can correct the summary now. */
    private fun startIsOver() {
        runBlocking { graph.alertSweeper.sweep(SweepReason.PASS_START) }
        stopRecounts()
    }

    /** Android takes a tapped alert down with no word to the app, which may be closed at once. */
    @Test
    fun the_summary_is_right_after_a_tap_even_if_the_activity_closes_at_once() {
        startIsOver()
        val alerts = AppAlerts(context, real, TestScope())
        alerts.createChannel()
        listOf("com.a", "com.b").forEach { alerts.publish(malware(it), false) }
        assertEquals("EgtKorin alerts about apps: 2", summary())
        val tap = tapOf("com.a")
        manager.cancel(AppAlertTags(context).get("com.a")!!.tag, AppAlerts.ID_BASE)

        Robolectric.buildActivity(MainActivity::class.java, tap).create().destroy()

        eventually("one alert has no summary") { summary() == null }
        assertEquals(1, alerts().size)
    }

    @Test
    fun the_summary_is_right_after_a_tap_on_an_alert_whose_app_is_not_known() {
        startIsOver()
        val alerts = AppAlerts(context, real, TestScope())
        alerts.createChannel()
        listOf("com.a", "com.b").forEach { alerts.publish(malware(it), false) }
        val tap = tapOf("com.a")
        manager.cancel(AppAlertTags(context).get("com.a")!!.tag, AppAlerts.ID_BASE)
        AppAlertTags(context).remove("com.a")

        Robolectric.buildActivity(MainActivity::class.java, tap).create().destroy()

        eventually("one alert has no summary") { summary() == null }
        assertNull("no app to show", asked())
    }

    @Test
    fun alerts_of_an_earlier_version_are_replaced_at_start_with_the_app_antivirus_off() {
        val enabled =
            runBlocking {
                graph.settings.update { it.copy(appScanEnabled = false) }
                graph.settings.settings
                    .first()
                    .appScanEnabled
            }
        assertFalse(enabled)
        startIsOver()
        graph.appAlerts.createChannel()
        val old = Notification.Builder(context, AppAlerts.CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
        manager.notify("com.a", AppAlerts.ID_BASE, old.build())
        // As after an update: this process has replaced none yet.
        AppAlerts.forget()

        AppGraph(context).sweepAlerts(SweepReason.APP_START)

        eventually("replaced") { alerts().size == 1 && AppAlertTags.isTag(alerts().single().tag) }
        assertEquals("com.a", AppAlertTags(context).packageOf(alerts().single().tag))
    }

    /** The tag of a file's alert is all that its tap carries: the app knows whose it is. */
    @Test
    fun the_tap_of_a_file_alert_opens_its_sheet() {
        startIsOver()
        val path = "/storage/emulated/0/Download/r.pdf"
        runBlocking { graph.db.fileScans().upsert(riskyFile(path)) }
        graph.fileAlerts.createChannel()
        graph.fileAlerts.publish(riskyFile(path), null)
        val alert = real.active().single { it.id == FileAlerts.ID }
        val tap = shadowOf(alert.notification.contentIntent).savedIntent

        Robolectric.buildActivity(MainActivity::class.java, tap).create()

        val asked = graph.fileScreenRequests.pending
        eventually("the file's sheet") {
            shadowOf(Looper.getMainLooper()).idle()
            asked.value == FileScreenRequest.FileDetails(path)
        }
    }

    @Test
    fun file_alerts_of_an_earlier_version_are_replaced_at_start_with_the_file_module_off() {
        startIsOver()
        val path = "/storage/emulated/0/Download/r.pdf"
        runBlocking {
            graph.settings.update { it.copy(filesEnabled = false) }
            graph.db.fileScans().upsert(riskyFile(path).copy(alertedKind = "RISK"))
        }
        graph.fileAlerts.createChannel()
        val old = Notification.Builder(context, FileAlerts.CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
        manager.notify(FileAlertTags.oldTag(path), FileAlerts.ID, old.build())

        AppGraph(context).sweepAlerts(SweepReason.APP_START)

        eventually("replaced") {
            val tags = real.active().filter { it.id == FileAlerts.ID }.map { it.tag }
            tags.isNotEmpty() && tags == listOf(FileAlertTags(context).get(path))
        }
    }

    private fun riskyFile(path: String) =
        FileScanResultEntity(
            path = path,
            size = 10,
            mtimeMs = 20,
            sha256 = "a".repeat(64),
            verdict = FileVerdict.RISK,
            status = FileStatus.COMPLETE,
            findings = emptyList(),
            issues = emptyList(),
            entries = 0,
            analyzerVersion = 7,
            hashesListAtUnix = 1,
            scannedAtMs = 1,
            moveFailure = null,
            alertedKind = null,
        )

    private companion object {
        const val WAIT_NS = 10_000_000_000L
        const val NATIVE_LOADER = "io.github.egt17baa.egtkorin.core.NativeLoader"
    }
}
