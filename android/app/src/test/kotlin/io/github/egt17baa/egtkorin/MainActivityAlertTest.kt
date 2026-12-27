// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.PendingAlerts
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import kotlinx.coroutines.test.TestScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    private companion object {
        const val NATIVE_LOADER = "io.github.egt17baa.egtkorin.core.NativeLoader"
    }
}
