// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.files.FileScanScheduler
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The filter that the user left on comes back after a real reboot, by itself; and on opening the app on a phone that
 * did not tell it of the boot. Two reboots of CI, each with a test before it (`-e e2eFilterBoot prepare` or
 * `prepare-untold`) and one after. `am instrument` stops the app first, so CI reads what the boot did before the second
 * test, from the service and the debug build's trace, and gives it here: [SEEN] is `active` only with both.
 */
@RunWith(AndroidJUnit4::class)
class FilterBootEndToEndTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val receiver = ComponentName(context, BootReceiver::class.java)

    /** What a test before a reboot changed, for the one after it: another process, and another boot. */
    private val before = context.getSharedPreferences("e2e-filter-boot", Context.MODE_PRIVATE)

    private fun argument(name: String): String? = InstrumentationRegistry.getArguments().getString(name)

    private fun onlyIn(phase: String) = assumeTrue("CI step `-e $PHASE $phase` only", argument(PHASE) == phase)

    /** The filter on, and the modules off: their 15-minute checks start the filter too, and here they must not. */
    private fun leaveTheFilterOn() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        ActivityScenario.launch(MainActivity::class.java).use {
            val apps = runBlocking { graph.settings.stored.first() }.appScanEnabled
            assertTrue(before.edit().putBoolean(APPS, before.getBoolean(APPS, apps)).commit())
            runBlocking { graph.settings.update { it.copy(filesEnabled = false, appScanEnabled = false) } }
            E2e.waitUntil("no 15-minute check left", TIMEOUT_MS) { checks().none { !it.state.isFinished } }
            graph.filter.start()
            E2e.waitUntil("filter active", TIMEOUT_MS, diagnose = { "${graph.filterStatus.state.value}" }) {
                graph.filterStatus.state.value is FilterState.Active
            }
        }
    }

    private fun checks(): List<WorkInfo> =
        listOf(FileScanScheduler.PERIODIC_WORK, AppScanScheduler.PERIODIC_WORK).flatMap {
            WorkManager.getInstance(context).getWorkInfosForUniqueWork(it).get()
        }

    /** Everything as it was before the first of them, whatever the check says after it. */
    private fun putBack() {
        setReceiver(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT)
        runBlocking { graph.settings.update { it.copy(appScanEnabled = before.getBoolean(APPS, it.appScanEnabled)) } }
        before.edit().clear().commit()
        graph.filter.stop()
        E2e.waitUntil("filter off", TIMEOUT_MS) {
            graph.filterStatus.state.value == FilterState.Off && !runBlocking { graph.filterEnabled() }
        }
    }

    private fun setReceiver(state: Int) {
        context.packageManager.setComponentEnabledSetting(receiver, state, PackageManager.DONT_KILL_APP)
    }

    @Test
    fun before_a_reboot_with_the_filter_on() {
        onlyIn("prepare")
        leaveTheFilterOn()
        passed("before_a_reboot_with_the_filter_on", "filter active, the modules off")
    }

    /** Nobody opened the app, and the switch was not touched. */
    @Test
    fun the_filter_comes_back_by_itself_after_a_reboot() {
        onlyIn("check")
        try {
            val on = runBlocking { graph.settings.stored.first() }.filterEnabled
            assertTrue("the switch is still on after the reboot", on)
            assertEquals("the filter after the boot, the app not opened (read by CI)", ACTIVE, argument(SEEN))
        } finally {
            putBack()
        }
        passed("the_filter_comes_back_by_itself_after_a_reboot", "active ${argument(SECONDS)}s after boot_completed")
    }

    /** As a phone that does not let the app start by itself: Android tells it nothing of the boot. */
    @Test
    fun before_a_reboot_that_the_app_is_not_told_of() {
        onlyIn("prepare-untold")
        leaveTheFilterOn()
        setReceiver(PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
        passed("before_a_reboot_that_the_app_is_not_told_of", "filter active, the boot receiver off")
    }

    @Test
    fun opening_the_app_brings_the_filter_back() {
        onlyIn("check-untold")
        try {
            val off = context.packageManager.getComponentEnabledSetting(receiver)
            assertEquals("the receiver was off", PackageManager.COMPONENT_ENABLED_STATE_DISABLED, off)
            assertEquals("nothing had started the filter before (read by CI)", "absent", argument(SEEN_CLOSED))
            assertEquals("the filter after opening the app (read by CI)", ACTIVE, argument(SEEN))
        } finally {
            putBack()
        }
        passed("opening_the_app_brings_the_filter_back", "active ${argument(SECONDS)}s after the app opened")
    }

    private fun passed(
        test: String,
        detail: String,
    ) = E2e.log("FilterBootEndToEndTest passed $test: $detail (API ${Build.VERSION.SDK_INT})")

    private companion object {
        const val PHASE = "e2eFilterBoot"
        const val SEEN = "e2eFilterSeen"
        const val SEEN_CLOSED = "e2eFilterSeenClosed"
        const val SECONDS = "e2eFilterSeconds"
        const val ACTIVE = "active"
        const val APPS = "apps"
        const val TIMEOUT_MS = 60_000L
    }
}
