// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import androidx.work.ListenableWorker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.TestWorkManager
import io.github.egt17baa.egtkorin.apps.AppScanWorker
import io.github.egt17baa.egtkorin.apps.ScanMode
import io.github.egt17baa.egtkorin.files.FileScanMode
import io.github.egt17baa.egtkorin.files.FileScanWorker
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.check.ProcessTextActivity
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowSystemClock
import org.robolectric.shadows.ShadowVpnService
import java.time.Duration
import android.provider.Settings as AndroidSettings

/** What starts the filter that the user left on, on the app's real entries: the reboot, the app open, the check. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "en")
class FilterComesBackTest {
    private val app = RuntimeEnvironment.getApplication() as EgtKorinApplication
    private val graph get() = app.graph
    private val manager = app.getSystemService(NotificationManager::class.java)

    /** As in `MainActivityAlertTest`: the engine belongs to the loader of the plain tests. */
    @Before
    fun hostLoaderOwnsTheEngine() {
        val loader = Class.forName(NATIVE_LOADER, true, Test::class.java.classLoader)
        val ensureLoaded = loader.methods.single { it.name.startsWith("ensureLoaded") }
        ensureLoaded.invoke(loader.getDeclaredConstructor().newInstance())
    }

    @Before
    fun workManagerIsThere() = TestWorkManager.ensure(app, NoWorkers)

    private object NoWorkers : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? = null
    }

    @Before
    @After
    fun consentGiven() = ShadowVpnService.setPrepareResult(null)

    private fun store(settings: Settings) = runBlocking { graph.settings.update { settings } }

    /** The VPN services asked for, once every command asked for before this has run. */
    private fun asked(): Int {
        shadowOf(app.mainLooper).idle()
        runBlocking { withTimeout(WAIT_MS) { graph.filter.launch { }.join() } }
        val wanted = EgtKorinVpnService::class.java.name
        return generateSequence { shadowOf(app).nextStartedService }.count { it.component?.className == wanted }
    }

    /** As the person opening the app; never drawn, since its animations would keep the main thread busy without end. */
    private fun open() =
        Robolectric
            .buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()

    private fun boot() {
        app.sendBroadcast(Intent(Intent.ACTION_BOOT_COMPLETED).setClass(app, BootReceiver::class.java))
    }

    private fun notice(): Notification? {
        val shown = shadowOf(manager).activeNotifications
        return shown.firstOrNull { it.tag == "not-running" }?.notification
    }

    private fun Notification.says() =
        extras.getCharSequence(Notification.EXTRA_TITLE).toString() to
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()

    @Test
    fun `opening the app starts the filter that was left on and does not run`() {
        store(Settings(filterEnabled = true, pausedUntilMs = Settings.PAUSED_UNTIL_REENABLED))
        val opened = open()
        assertEquals(1, asked())
        val stored = runBlocking { graph.settings.settings.first() }
        assertEquals("it comes back paused", Settings.PAUSED_UNTIL_REENABLED, stored.pausedUntilMs)

        store(Settings(filterEnabled = false))
        opened.pause().resume()
        assertEquals("off stays off", 0, asked())
        opened.pause().stop().destroy()
    }

    /** The files' check and the apps': either may be the only module that is on. */
    @Test
    fun `the 15-minute checks start it too`() {
        store(Settings(filterEnabled = true))
        runBlocking { FileScanWorker.graphRun(app, FileScanMode.PERIODIC).run(FileScanMode.PERIODIC) }
        assertEquals(1, asked())
        runBlocking { AppScanWorker.graphRun(app).run(ScanMode.CHANGES) }
        assertEquals(1, asked())
    }

    @Test
    fun `a reboot starts it, and says nothing`() {
        store(Settings(filterEnabled = true))
        boot()
        assertEquals(1, asked())
        assertNull(notice())
    }

    @Test
    fun `a reboot without the VPN consent starts nothing and says it`() {
        ShadowVpnService.setPrepareResult(Intent("consent"))
        store(Settings(filterEnabled = true))
        boot()
        assertEquals(0, asked())
        assertEquals(
            "Protection is not working" to
                "EgtKorin does not have the VPN permission now, and the site filter blocks nothing. " +
                "Open EgtKorin and turn the switch off and on again. If you use another VPN, it may be disconnected.",
            notice()?.says(),
        )

        graph.filter.stop()
        asked()
        assertNull("the user turned it off: it is over", notice())
    }

    /** Another app's VPN is up: Android shows it to this one without saying whose it is. */
    private fun otherVpn(): Network {
        val cm = shadowOf(app.getSystemService(ConnectivityManager::class.java))
        val caps = ShadowNetworkCapabilities.newInstance()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        val network = ShadowNetwork.newInstance(101)
        cm.addNetwork(network, null)
        cm.setNetworkCapabilities(network, caps)
        return network
    }

    /** Asking Android for the consent would take the other VPN down, with a «yes»: it is not even asked. */
    @Test
    fun `beside another VPN nothing starts by itself, and a reboot says it`() {
        otherVpn()
        store(Settings(filterEnabled = true))
        val opened = open()
        assertEquals("the app open", 0, asked())
        opened.pause().stop().destroy()
        runBlocking { FileScanWorker.graphRun(app, FileScanMode.PERIODIC).run(FileScanMode.PERIODIC) }
        assertEquals("the files' check", 0, asked())
        runBlocking { AppScanWorker.graphRun(app).run(ScanMode.CHANGES) }
        assertEquals("the apps' check", 0, asked())
        assertNull(notice())
        boot()
        assertEquals("the reboot", 0, asked())
        assertEquals(
            "Protection is not working" to
                "The site filter has not started because another VPN is connected, and it blocks nothing. " +
                "If you turn it on in EgtKorin, the other VPN may be disconnected.",
            notice()?.says(),
        )

        graph.filter.start()
        assertEquals("the person's own tap does start it", 1, asked())
    }

    /** The other VPN is seen, and then it goes. */
    private fun giveWay() {
        store(Settings(filterEnabled = true))
        val network = otherVpn()
        runBlocking { graph.filter.resumeIfWanted(ResumeCause.CHECK).join() }
        shadowOf(app.getSystemService(ConnectivityManager::class.java)).removeNetwork(network)
    }

    /** The phone starts, and the other VPN may be connecting at the same time. */
    @Test
    fun `a reboot after giving way to another VPN starts nothing and says why`() {
        giveWay()
        boot()
        assertEquals(0, asked())
        assertEquals(
            "Protection is not working" to
                "The site filter has not started and blocks nothing. Last time another VPN was connected, and " +
                "EgtKorin has waited so as not to cut it off. If you no longer use it, open EgtKorin.",
            notice()?.says(),
        )
        open().pause().stop().destroy()
        assertEquals("the app open", 1, asked())
    }

    @Test
    fun `an update after giving way to another VPN starts it`() {
        giveWay()
        app.sendBroadcast(Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setClass(app, BootReceiver::class.java))
        assertEquals(1, asked())
    }

    /** It lasts until the filter runs, whoever started it, or the person turns it off. */
    @Test
    fun `a filter that runs, or is turned off, has given way to nobody`() {
        val states = graph.filterStatus
        val ends =
            listOf<Pair<String, () -> Unit>>(
                "active" to { states.claim(this, FilterState.Active(emptySet())) },
                "paused" to { states.claim(this, FilterState.Paused(1)) },
                "turned off" to { graph.filter.stop() },
            )
        for ((name, end) in ends) {
            giveWay()
            assertEquals(name, true, runBlocking { graph.gaveWay.read() })
            end()
            runBlocking { withTimeout(WAIT_MS) { while (graph.gaveWay.read() != false) delay(POLL_MS) } }
            states.publish(this, FilterState.Off)
            states.release(this)
            asked()
        }
    }

    /** The command does not end: neither silence nor a wait without end. */
    @Test
    fun `a reboot whose start is never carried out says it`() {
        store(Settings(filterEnabled = true))
        val scope = FilterController::class.java.getDeclaredField("scope").apply { isAccessible = true }
        (scope.get(graph.filter) as CoroutineScope).cancel()
        boot()
        shadowOf(app.mainLooper).idle()
        runBlocking { withTimeout(WAIT_MS) { while (notice() == null) delay(POLL_MS) } }
        assertEquals(
            "Check your protection" to
                "The site filter may not be running: EgtKorin could not check. Open EgtKorin to see.",
            notice()?.says(),
        )
    }

    @Test
    fun `a reboot with the filter off says nothing, with or without the consent`() {
        store(Settings(filterEnabled = false))
        for (consent in listOf(null, Intent("consent"))) {
            ShadowVpnService.setPrepareResult(consent)
            boot()
            assertEquals(0, asked())
            assertNull(notice())
        }
    }

    /** It could not be checked, and the person has come to see: with the switch off there is nothing to say. */
    @Test
    fun `opening the app takes the notice away though the filter is off`() {
        store(Settings(filterEnabled = false))
        sayNotRunning(app, ResumeOutcome.UNKNOWN)
        runBlocking { graph.filter.resumeIfWanted(ResumeCause.CHECK).join() }
        assertNotNull("nobody has come", notice())
        open().pause().stop().destroy()
        asked()
        assertNull(notice())
    }

    /** The count outlives the process, in its own file: a check late after a late unlock does not cut the other off. */
    @Test
    fun `a check waits after giving way, in the app itself`() {
        nextBoot()
        giveWay()
        nextBoot()
        runBlocking { FileScanWorker.graphRun(app, FileScanMode.PERIODIC).run(FileScanMode.PERIODIC) }
        assertEquals("just now", 0, asked())
        ShadowSystemClock.advanceBy(Duration.ofMinutes(11))
        runBlocking { FileScanWorker.graphRun(app, FileScanMode.PERIODIC).run(FileScanMode.PERIODIC) }
        assertEquals("eleven minutes later", 1, asked())
    }

    @Test
    fun `a start that Android refuses is said, and only that`() {
        sayNotRunning(app, ResumeOutcome.STARTED)
        sayNotRunning(app, ResumeOutcome.NOT_NEEDED)
        assertNull(notice())

        sayNotRunning(app, ResumeOutcome.REFUSED)
        assertEquals(
            "Protection is not working" to
                "The site filter could not start and blocks nothing. Open EgtKorin to try again.",
            notice()?.says(),
        )
    }

    /** As the phone counts its boots; each call is the next one. */
    private fun nextBoot() {
        AndroidSettings.Global.putInt(app.contentResolver, AndroidSettings.Global.BOOT_COUNT, ++boots)
    }

    private fun noted(): BootRecord {
        shadowOf(app.mainLooper).idle()
        return runBlocking {
            withTimeout(WAIT_MS) { graph.filter.launch { }.join() }
            graph.bootLog.record.first()
        }
    }

    private fun runsNow(state: FilterState) {
        val before = noted()
        graph.filterStatus.claim(this, state)
        runBlocking {
            withTimeoutOrNull(NOTE_MS) { while (graph.bootLog.record.first() == before) delay(POLL_MS) }
        }
        graph.filterStatus.publish(this, FilterState.Off)
        graph.filterStatus.release(this)
    }

    /** What starts the app after the phone is turned on, on its real entries: the card rests on what came first. */
    @Test
    fun `what came first in each boot is noted`() {
        store(Settings(filterEnabled = true))
        graph.filter
        nextBoot()
        boot()
        asked()
        runsNow(FilterState.Active(emptySet()))
        val good = noted()
        assertEquals(BootEntry.BROADCAST to true, good.first to (good.toldMs != null))
        assertTrue("it ran, and nobody opened the app", good.everByItself)

        nextBoot()
        val opened = open()
        assertEquals(BootEntry.APP, noted().first)
        assertTrue(noted().seenBefore && noted().toldMs == null)
        opened.pause().stop().destroy()

        nextBoot()
        app.sendBroadcast(Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setClass(app, BootReceiver::class.java))
        assertEquals("an update", BootEntry.OTHER to null, noted().let { it.first to it.toldMs })

        nextBoot()
        runBlocking { FileScanWorker.graphRun(app, FileScanMode.PERIODIC).run(FileScanMode.PERIODIC) }
        assertEquals("the files' check", BootEntry.OTHER, noted().first)
        nextBoot()
        runBlocking { AppScanWorker.graphRun(app).run(ScanMode.CHANGES) }
        assertEquals("the apps' check", BootEntry.OTHER, noted().first)

        for ((action, entry) in listOf(null to BootEntry.OTHER, VpnService.SERVICE_INTERFACE to BootEntry.SYSTEM)) {
            nextBoot()
            val service = Robolectric.buildService(EgtKorinVpnService::class.java, Intent(action)).create()
            service.startCommand(0, 1)
            assertEquals("$action", entry, noted().first)
            service.destroy()
        }
        asked()
    }

    private fun told() {
        nextBoot()
        boot()
        asked()
        assertEquals(BootEntry.BROADCAST to false, noted().let { it.first to it.failed })
    }

    /** Android's word came, and the filter was not seen to run: whatever the person does, the rest is theirs. */
    @Test
    fun `whatever the person does before the filter runs, that boot is not by itself`() {
        store(Settings(filterEnabled = true))
        val resume = NotificationActionReceiver.ACTION_RESUME
        val ways =
            listOf<Pair<String, () -> Unit>>(
                "the app open" to { open().pause().stop().destroy() },
                "a share" to { Robolectric.buildActivity(ShareActivity::class.java).create().destroy() },
                "a text" to { Robolectric.buildActivity(ProcessTextActivity::class.java).create().destroy() },
                "the switch" to { graph.filter.start() },
                "the pause ended in the app" to { graph.filter.resume() },
                "the notification" to
                    { app.sendBroadcast(Intent(resume).setClass(app, NotificationActionReceiver::class.java)) },
                "an update" to
                    {
                        val updated = Intent(Intent.ACTION_MY_PACKAGE_REPLACED)
                        app.sendBroadcast(updated.setClass(app, BootReceiver::class.java))
                    },
            )
        for ((name, way) in ways) {
            told()
            way()
            assertTrue(name, noted().failed)
            asked()
        }
        told()
        val due = Intent(NotificationActionReceiver.ACTION_RESUME_IF_DUE)
        app.sendBroadcast(due.setClass(app, NotificationActionReceiver::class.java))
        assertFalse("the alarm is not the person", noted().failed)
    }

    /** The watch starts with it, before the app is opened. */
    @Test
    fun `a change of the clock is noted, and is no try of the filter`() {
        nextBoot()
        runBlocking { withTimeout(WAIT_MS) { graph.clockChanged().join() } }
        assertTrue(noted().watchBefore)
        assertNull("it is no try of the filter", noted().firstMs)
        open().pause().stop().destroy()
        assertEquals(BootEntry.APP to true, noted().let { it.first to it.watchBefore })
    }

    /** What runs after that was not by itself. */
    @Test
    fun `a reboot whose start did not go well is noted`() {
        giveWay()
        nextBoot()
        boot()
        asked()
        assertTrue("it gave way", noted().failed)
        nextBoot()
        store(Settings(filterEnabled = false))
        boot()
        asked()
        assertFalse("it was off", noted().failed)
        runsNow(FilterState.Error(ENGINE_UNAVAILABLE_REASON))
        assertTrue("it stopped by an error", noted().failed)
    }

    private companion object {
        var boots = 1
        const val NOTE_MS = 5_000L
        const val WAIT_MS = 30_000L
        const val POLL_MS = 20L
        const val NATIVE_LOADER = "io.github.egt17baa.egtkorin.core.NativeLoader"
    }
}
