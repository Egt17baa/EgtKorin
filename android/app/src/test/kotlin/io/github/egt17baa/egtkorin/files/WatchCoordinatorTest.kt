// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.os.Looper
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.TestWorkManager
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.TimeUnit

/** Who watches the files, and what follows each decision (spec Plan 5b §5.4, §6 M10; Task 19). */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchCoordinatorTest {
    /** The runs the coordinator made, in order: each one's starts and stops. */
    private class Runs {
        val made = mutableListOf<FakeRun>()

        var first: WatchCoverage = FULL

        fun new(): WatchRun = FakeRun(first).also { made += it }

        val running: List<FakeRun> get() = made.filter { it.starts > it.stops }
    }

    private class FakeRun(
        private val first: WatchCoverage = FULL,
    ) : WatchRun {
        var starts = 0
        var stops = 0
        var refreshes = 0
        val live = MutableStateFlow(first)

        override val changes: Flow<WatchCoverage> get() = live

        override fun refresh() {
            refreshes++
        }

        override fun start(): WatchCoverage {
            starts++
            return first
        }

        override fun stop() {
            stops++
        }
    }

    private class Periodic : PeriodicCheck {
        var on: Boolean? = null
        var writes = 0
        var reschedules = 0

        override fun reschedule() {
            reschedules++
        }

        override fun enable() {
            on = true
            writes++
        }

        override fun disable() {
            on = false
            writes++
        }
    }

    private class Fixture(
        test: TestScope,
        realtimeSupported: Boolean = true,
        settings: Settings = Settings(filesEnabled = true, realtimeWatch = true),
        granted: Boolean = true,
        val periodic: PeriodicCheck = Periodic(),
        unreadable: Boolean = false,
    ) {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(test.testScheduler))
        val settings = MutableStateFlow(settings)

        @Volatile var granted = granted

        /** Set: the next reads of the access throw (an app op that cannot be read, decisions-7 §30.1). */
        @Volatile var unreadable = unreadable
        val access =
            StorageAccessMonitor(
                StorageAccess {
                    check(!this.unreadable) { "app ops unreadable" }
                    this.granted
                },
                log = { _, _ -> },
            )
        val runs = Runs()
        var serviceStarts = 0
        var refuseStart = false
        var recoveries = 0
        var stuckReports = 0
        val coordinator =
            WatchCoordinator(
                scope = scope,
                settings = this.settings,
                access = access,
                realtimeSupported = realtimeSupported,
                newRun = runs::new,
                startService = {
                    serviceStarts++
                    check(!refuseStart) { "ForegroundServiceStartNotAllowedException" }
                },
                periodic = periodic,
                recover = { recoveries++ },
                onFilterStuck = { stuckReports++ },
            )

        /** Every ongoing notification the watch shows: the filter's suffix or `FileWatchService`'s own. */
        fun ongoing(serviceRunning: Boolean): Int = listOf(coordinator.filterHosting.value, serviceRunning).count { it }
    }

    @Suppress("LongParameterList") // Each input of the fixture, defaulted.
    private fun watch(
        realtimeSupported: Boolean = true,
        settings: Settings = Settings(filesEnabled = true, realtimeWatch = true),
        granted: Boolean = true,
        periodic: PeriodicCheck = Periodic(),
        unreadable: Boolean = false,
        body: suspend TestScope.(Fixture) -> Unit,
    ) = runTest {
        val f = Fixture(this, realtimeSupported, settings, granted, periodic, unreadable)
        try {
            f.coordinator.start()
            runCurrent()
            body(f)
        } finally {
            f.scope.cancel()
        }
    }

    @Test
    fun handover_runs_recovery_each_time() =
        watch { f ->
            val c = f.coordinator
            val vpn = Any()
            val service = Any()
            // No filter: the service is asked for; once there it hosts the watch.
            assertEquals(1, f.serviceStarts)
            c.serviceAttached(service)
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
            assertEquals(
                1,
                f.runs.made
                    .single()
                    .starts,
            )
            // The filter starts: the watch moves to it (a new run, so a new recovery scan in its start).
            c.filterAttached(vpn)
            runCurrent()
            assertEquals(WatchOwner.FILTER, c.owner.value)
            assertEquals(2, f.runs.made.size)
            assertEquals(1, f.runs.made[0].stops)
            assertEquals(1, f.runs.made[1].starts)
            assertEquals(false, c.serviceWanted.value)
            c.serviceDetached(service)
            // The filter stops: back to the service, a third run.
            c.filterDetached(vpn)
            runCurrent()
            assertEquals(2, f.serviceStarts)
            c.serviceAttached(service)
            runCurrent()
            assertEquals(3, f.runs.made.size)
            assertEquals(listOf(f.runs.made[2]), f.runs.running)
            // The switch goes off: PERIODIC_ONLY, no run, a recovery scan of its own.
            f.settings.value = f.settings.value.copy(realtimeWatch = false)
            runCurrent()
            assertEquals(WatchOwner.PERIODIC_ONLY, c.owner.value)
            assertTrue(f.runs.running.isEmpty())
            assertEquals(1, f.recoveries)
            assertEquals(WatchMode.PERIODIC, c.mode.value)
        }

    /**
     * Audit C-1: the run's coverage is followed after its start. A lost root or overflow makes the watch PARTIAL, a
     * run that watches nothing is not real time at all, and the whole coverage back is REALTIME again.
     */
    @Test
    fun live_coverage_decides_realtime() =
        watch { f ->
            val c = f.coordinator
            c.filterAttached(Any())
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
            val run = f.runs.made.single() as FakeRun

            run.live.value = WatchCoverage(listOf(DOWNLOAD), listOf(File(DOWNLOAD, "x")))
            runCurrent()
            assertEquals(WatchMode.PARTIAL, c.mode.value)
            assertEquals(1, c.coverage.value.overflow.size)

            run.live.value = WatchCoverage(emptyList(), emptyList(), missing = listOf(DOWNLOAD))
            runCurrent()
            assertEquals(WatchMode.PERIODIC, c.mode.value)

            run.live.value = FULL
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
        }

    /**
     * Director decisions-7 §22.1 (W1): a run behind (a possible loss no recovery has covered yet) is not
     * «Tiempo real»; once a recovery clears it, «Tiempo real» comes back.
     */
    @Test
    fun a_run_behind_is_not_realtime_until_recovered() =
        watch { f ->
            val c = f.coordinator
            c.filterAttached(Any())
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
            val run = f.runs.made.single() as FakeRun

            run.live.value = FULL.copy(behind = true)
            runCurrent()
            assertTrue("behind: ${c.mode.value}", c.mode.value != WatchMode.REALTIME)

            run.live.value = FULL
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
        }

    /**
     * Audit C-2: a run that starts watching nothing (no `Download` yet, the access unreadable at its start) is not
     * real time, and every later decision asks it to watch again what it can.
     */
    @Test
    fun empty_start_is_not_realtime_and_is_refreshed() =
        watch { f ->
            val c = f.coordinator
            f.runs.first = WatchCoverage(emptyList(), emptyList(), missing = listOf(DOWNLOAD))
            c.filterAttached(Any())
            runCurrent()
            assertEquals(WatchMode.PERIODIC, c.mode.value)
            val run = f.runs.made.single() as FakeRun

            f.settings.value = f.settings.value.copy(appScanEnabled = !f.settings.value.appScanEnabled)
            runCurrent()
            assertTrue("not asked to watch again", run.refreshes >= 1)

            run.live.value = FULL
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
        }

    /** Audit K-1: the periodic work is enqueued again (its schedule reset) only while the module wants it. */
    @Test
    fun periodic_work_rescheduled_only_while_enabled() {
        val periodic = Periodic()
        watch(periodic = periodic) { f ->
            f.coordinator.reschedulePeriodic()
            runCurrent()
            assertEquals(1, periodic.reschedules)

            f.settings.value = f.settings.value.copy(filesEnabled = false)
            runCurrent()
            f.coordinator.reschedulePeriodic()
            runCurrent()
            assertEquals(1, periodic.reschedules)
        }
    }

    @Test
    fun only_one_ongoing_notification() =
        watch { f ->
            val c = f.coordinator
            val vpn = Any()
            val service = Any()
            c.serviceAttached(service)
            runCurrent()
            var serviceRunning = c.serviceWanted.value == true
            assertEquals(1, f.ongoing(serviceRunning))
            c.filterAttached(vpn)
            runCurrent()
            // The filter hosts it (its notification says so) and the service is told to go.
            assertTrue(c.filterHosting.value)
            serviceRunning = c.serviceWanted.value == true
            assertFalse(serviceRunning)
            assertEquals(1, f.ongoing(serviceRunning))
            c.serviceDetached(service)
            runCurrent()
            assertEquals(1, f.serviceStarts) // not asked for again while the filter hosts
            c.filterDetached(vpn)
            runCurrent()
            assertFalse(c.filterHosting.value)
        }

    @Test
    fun foreground_start_refused_is_stopped_and_periodic_covers() {
        val periodic = Periodic()
        watch(periodic = periodic) { f ->
            val c = f.coordinator
            c.serviceRefused(WatchCoordinator.START_REFUSED)
            runCurrent()
            assertEquals(WatchMode.STOPPED, c.mode.value)
            assertEquals(WatchCoordinator.START_REFUSED, c.stoppedReason.value)
            assertEquals(true, periodic.on)
            // Not asked again on its own; the app's open tries again.
            c.filterDetached(Any())
            runCurrent()
            assertEquals(1, f.serviceStarts)
            c.reevaluate()
            runCurrent()
            assertEquals(2, f.serviceStarts)
            assertEquals(WatchMode.PERIODIC, c.mode.value)
            assertNull(c.stoppedReason.value)
        }
        // A start that throws at once (refused from the background) is the same STOPPED.
        watch { f ->
            f.refuseStart = true
            f.coordinator.reevaluate()
            runCurrent()
            assertEquals(WatchMode.STOPPED, f.coordinator.mode.value)
        }
    }

    @Test
    fun stopped_mode_keeps_periodic_enqueued() {
        val context: Application = RuntimeEnvironment.getApplication()
        FileWorkerDouble.reset()
        TestWorkManager.ensure(context, FileWorkerDouble.Factory())
        val work = WorkManager.getInstance(context)
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
        val real =
            object : PeriodicCheck {
                override fun enable() = FileScanScheduler.enablePeriodic(context)

                override fun disable() = FileScanScheduler.disable(context)
            }
        watch(periodic = real) { f ->
            f.coordinator.serviceRefused(WatchCoordinator.START_REFUSED)
            runCurrent()
            assertEquals(WatchMode.STOPPED, f.coordinator.mode.value)
            assertEquals(WorkInfo.State.ENQUEUED, settledState(work))
            val periodic = work.getWorkInfosForUniqueWork(FileScanScheduler.PERIODIC_WORK).get().single()
            assertEquals(TimeUnit.MINUTES.toMillis(15), periodic.periodicityInfo?.repeatIntervalMillis)
        }
        // A periodic check that cannot be enqueued: never STOPPED [S14].
        val failing =
            object : PeriodicCheck {
                override fun enable() = error("WorkManager not initialised")

                override fun disable() = Unit
            }
        watch(periodic = failing) { f ->
            f.coordinator.serviceRefused(WatchCoordinator.START_REFUSED)
            runCurrent()
            // CRY-025 (final review m3): nor PERIODIC, which would claim the check every 15 minutes.
            assertEquals(WatchMode.UNSCHEDULED, f.coordinator.mode.value)
            assertNull(f.coordinator.stoppedReason.value)
        }
        work.cancelAllWork().result.get()
    }

    /** A periodic check whose enqueue fails until [works] (WorkManager not there, its database full). */
    private class FlakyPeriodic : PeriodicCheck {
        var works = false

        override fun enable() = check(works) { "WorkManager not initialised" }

        override fun disable() = Unit
    }

    // CRY-025 (final review m3): «cada 15 minutos» only once the 15-minute check is known to be enqueued.
    @Test
    fun periodic_mode_only_with_the_check_enqueued() {
        val flaky = FlakyPeriodic()
        watch(settings = Settings(filesEnabled = true, realtimeWatch = false), periodic = flaky) { f ->
            val c = f.coordinator
            assertEquals(WatchOwner.PERIODIC_ONLY, c.owner.value)
            assertEquals(WatchMode.UNSCHEDULED, c.mode.value)

            flaky.works = true
            c.reevaluate()
            runCurrent()
            assertEquals(WatchMode.PERIODIC, c.mode.value)
        }
        // A real-time run that ends while the check is not enqueued does not fall back to PERIODIC either.
        watch(periodic = FlakyPeriodic()) { f ->
            val c = f.coordinator
            c.filterAttached(Any())
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
            f.granted = false
            c.reevaluate()
            runCurrent()
            assertEquals(WatchMode.UNSCHEDULED, c.mode.value)
        }
    }

    @Test
    fun periodic_work_enqueued_while_module_on_with_access() {
        val periodic = Periodic()
        watch(periodic = periodic, settings = Settings(filesEnabled = true, realtimeWatch = false)) { f ->
            assertEquals(true, periodic.on) // PERIODIC_ONLY
            f.settings.value = Settings(filesEnabled = true, realtimeWatch = true)
            f.coordinator.filterAttached(Any())
            runCurrent()
            assertEquals(true, periodic.on) // FILTER
            assertEquals(1, periodic.writes) // written on a change only
            f.settings.value = Settings(filesEnabled = false)
            runCurrent()
            assertEquals(false, periodic.on)
            assertEquals(WatchOwner.NONE, f.coordinator.owner.value)
            f.settings.value = Settings(filesEnabled = true)
            runCurrent()
            assertEquals(true, periodic.on)
            f.granted = false
            f.coordinator.reevaluate()
            runCurrent()
            assertEquals(false, periodic.on)
        }
    }

    @Test
    fun unsupported_sdk_never_shows_second_notification() =
        watch(realtimeSupported = false) { f ->
            val c = f.coordinator
            assertEquals(WatchOwner.PERIODIC_ONLY, c.owner.value)
            assertEquals(false, c.serviceWanted.value)
            assertEquals(0, f.serviceStarts)
            c.filterAttached(Any())
            runCurrent()
            assertFalse(c.filterHosting.value)
            assertTrue(f.runs.made.isEmpty())
            assertEquals(WatchMode.PERIODIC, c.mode.value)
        }

    @Test
    fun stuck_filter_hands_watch_to_service() =
        watch { f ->
            val c = f.coordinator
            val vpn = Any()
            c.filterAttached(vpn)
            runCurrent()
            assertEquals(WatchOwner.FILTER, c.owner.value)
            c.filterStopping(vpn)
            runCurrent()
            advanceTimeBy(WatchCoordinator.STUCK_AFTER_MS - 1)
            runCurrent()
            assertEquals(WatchOwner.FILTER, c.owner.value)
            assertEquals(0, f.stuckReports)
            advanceTimeBy(2)
            runCurrent()
            assertEquals(1, f.stuckReports)
            assertEquals(WatchOwner.SERVICE, c.owner.value)
            assertFalse(c.filterHosting.value)
            assertTrue(f.runs.running.isEmpty())
            c.serviceAttached(Any())
            runCurrent()
            assertEquals(WatchMode.REALTIME, c.mode.value)
            assertEquals(1, f.runs.running.size)
            // A stop that ends in time is no stuck filter.
            val next = Any()
            c.filterAttached(next)
            runCurrent()
            c.filterStopping(next)
            runCurrent()
            c.filterDetached(next)
            advanceTimeBy(WatchCoordinator.STUCK_AFTER_MS * 2)
            runCurrent()
            assertEquals(1, f.stuckReports)
        }

    @Test
    fun boot_starts_service_when_owner_is_service() {
        watch { f ->
            assertTrue(f.coordinator.awaitDecision(1))
            assertEquals(WatchOwner.SERVICE, f.coordinator.owner.value)
            assertEquals(1, f.serviceStarts)
        }
        for (settings in listOf(Settings(filesEnabled = false), Settings(filesEnabled = true, realtimeWatch = false))) {
            watch(settings = settings) { f -> assertEquals(0, f.serviceStarts) }
        }
        watch(granted = false) { f -> assertEquals(0, f.serviceStarts) }
    }

    @Test
    fun revoked_access_stops_the_watch() =
        watch { f ->
            f.coordinator.serviceAttached(Any())
            runCurrent()
            assertEquals(1, f.runs.running.size)
            f.granted = false
            f.access.check()
            runCurrent()
            assertTrue(f.runs.running.isEmpty())
            assertEquals(WatchOwner.NONE, f.coordinator.owner.value)
            assertEquals(false, f.coordinator.serviceWanted.value)
        }

    /**
     * Decisions-7 §30.1 (NI-2): a granted access that can no longer be read stops the watchers, and the service stays
     * (Android may refuse to start it again from the background); its notification says the access could not be read,
     * never «Revisando…». A read that finds it granted again brings the watch and the text back.
     */
    @Test
    fun unreadable_access_changes_the_service_notice_and_a_read_brings_the_watch_back() =
        watch { f ->
            val c = f.coordinator
            c.serviceAttached(Any())
            runCurrent()
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)

            f.unreadable = true
            f.access.check()
            runCurrent()
            assertTrue(f.runs.running.isEmpty())
            assertEquals(true, c.serviceWanted.value) // the service is kept
            assertEquals(ServiceNotice.ACCESS_UNKNOWN, c.serviceNotice.value)

            f.unreadable = false
            f.access.check()
            runCurrent()
            assertEquals(1, f.runs.running.size)
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)
            assertEquals(WatchMode.REALTIME, c.mode.value)
        }

    /** §30.1: an access that could not be read from the first read on is said so, never «Revisando…». */
    @Test
    fun access_unreadable_from_the_start_is_said_by_the_service_notice() =
        watch(unreadable = true) { f ->
            f.coordinator.serviceAttached(Any())
            runCurrent()
            assertTrue(f.runs.running.isEmpty())
            assertEquals(ServiceNotice.ACCESS_UNKNOWN, f.coordinator.serviceNotice.value)
        }

    /**
     * §30.1: «Revisando…» only while a watcher of the service runs. Before the service hosts the run, and while its run
     * watches no folder, the notice is the stopped one (with the 15-minute check enqueued, it says so).
     */
    @Test
    fun service_notice_says_watching_only_while_its_run_watches_a_folder() =
        watch { f ->
            val c = f.coordinator
            // The service was asked for and is not there yet: no watcher runs.
            assertEquals(WatchOwner.SERVICE, c.owner.value)
            assertEquals(ServiceNotice.STOPPED_PERIODIC_ON, c.serviceNotice.value)
            c.serviceAttached(Any())
            runCurrent()
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)
            // The run loses every folder (Download removed): nothing is watched.
            val run = f.runs.made.single()
            run.live.value = WatchCoverage(emptyList(), emptyList(), missing = listOf(DOWNLOAD))
            runCurrent()
            assertEquals(ServiceNotice.STOPPED_PERIODIC_ON, c.serviceNotice.value)
            run.live.value = FULL
            runCurrent()
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)
        }

    /**
     * Review m-2 of lane 2: «Revisando los archivos nuevos de Descargas» names `Download`, so it is not shown while the
     * run watches only a messaging folder and `Download` is missing (deleted, or its watch lost until a re-walk).
     */
    @Test
    fun service_notice_is_not_watching_while_download_is_missing() =
        watch { f ->
            val c = f.coordinator
            c.serviceAttached(Any())
            runCurrent()
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)
            val messaging = File("/sdcard/WhatsApp/Media/WhatsApp Documents")
            f.runs.made
                .single()
                .live.value =
                WatchCoverage(listOf(messaging), emptyList(), missing = listOf(DOWNLOAD))
            runCurrent()
            assertEquals(ServiceNotice.STOPPED_PERIODIC_ON, c.serviceNotice.value)
            f.runs.made
                .single()
                .live.value = FULL
            runCurrent()
            assertEquals(ServiceNotice.WATCHING, c.serviceNotice.value)
        }

    /**
     * Lane B review m4 (director §52): the filter's suffix «También revisa los archivos nuevos de Descargas» names
     * `Download`, so it follows the service's own condition: not while the run watches only a messaging folder and
     * `Download` is missing.
     */
    @Test
    fun filter_suffix_is_not_shown_while_download_is_missing() =
        watch { f ->
            val c = f.coordinator
            c.filterAttached(Any())
            runCurrent()
            assertTrue(c.filterHosting.value)
            val messaging = File("/sdcard/WhatsApp/Media/WhatsApp Documents")
            f.runs.made
                .single()
                .live.value =
                WatchCoverage(listOf(messaging), emptyList(), missing = listOf(DOWNLOAD))
            runCurrent()
            assertEquals(WatchOwner.FILTER, c.owner.value)
            assertFalse(c.filterHosting.value)
            f.runs.made
                .single()
                .live.value = FULL
            runCurrent()
            assertTrue(c.filterHosting.value)
        }

    /** m4: a run that starts with `Download` missing never adds the suffix. */
    @Test
    fun filter_suffix_is_not_shown_when_the_run_starts_without_download() =
        watch { f ->
            f.runs.first = WatchCoverage(emptyList(), emptyList(), missing = listOf(DOWNLOAD))
            val c = f.coordinator
            c.filterAttached(Any())
            runCurrent()
            assertEquals(WatchOwner.FILTER, c.owner.value)
            assertFalse(c.filterHosting.value)
        }

    /**
     * Review m-5 of lane 2: the access read as missing, then unreadable. No revocation runs (it was not granted) and
     * [WatchCoordinator] does not decide again on an unknown access, so only the notice published after the access's
     * own emission says ACCESS_UNKNOWN: the access state emits after `unreadable`, whose publish still saw «missing».
     */
    @Test
    fun access_missing_then_unreadable_is_said_by_the_service_notice() =
        watch(granted = false) { f ->
            val c = f.coordinator
            assertEquals(WatchOwner.NONE, c.owner.value)
            f.unreadable = true
            f.access.check()
            runCurrent()
            assertEquals(ServiceNotice.ACCESS_UNKNOWN, c.serviceNotice.value)
        }

    /** §30.1: the filter hosts the watch; the service's own notification never claims it (it is not wanted). */
    @Test
    fun service_notice_is_not_watching_while_the_filter_hosts() =
        watch { f ->
            f.coordinator.filterAttached(Any())
            runCurrent()
            assertEquals(WatchOwner.FILTER, f.coordinator.owner.value)
            assertEquals(ServiceNotice.STOPPED_PERIODIC_ON, f.coordinator.serviceNotice.value)
        }

    /** The state of `files-periodic` once a run its double may have started is over (it ends at once). */
    private fun settledState(work: WorkManager): WorkInfo.State? {
        var state: WorkInfo.State? = null
        repeat(POLLS) {
            state =
                work
                    .getWorkInfosForUniqueWork(FileScanScheduler.PERIODIC_WORK)
                    .get()
                    .singleOrNull()
                    ?.state
            if (state != WorkInfo.State.RUNNING) return state
            // The worker starts on the main thread, which is this one: without this a run seen here never ends.
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(POLL_MS)
        }
        return state
    }

    private companion object {
        const val POLLS = 50
        const val POLL_MS = 100L
        val DOWNLOAD = File("/sdcard/Download")
        val FULL = WatchCoverage(listOf(DOWNLOAD), emptyList())
    }
}
