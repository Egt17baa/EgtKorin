// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * R-111 (director decisions-7 §33.3): wherever one run of the watch replaces another, the old run's observers are
 * stopped **before** the new run's are created (`WatchCoordinator.host`: `stopRun()` before `newRun()` and its
 * `start()`); in the other order the platform's shared descriptor would leave every folder deaf at once. Each place:
 * the real-time switch, the filter taking the watch over and handing it back, and a revoked access coming back.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RunReplacementTest {
    /** What happened, in order: `new#n` (a run made), `start#n`, `stop#n`. */
    private val order = mutableListOf<String>()

    private inner class Run(
        val n: Int,
    ) : WatchRun {
        override val changes: Flow<WatchCoverage> get() = MutableStateFlow(FULL)

        override fun start(): WatchCoverage = FULL.also { order += "start#$n" }

        override fun stop() {
            order += "stop#$n"
        }
    }

    private fun TestScope.coordinator(
        settings: MutableStateFlow<Settings>,
        granted: () -> Boolean,
    ): Pair<WatchCoordinator, CoroutineScope> {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        var runs = 0
        val c =
            WatchCoordinator(
                scope = scope,
                settings = settings,
                access = StorageAccessMonitor(StorageAccess { granted() }, log = { _, _ -> }),
                realtimeSupported = true,
                newRun = { Run(++runs).also { order += "new#${it.n}" } },
                startService = {},
                periodic =
                    object : PeriodicCheck {
                        override fun enable() = Unit

                        override fun disable() = Unit
                    },
                recover = {},
            )
        c.start()
        runCurrent()
        return c to scope
    }

    /** Every run made after the first was made only once every run before it had stopped. */
    private fun assertOldStoppedBeforeNew() {
        val made = order.filter { it.startsWith("new#") }.map { it.removePrefix("new#").toInt() }
        assertTrue("more than one run: $order", made.size >= 2)
        for (n in made.drop(1)) {
            val createdAt = order.indexOf("new#$n")
            for (old in 1 until n) {
                val stoppedAt = order.indexOf("stop#$old")
                assertTrue("run $old stopped before run $n was made: $order", stoppedAt in 0 until createdAt)
            }
        }
    }

    @Test
    fun the_filter_taking_the_watch_over_and_handing_it_back() =
        runTest {
            val (c, scope) = coordinator(MutableStateFlow(Settings(filesEnabled = true, realtimeWatch = true))) { true }
            val service = Any()
            val vpn = Any()
            c.serviceAttached(service)
            runCurrent()
            c.filterAttached(vpn)
            runCurrent()
            c.filterDetached(vpn)
            runCurrent()
            assertEquals(listOf("new#1", "start#1", "stop#1", "new#2", "start#2", "stop#2", "new#3", "start#3"), order)
            assertOldStoppedBeforeNew()
            scope.cancel()
        }

    @Test
    fun the_real_time_switch() =
        runTest {
            val settings = MutableStateFlow(Settings(filesEnabled = true, realtimeWatch = true))
            val (c, scope) = coordinator(settings) { true }
            c.filterAttached(Any())
            runCurrent()
            settings.value = Settings(filesEnabled = true, realtimeWatch = false)
            runCurrent()
            settings.value = Settings(filesEnabled = true, realtimeWatch = true)
            runCurrent()
            assertOldStoppedBeforeNew()
            scope.cancel()
        }

    @Test
    fun a_revoked_access_coming_back() =
        runTest {
            var granted = true
            val settings = MutableStateFlow(Settings(filesEnabled = true, realtimeWatch = true))
            val (c, scope) = coordinator(settings) { granted }
            c.filterAttached(Any())
            runCurrent()
            granted = false
            c.reevaluate()
            runCurrent()
            granted = true
            c.reevaluate()
            runCurrent()
            assertOldStoppedBeforeNew()
            scope.cancel()
        }

    private companion object {
        val FULL = WatchCoverage(listOf(File("/storage/emulated/0/Download")), emptyList())
    }
}
