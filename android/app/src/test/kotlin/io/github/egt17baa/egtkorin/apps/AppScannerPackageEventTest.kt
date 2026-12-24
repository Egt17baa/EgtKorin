// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerPackageEventTest : AppScannerFixture() {
    // ---- package events ----

    @Test
    fun package_event_triggers_scan() =
        runTest {
            apps.install(appFacts("a"))
            store(row("gone"))
            val s = scanner(this)
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }) { s } }
            runCurrent()
            flow.emit(PackageEvent.Changed("a"))
            flow.emit(PackageEvent.Removed("gone"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertEquals(listOf(listOf("/data/app/a/base.apk")), engine.scans)
            assertNotNull(results.rows["a"])
            assertNull(results.rows["gone"])
        }

    @Test
    fun package_event_is_scanned_while_paused() =
        runTest {
            // A pause stops the first pass's backlog, never the alert for a new install (fix round 1, ruling 4).
            cursor.state.value = ScanCursor(sequence = 3, firstScanPausedMs = now)
            apps.install(appFacts("new"))
            val s = scanner(this)
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }) { s } }
            runCurrent()
            flow.emit(PackageEvent.Changed("new"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertEquals(listOf(listOf("/data/app/new/base.apk")), engine.scans)
            assertNotNull(results.rows["new"])
            assertEquals(now, cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun package_event_failure_is_contained() =
        runTest {
            apps.install(appFacts("b"))
            val s = scanner(this)
            results.failNextGet = true
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }) { s } }
            runCurrent()
            flow.emit(PackageEvent.Changed("a"))
            flow.emit(PackageEvent.Changed("b"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertNotNull(results.rows["b"])
        }
}
