// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerSkipTest : AppScannerFixture() {
    // ---- skipping and rescanning ----

    @Test
    fun skips_unchanged_app() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(1, engine.scans.size)

            assertEquals(0, s.scanPackages(listOf("a")))
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(1, results.upserts.size)
        }

    @Test
    fun failed_app_is_retried() =
        runTest {
            apps.install(appFacts("a"))
            engine.openError = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "not loaded")
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("a").failure)

            engine.openError = null
            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
        }

    @Test
    fun lasting_failure_waits_a_day_unless_forced() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "too_large"
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(ScanFailure.FILE_TOO_LARGE, results.rows.getValue("a").failure)

            assertEquals(0, s.scanPackages(listOf("a")))
            now += DAY_MS - 1
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)

            assertEquals(1, s.scanPackages(listOf("a"), force = true))
            assertEquals(2, engine.scans.size)
            now += DAY_MS
            assertEquals(1, s.scanAll())
            assertEquals(3, engine.scans.size)
        }

    @Test
    fun changed_version_is_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", version = 2, updated = 20))

            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(2, engine.scans.size)
            assertEquals(2L, results.rows.getValue("a").versionCode)
            assertEquals(20L, results.rows.getValue("a").lastUpdateTime)
        }

    @Test
    fun moved_paths_are_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", paths = listOf("/data/app/other/base.apk")))

            assertEquals(1, s.scanAll())
            assertEquals(2, engine.scans.size)
        }

    @Test
    fun fullanalysis_change_is_rescanned() =
        runTest {
            store(hashOnlyRow("sys"))
            apps.install(appFacts("sys", system = true))
            settings.state.value = Settings(appScanEnabled = true, scanSystemApps = true)

            assertEquals(1, scanner(this).scanPackages(listOf("sys")))

            assertEquals(listOf(listOf("/data/app/sys/base.apk") to true), engine.scans)
            assertTrue(results.rows.getValue("sys").fullAnalysis)
        }

    @Test
    fun corrupt_files_cell_is_rescanned() =
        runTest {
            // ScanConverters decodes an unreadable JSON cell as an empty list.
            store(row("a", files = emptyList()))
            apps.install(appFacts("a"))

            assertEquals(1, scanner(this).scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(
                1,
                results.rows
                    .getValue("a")
                    .files.size,
            )
        }
}
