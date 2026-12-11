// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.MemorySettings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScanSettingsViewModelTest {
    private val store = MemorySettings(Settings(appScanEnabled = false))
    private val apps = FakeAppsSources()
    private val calls = mutableListOf<String>()
    private val log = RecordingLog()

    private fun TestScope.viewModel(settings: SettingsRepository = store) =
        AppScanSettingsViewModel(
            settings,
            apps.sources(),
            pause = {
                calls += "pause"
                true
            },
            resume = {
                calls += "resume"
                true
            },
            dispatcher = StandardTestDispatcher(testScheduler),
            log = log,
        )

    @Test
    fun system_apps_setting_persists() =
        runTest {
            val vm = viewModel()
            vm.setScanSystemApps(true)
            testScheduler.advanceUntilIdle()

            assertTrue(store.state.value.scanSystemApps)
            assertTrue(vm.state.value.scanSystemApps)
            vm.close()

            val again = viewModel()
            testScheduler.advanceUntilIdle()
            assertTrue("read back by a new screen", again.state.value.scanSystemApps)
            again.close()
        }

    @Test
    fun toggle_module_writes_setting_only() =
        runTest {
            val vm = viewModel()
            vm.setEnabled(true) { calls += "ask" }
            testScheduler.advanceUntilIdle()

            assertTrue(store.state.value.appScanEnabled)
            assertEquals("the setting, then the permission; never the scheduler", listOf("ask"), calls)
            assertEquals(Settings(appScanEnabled = true), store.state.value)

            vm.setEnabled(false) { calls += "ask" }
            testScheduler.advanceUntilIdle()
            assertFalse(store.state.value.appScanEnabled)
            assertEquals(listOf("ask"), calls)
            vm.close()
        }

    @Test
    fun scan_now_goes_through_resume_only() =
        runTest {
            val vm = viewModel()
            vm.scanNow()
            testScheduler.advanceUntilIdle()
            vm.pause()
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("resume", "pause"), calls)
            vm.close()
        }

    @Test
    fun `a failed write is shown, never thrown`() =
        runTest {
            val broken =
                object : SettingsRepository {
                    override val settings: Flow<Settings> = store.settings

                    override suspend fun update(transform: (Settings) -> Settings) = error("datastore")
                }
            val vm = viewModel(broken)
            vm.setScanSystemApps(true)
            vm.setEnabled(true) { calls += "ask" }
            testScheduler.advanceUntilIdle()

            assertTrue(vm.state.value.settingsFailed)
            assertEquals(ScanAction.SWITCH, vm.state.value.failed)
            assertTrue(calls.isEmpty())
            vm.close()
        }
}
