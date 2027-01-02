// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.UpdateFailure
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.DAY_MS
import io.github.egt17baa.egtkorin.ui.ListsAgeState
import io.github.egt17baa.egtkorin.ui.MemorySettings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeLists(
    var installed: Long?,
) : ListsStatus {
    override val lastResult = MutableStateFlow<Pair<Long, UpdateResult>?>(null)
    override val installs = MutableStateFlow(0L)
    var updates = 0
    var updateThrows = false

    override fun installedListsAtUnix(): Long? = installed

    override val request = MutableStateFlow(UpdateRequest.NONE)

    override suspend fun updateNow() {
        check(!updateThrows) { "WorkManager not initialised" }
        updates++
    }

    override fun forgetWaiting() {
        request.value = UpdateRequest.NONE
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class SettingsViewModelTest {
    private val now = 1_800_000_000_000L
    private val settings = MemorySettings()
    private val lists = FakeLists((now - DAY_MS) / 1000)
    private val operatorFallback: StateFlow<Boolean> = MutableStateFlow(false)
    private val log = RecordingLog()

    private fun TestScope.viewModel() =
        SettingsViewModel(settings, lists, operatorFallback, { now }, StandardTestDispatcher(testScheduler), log)

    @Test
    fun `settings_upstream_choice_persists - written to the repository and shown back`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertEquals(Upstream.QUAD9, vm.state.value.upstream)

            vm.setUpstream(Upstream.CLOUDFLARE)
            testScheduler.advanceUntilIdle()

            assertEquals(Upstream.CLOUDFLARE, settings.state.value.upstream)
            assertEquals(Upstream.CLOUDFLARE, vm.state.value.upstream)
            vm.close()
        }

    @Test
    fun `wifi only setting persists`() =
        runTest {
            val vm = viewModel()
            vm.setUpdateOnlyUnmetered(false)
            testScheduler.advanceUntilIdle()

            assertFalse(settings.state.value.updateOnlyUnmetered)
            assertFalse(vm.state.value.updateOnlyUnmetered)
            vm.close()
        }

    @Test
    fun `settings_update_now_asks_for_one - once per tap, and says what becomes of it`() =
        runTest {
            val vm = viewModel()
            vm.updateNow()
            testScheduler.advanceUntilIdle()

            assertEquals(1, lists.updates)
            for (now in listOf(UpdateRequest.RUNNING, UpdateRequest.WAITING)) {
                lists.request.value = now
                testScheduler.advanceUntilIdle()
                assertEquals(now, vm.state.value.updateRequest)
            }
            vm.clearRequest()
            testScheduler.advanceUntilIdle()
            assertEquals(UpdateRequest.NONE, vm.state.value.updateRequest)
            vm.close()
        }

    @Test
    fun `a failing enqueue is logged and reported`() =
        runTest {
            lists.updateThrows = true
            val vm = viewModel()
            vm.updateNow()
            testScheduler.advanceUntilIdle()

            assertEquals(UpdateRequest.NONE, vm.state.value.updateRequest)
            assertTrue(vm.state.value.failed)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    @Test
    fun `lists_older_than_7_days_shows_warning - and the last result is shown`() =
        runTest {
            lists.installed = (now - 8 * DAY_MS) / 1000
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.listsStale)

            lists.installed = now / 1000
            lists.lastResult.value = now to UpdateResult.Updated(now / 1000)
            testScheduler.advanceUntilIdle()

            assertFalse(vm.state.value.listsStale)
            assertEquals(now to UpdateResult.Updated(now / 1000), vm.state.value.lastUpdate)
            vm.close()
        }

    @Test
    fun `a lists switch without an update re-reads the date`() =
        runTest {
            lists.installed = (now - 8 * DAY_MS) / 1000
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.listsStale)

            lists.installed = now / 1000 // bundled lists installed, or a rollback: no new update result
            lists.installs.value += 1
            testScheduler.advanceUntilIdle()

            assertFalse(vm.state.value.listsStale)
            assertEquals(now / 1000, vm.state.value.listsInstalledAtUnix)
            vm.close()
        }

    @Test
    fun `operator stand-in is shown`() =
        runTest {
            val flag = MutableStateFlow(false)
            val vm = SettingsViewModel(settings, lists, flag, { now }, StandardTestDispatcher(testScheduler), log)
            settings.state.value = Settings(upstream = Upstream.OPERATOR)
            flag.value = true
            testScheduler.advanceUntilIdle()

            assertTrue(vm.state.value.operatorFallback)
            vm.close()
        }

    @Test
    fun `every update result has its own text`() {
        val failures = UpdateFailure.entries.map { updateFailureText(it) }
        assertEquals(UpdateFailure.entries.size, failures.toSet().size)
        val all =
            failures +
                updateResultText(UpdateResult.UpToDate, ListsAgeState.CURRENT) +
                updateResultText(UpdateResult.Updated(1), ListsAgeState.CURRENT) +
                updateResultText(UpdateResult.UpToDate, ListsAgeState.OLD) +
                updateResultText(UpdateResult.UpToDate, ListsAgeState.UNKNOWN) +
                updateResultText(UpdateResult.UpToDate, ListsAgeState.CLOCK)
        assertEquals(all.size, all.toSet().size)
        // A-I1: «ya estaban al día» only for lists known to be current.
        assertEquals(R.string.update_up_to_date, updateResultText(UpdateResult.UpToDate, ListsAgeState.CURRENT))
        val skew = UpdateFailure.CLOCK_SKEW
        assertEquals(updateFailureText(skew), updateResultText(UpdateResult.Failed(skew), ListsAgeState.OLD))
    }
}
