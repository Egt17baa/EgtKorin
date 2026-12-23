// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.log

import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.FakeFilterControls
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.allow.AllowMessage
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class LogViewModelTest {
    private val controls = FakeFilterControls()
    private val log = RecordingLog()
    private val events =
        MutableStateFlow(
            listOf(
                event(3, "evil.example", FilterCategory.PHISHING, "Browser"),
                event(2, "ads.example", FilterCategory.ADS, null),
                event(1, "cdn.bad.example", FilterCategory.MALWARE, null),
            ),
        )

    private fun event(
        id: Long,
        domain: String,
        category: FilterCategory,
        app: String?,
    ) = BlockEventEntity(id, timeMs = id * 1000, domain = domain, category = category, appUid = null, appLabel = app)

    private var cleared = 0
    private var clearFails = false

    private suspend fun clearLog() {
        check(!clearFails) { "database closed" }
        cleared++
        events.value = emptyList()
    }

    private fun TestScope.viewModel(): LogViewModel {
        val dispatcher = StandardTestDispatcher(testScheduler)
        return LogViewModel(events, controls.allowed, controls::allow, ::clearLog, dispatcher, log)
    }

    @Test
    fun `the newest events are listed with their app or none`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()
            val items = vm.state.value.visible

            assertEquals(listOf("evil.example", "ads.example", "cdn.bad.example"), items.map { it.domain })
            assertEquals("Browser", items.first().appLabel)
            assertEquals(null, items[1].appLabel)
            assertFalse(vm.state.value.loading)
            vm.close()
        }

    @Test
    fun `filter by category`() =
        runTest {
            val vm = viewModel()
            vm.setFilter(FilterCategory.ADS)
            testScheduler.advanceUntilIdle()
            assertEquals(
                listOf("ads.example"),
                vm.state.value.visible
                    .map { it.domain },
            )

            vm.setFilter(null)
            assertEquals(3, vm.state.value.visible.size)
            vm.close()
        }

    /**
     * Allow-categories: «Permitir» on a phishing block grants phishing only, and that row then reads «Permitido». A
     * malware block under an exception of its parent is never «Permitido»: against malware an exception wins only when
     * at least as specific as the listed entry (docs/formats.md), which a parent may not be; nor under an ads one.
     */
    @Test
    fun `log_allow_button_adds_exception - and the row then shows it as allowed, subdomains too`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.allow("evil.example", FilterCategory.PHISHING)
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("allow:evil.example:[PHISHING]"), controls.calls)
            assertEquals(
                setOf(FilterCategory.PHISHING),
                controls.allowed.value
                    .single()
                    .categories,
            )
            assertEquals(AllowMessage.Added("evil.example"), vm.state.value.message)
            assertEquals(
                listOf(true, false, false),
                vm.state.value.visible
                    .map { it.allowed },
            )

            controls.allowed.value = listOf(AllowedDomainEntity("example", 1))
            testScheduler.advanceUntilIdle()
            assertEquals("an ads exception of a parent covers ads", listOf(false, true, false), allowedNow(vm))
            val malware = setOf(FilterCategory.MALWARE)
            controls.allowed.value = listOf(AllowedDomainEntity("bad.example", 1, malware))
            testScheduler.advanceUntilIdle()
            assertEquals("a parent's malware exception is not claimed", listOf(false, false, false), allowedNow(vm))
            controls.allowed.value = listOf(AllowedDomainEntity("cdn.bad.example", 1))
            testScheduler.advanceUntilIdle()
            assertEquals("an ads exception never lets malware through", listOf(false, false, false), allowedNow(vm))
            controls.allowed.value = listOf(AllowedDomainEntity("cdn.bad.example", 1, malware))
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(false, false, true), allowedNow(vm))
            vm.dismissMessage()
            assertEquals(null, vm.state.value.message)
            vm.close()
        }

    private fun allowedNow(vm: LogViewModel) =
        vm.state.value.visible
            .map { it.allowed }

    /** Allow-categories: an ads block grants ads and trackers, as every exception did; a malware block, malware. */
    @Test
    fun `each block grants its own categories`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.allow("ads.example", FilterCategory.ADS)
            vm.allow("cdn.bad.example", FilterCategory.MALWARE)
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("allow:ads.example", "allow:cdn.bad.example:[MALWARE]"), controls.calls)
            assertEquals(listOf(false, true, true), allowedNow(vm))
            vm.close()
        }

    @Test
    fun `a full allow list refuses with a message`() =
        runTest {
            controls.allowed.value =
                (0 until AllowListPolicy.MAX_ENTRIES).map { AllowedDomainEntity("d$it.example", 1) }
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.allow("evil.example", FilterCategory.PHISHING)
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Full, vm.state.value.message)
            assertFalse(controls.calls.any { it.startsWith("allow:") })
            vm.close()
        }

    @Test
    fun `a full answer from the write path is reported as full`() =
        runTest {
            controls.allowFull = true
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.allow("evil.example", FilterCategory.PHISHING)
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Full, vm.state.value.message)
            assertTrue(controls.allowed.value.isEmpty())
            vm.close()
        }

    @Test
    fun `a failing allow is logged and reported, never thrown`() =
        runTest {
            controls.allowThrows = true
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.allow("evil.example", FilterCategory.PHISHING)
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Failed, vm.state.value.message)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    @Test
    fun `a failing event flow is logged and shows the error state`() =
        runTest {
            val vm =
                LogViewModel(
                    flow { throw IllegalStateException("db") },
                    controls.allowed,
                    controls::allow,
                    ::clearLog,
                    StandardTestDispatcher(testScheduler),
                    log,
                )
            testScheduler.advanceUntilIdle()

            assertTrue(vm.state.value.failed)
            assertFalse(vm.state.value.loading)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    @Test
    fun `clear_log - the whole log goes and the screen says so`() =
        runTest {
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.clear()
            testScheduler.advanceUntilIdle()

            assertEquals(1, cleared)
            assertEquals(emptyList<LogItem>(), vm.state.value.items)
            assertEquals(AllowMessage.Cleared, vm.state.value.message)
            vm.close()
        }

    @Test
    fun `a failing clear is logged and reported, never thrown`() =
        runTest {
            clearFails = true
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.clear()
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Failed, vm.state.value.message)
            assertEquals(3, vm.state.value.items.size)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    /**
     * Review m4a: the engine blocks a domain by its worst list (malware, then phishing, then trackers, then ads), so a
     * row is «Permitido» only when the exception also covers every dangerous category the log shows for that domain.
     */
    @Test
    fun a_row_is_allowed_only_when_every_danger_seen_for_its_domain_is_covered() =
        runTest {
            events.value =
                listOf(
                    event(3, "both.example", FilterCategory.MALWARE, null),
                    event(2, "both.example", FilterCategory.PHISHING, null),
                    event(1, "both.example", FilterCategory.ADS, null),
                )
            val vm = viewModel()
            val malware = setOf(FilterCategory.MALWARE)
            controls.allowed.value = listOf(AllowedDomainEntity("both.example", 1, malware))
            testScheduler.advanceUntilIdle()
            assertEquals("still blocked as phishing", listOf(false, false, false), allowedNow(vm))

            controls.allowed.value = listOf(AllowedDomainEntity("both.example", 1, FilterCategory.entries.toSet()))
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(true, true, true), allowedNow(vm))
            vm.close()
        }
}
