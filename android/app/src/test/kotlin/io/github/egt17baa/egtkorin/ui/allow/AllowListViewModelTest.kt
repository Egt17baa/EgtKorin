// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.filter.AllowEntry
import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.filter.EngineConfig
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.FakeFilterControls
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

@OptIn(ExperimentalCoroutinesApi::class)
class AllowListViewModelTest {
    private val controls = FakeFilterControls()
    private val log = RecordingLog()
    private val removed = mutableListOf<String>()

    private fun TestScope.viewModel(remove: suspend (String) -> Unit = { removeFake(it) }) =
        AllowListViewModel(controls.allowed, controls::allow, remove, StandardTestDispatcher(testScheduler), log)

    private fun removeFake(domain: String) {
        removed += domain
        controls.allowed.value = controls.allowed.value.filter { it.domain != domain }
    }

    @Test
    fun `adds a normalized domain`() =
        runTest {
            val vm = viewModel()
            vm.add("  Example.COM. ")
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("example.com"), vm.state.value.domains)
            assertEquals(AllowMessage.Added("example.com"), vm.state.value.message)
            vm.close()
        }

    @Test
    fun `an invalid domain is refused before the database`() =
        runTest {
            val vm = viewModel()
            vm.add("not a domain")
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Invalid, vm.state.value.message)
            assertTrue(controls.calls.isEmpty())
            vm.close()
        }

    @Test
    fun `allowlist_remove - the domain leaves the list`() =
        runTest {
            controls.allowed.value = listOf(AllowedDomainEntity("a.example", 1), AllowedDomainEntity("b.example", 2))
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.remove("a.example")
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("a.example"), removed)
            assertEquals(listOf("b.example"), vm.state.value.domains)
            assertEquals(AllowMessage.Removed("a.example"), vm.state.value.message)
            vm.close()
        }

    @Test
    fun `a failing remove is logged and reported`() =
        runTest {
            controls.allowed.value = listOf(AllowedDomainEntity("a.example", 1))
            val vm = viewModel(remove = { throw IllegalStateException("db") })
            testScheduler.advanceUntilIdle()

            vm.remove("a.example")
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Failed, vm.state.value.message)
            assertTrue(log.entries.isNotEmpty())
            vm.close()
        }

    @Test
    fun `the cap counts entries and bytes and keeps room for never-block`() {
        val few = listOf("a.example", "b.example")
        assertTrue(AllowListPolicy.canAdd(few, "c.example"))
        assertTrue(AllowListPolicy.canAdd(few, "a.example")) // already there: nothing grows

        val many = (0 until AllowListPolicy.MAX_ENTRIES).map { "d$it.example" }
        assertFalse(AllowListPolicy.canAdd(many, "new.example"))

        val long = "a".repeat(60) + "." + "b".repeat(60) + "." + "c".repeat(60) + ".example"
        val heavy = (0 until 5_000).map { "$it$long" }
        assertTrue(heavy.size < AllowListPolicy.MAX_ENTRIES)
        assertFalse(AllowListPolicy.canAdd(heavy, "new.example"))
        assertTrue(AllowListPolicy.MAX_ENTRIES < EngineConfig.MAX_ALLOW)
        assertTrue(AllowListPolicy.MAX_BYTES < EngineConfig.MAX_ALLOW_BYTES)
    }

    @Test
    fun `the never-block list fits in the room the cap keeps for it`() {
        val names = EngineConfig.parseNeverBlock(repoFile("data/never-block.txt").readText())

        assertTrue(names.size <= EngineConfig.MAX_ALLOW - AllowListPolicy.MAX_ENTRIES)
        // As the engine receives them: one object with all four categories each, and a comma.
        val bytes = names.sumOf { AllowEntry.neverBlock(it).json().length + 1 }
        assertTrue(bytes <= EngineConfig.MAX_ALLOW_BYTES - AllowListPolicy.MAX_BYTES)
        // Nothing of the shipped file is left out by the hard reserve (andc N4).
        assertEquals(names.distinct(), EngineConfig.reserved(names))
    }

    @Test
    fun `a full list refuses new domains with a message`() =
        runTest {
            controls.allowed.value =
                (0 until AllowListPolicy.MAX_ENTRIES).map { AllowedDomainEntity("d$it.example", 1) }
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.add("new.example")
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Full, vm.state.value.message)
            vm.close()
        }

    @Test
    fun `a full answer from the write path is reported as full`() =
        runTest {
            controls.allowFull = true // the screen's own count says it fits; the database decides
            val vm = viewModel()
            testScheduler.advanceUntilIdle()

            vm.add("new.example")
            testScheduler.advanceUntilIdle()

            assertEquals(AllowMessage.Full, vm.state.value.message)
            assertTrue(controls.allowed.value.isEmpty())
            vm.close()
        }

    /**
     * Engine review I5: an exception covers ads and trackers only. One whose domain (or a subdomain of it) the log
     * shows blocked as phishing or malware is marked as not applying; a log that changes is followed.
     */
    @Test
    fun `an exception under a phishing or malware block is marked as not applying`() =
        runTest {
            controls.allowed.value =
                listOf("example.com", "other.example", "ample.com").map { AllowedDomainEntity(it, 1) }
            val blocked = MutableStateFlow(mapOf("login.example.com" to setOf(FilterCategory.PHISHING)))
            val vm =
                AllowListViewModel(
                    controls.allowed,
                    controls::allow,
                    { removeFake(it) },
                    StandardTestDispatcher(testScheduler),
                    log,
                    dangerBlocked = blocked,
                )
            testScheduler.advanceUntilIdle()

            assertEquals(setOf("example.com"), vm.state.value.notApplying)
            blocked.value = mapOf("other.example" to setOf(FilterCategory.MALWARE))
            testScheduler.advanceUntilIdle()
            assertEquals(setOf("other.example"), vm.state.value.notApplying)
            vm.close()
        }

    /**
     * Allow-categories: an exception granted for malware applies to a malware block under it (it is not marked as not
     * applying), but not to a phishing one; the categories of an exception with phishing or malware are shown.
     */
    @Test
    fun `an exception granted for a dangerous category is judged by its own categories`() =
        runTest {
            val granted = setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE)
            controls.allowed.value =
                listOf(AllowedDomainEntity("example.com", 1, granted), AllowedDomainEntity("plain.example", 1))
            val blocked = MutableStateFlow(mapOf("login.example.com" to setOf(FilterCategory.MALWARE)))
            val vm =
                AllowListViewModel(
                    controls.allowed,
                    controls::allow,
                    { removeFake(it) },
                    StandardTestDispatcher(testScheduler),
                    log,
                    dangerBlocked = blocked,
                )
            testScheduler.advanceUntilIdle()

            assertEquals(emptySet<String>(), vm.state.value.notApplying)
            assertEquals(mapOf("example.com" to granted), vm.state.value.covers)
            blocked.value = mapOf("login.example.com" to setOf(FilterCategory.MALWARE, FilterCategory.PHISHING))
            testScheduler.advanceUntilIdle()
            assertEquals(setOf("example.com"), vm.state.value.notApplying)
            vm.close()
        }

    /**
     * While the block log cannot be read, nobody knows whether an exception for a dangerous category applies: the
     * state says so, and a log that is read says it no longer.
     */
    @Test
    fun `an unreadable block log is said and a readable one is not`() =
        runTest {
            val granted = setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE)
            controls.allowed.value = listOf(AllowedDomainEntity("example.com", 1, granted))

            fun vm(blocked: Flow<Map<String, Set<FilterCategory>>>) =
                AllowListViewModel(
                    controls.allowed,
                    controls::allow,
                    { removeFake(it) },
                    StandardTestDispatcher(testScheduler),
                    log,
                    dangerBlocked = blocked,
                )
            val unreadable = vm(flow { throw IllegalStateException("db") })
            val readable = vm(flowOf(emptyMap()))
            testScheduler.advanceUntilIdle()

            assertEquals(listOf("example.com"), unreadable.state.value.domains)
            assertTrue(unreadable.state.value.logUnreadable)
            assertFalse(readable.state.value.logUnreadable)
            unreadable.close()
            readable.close()
        }

    /** The log's dangerous blocks by domain, each with its categories. */
    @Test
    fun `danger domains keep each block's category`() =
        runTest {
            val events =
                listOf(
                    BlockEventEntity(1, 1, "a.example", FilterCategory.MALWARE, null, null),
                    BlockEventEntity(2, 2, "a.example", FilterCategory.PHISHING, null, null),
                    BlockEventEntity(3, 3, "ads.example", FilterCategory.ADS, null, null),
                )
            val map = AllowListViewModel.dangerDomains(flowOf(events)).first()
            assertEquals(mapOf("a.example" to setOf(FilterCategory.MALWARE, FilterCategory.PHISHING)), map)
        }
}

/** [path] from the repository root, found by walking up from the working directory (Gradle and IDEs differ). */
private fun repoFile(path: String): File =
    generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
        .map { File(it, path) }
        .firstOrNull { it.isFile }
        ?: error("$path not found above ${System.getProperty("user.dir")}")
