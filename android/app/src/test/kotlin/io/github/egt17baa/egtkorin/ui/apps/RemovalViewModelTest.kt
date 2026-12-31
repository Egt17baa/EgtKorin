// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.data.AppVerdict
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the assistant says of each step, over a phone of ours ([FakeRemovalPhone]). */
@OptIn(ExperimentalCoroutinesApi::class)
class RemovalViewModelTest {
    private val phone = FakeRemovalPhone()

    private fun TestScope.opened(name: String = WATCHER): RemovalViewModel {
        val vm = RemovalViewModel(phone.sources(), StandardTestDispatcher(testScheduler))
        vm.show(name)
        comeBack(vm)
        return vm
    }

    private fun TestScope.comeBack(vm: RemovalViewModel) {
        vm.refresh()
        advanceUntilIdle()
    }

    private val RemovalViewModel.results get() = state.value.cards.associate { it.step to it.result }

    @Test
    fun every_step_is_done_only_when_it_was_read_as_done() =
        runTest {
            val vm = opened()
            assertEquals(RemovalStep.entries.associateWith { StepResult.STILL_ACTIVE }, vm.results)
            for (step in RemovalStep.entries - RemovalStep.UNINSTALL) {
                vm.opened(step)
                assertEquals("$step: to go is not to do", StepResult.STILL_ACTIVE, vm.results[step])
                comeBack(vm)
                assertEquals("$step not done", StepResult.STILL_ACTIVE, vm.results[step])
                phone.takeAway(step)
                comeBack(vm)
                assertEquals("$step", StepResult.DONE, vm.results[step])
            }
            phone.takeAway(RemovalStep.UNINSTALL)
            comeBack(vm)
            assertEquals(mapOf(RemovalStep.UNINSTALL to StepResult.DONE), vm.results)
            assertTrue(vm.state.value.gone)
        }

    @Test
    fun a_read_that_fails_is_never_done() =
        runTest {
            val vm = opened()
            phone.failing += FakeRemovalPhone.Part.CAPABILITIES
            comeBack(vm)
            val accesses = RemovalStep.entries - RemovalStep.UNINSTALL
            assertEquals(accesses.associateWith { StepResult.UNKNOWN }, vm.results - RemovalStep.UNINSTALL)
            phone.failing += FakeRemovalPhone.Part.entries
            comeBack(vm)
            assertEquals(RemovalStep.entries.associateWith { StepResult.UNKNOWN }, vm.results)
            assertFalse("not known is not gone", vm.state.value.gone)
        }

    /** A failed read in between does not hide that the app is another one: its steps begin again. */
    @Test
    fun another_version_is_seen_after_a_read_that_failed() =
        runTest {
            val vm = opened()
            vm.opened(RemovalStep.ADMIN)
            phone.failing += FakeRemovalPhone.Part.FACTS
            comeBack(vm)
            assertEquals("not read is not another", setOf(RemovalStep.ADMIN), vm.state.value.opened)
            phone.failing.clear()
            phone.facts = phone.facts?.let { it.copy(summary = it.summary.copy(versionCode = 77)) }
            comeBack(vm)
            assertEquals(emptySet<RemovalStep>(), vm.state.value.opened)
        }

    /** The first read may fail too: then every step is one that may be needed, and the warning has its sentence. */
    @Test
    fun an_app_of_which_nothing_is_read_has_every_step() =
        runTest {
            phone.failing += FakeRemovalPhone.Part.entries
            val vm = opened()
            assertEquals(RemovalStep.entries.associateWith { StepResult.UNKNOWN }, vm.results)
            assertEquals(WATCHER, vm.state.value.label)
            assertEquals(listOf(R.string.apps_safety_first_other), vm.state.value.first)
        }

    @Test
    fun an_access_that_the_app_declares_and_was_not_read_is_a_step() =
        runTest {
            phone.capabilities = ActiveCapabilities(null, null, null)
            assertEquals(RemovalStep.entries, opened().results.keys.toList())
            phone.facts =
                liveFacts(WATCHER).copy(declaresKeyboard = null, declaresAutofill = false)
            assertEquals(listOf(RemovalStep.KEYBOARD, RemovalStep.UNINSTALL), opened().results.keys.toList())
            phone.capabilities = NOBODY
            assertEquals(listOf(RemovalStep.UNINSTALL), opened().results.keys.toList())
        }

    @Test
    fun one_step_at_a_time_and_none_stops_the_way() =
        runTest {
            val vm = opened()
            val shown = {
                vm.state.value.shown
                    .map { it.step }
            }
            assertEquals(listOf(RemovalStep.ADMIN), shown())
            phone.takeAway(RemovalStep.ADMIN)
            comeBack(vm)
            assertEquals(listOf(RemovalStep.ADMIN, RemovalStep.ACCESSIBILITY), shown())
            vm.opened(RemovalStep.ACCESSIBILITY)
            comeBack(vm)
            assertEquals(StepResult.STILL_ACTIVE, vm.results[RemovalStep.ACCESSIBILITY])
            assertEquals(RemovalStep.entries.take(3), shown())
            RemovalStep.entries.forEach(vm::opened)
            assertEquals(RemovalStep.entries, shown())
        }

    /** What was read is of when the screen was in front. */
    @Test
    fun a_hidden_screen_keeps_no_result() =
        runTest {
            val vm = opened()
            phone.takeAway(RemovalStep.ADMIN)
            comeBack(vm)
            vm.hide()
            assertFalse(vm.state.value.read)
            assertEquals(setOf<StepResult?>(null), vm.results.values.toSet())
            vm.refresh()
            assertEquals("not read yet", setOf<StepResult?>(null), vm.results.values.toSet())
            phone.capabilities = FakeRemovalPhone.everything()
            advanceUntilIdle()
            assertEquals("it was put back", StepResult.STILL_ACTIVE, vm.results[RemovalStep.ADMIN])
        }

    @Test
    fun a_read_asked_for_before_does_not_answer_later() =
        runTest {
            val vm = opened()
            vm.refresh()
            vm.hide()
            advanceUntilIdle()
            assertFalse(vm.state.value.read)
        }

    /** Hidden in the middle of a read, which does not stop there: what it found is of before too. */
    @Test
    fun a_read_that_ends_with_the_screen_hidden_does_not_answer() =
        runTest {
            val vm = opened()
            phone.meanwhile = vm::hide
            comeBack(vm)
            assertFalse(vm.state.value.read)
            assertEquals(setOf<StepResult?>(null), vm.results.values.toSet())
        }

    @Test
    fun another_app_or_another_visit_begins_again() =
        runTest {
            val vm = opened()
            vm.opened(RemovalStep.ADMIN)
            vm.show(WATCHER)
            assertEquals("the same visit", setOf(RemovalStep.ADMIN), vm.state.value.opened)
            vm.show("com.example.other")
            assertEquals(RemovalState("com.example.other"), vm.state.value)
            vm.forget()
            assertEquals(RemovalState(), vm.state.value)
            vm.refresh()
            advanceUntilIdle()
            assertEquals("of no app, nothing is read", RemovalState(), vm.state.value)
        }

    @Test
    fun an_app_that_changes_begins_again() =
        runTest {
            val vm = opened()
            RemovalStep.entries.forEach(vm::opened)
            phone.takeAway(RemovalStep.ADMIN)
            val facts = checkNotNull(phone.facts)
            phone.facts = facts.copy(summary = facts.summary.copy(lastUpdateTime = 99))
            comeBack(vm)
            assertEquals("the step it needed before is of another", null, vm.results[RemovalStep.ADMIN])
            assertEquals(emptySet<RemovalStep>(), vm.state.value.opened)
            assertFalse(vm.state.value.stays)
        }

    /** Android tells of the uninstall a moment after its question goes. */
    @Test
    fun the_uninstall_is_given_time_before_saying_that_the_app_stays() =
        runTest {
            val vm = opened()
            vm.opened(RemovalStep.UNINSTALL)
            vm.refresh()
            runCurrent()
            assertNull("nothing is said yet", vm.results[RemovalStep.UNINSTALL])
            assertFalse(vm.state.value.stays)
            advanceTimeBy(3_000)
            phone.takeAway(RemovalStep.UNINSTALL)
            advanceUntilIdle()
            assertEquals(StepResult.DONE, vm.results[RemovalStep.UNINSTALL])
            assertFalse(vm.state.value.stays)
        }

    @Test
    fun an_app_that_is_still_there_after_the_uninstall_stays() =
        runTest {
            val vm = opened()
            assertFalse("not asked yet", vm.state.value.stays)
            vm.opened(RemovalStep.UNINSTALL)
            vm.refresh()
            advanceUntilIdle()
            assertTrue(vm.state.value.stays)
            assertEquals(StepResult.STILL_ACTIVE, vm.results[RemovalStep.UNINSTALL])
        }

    @Test
    fun the_names_to_look_for_are_those_of_the_settings() =
        runTest {
            phone.entries = RemovalEntries(mapOf(RemovalStep.ADMIN to listOf("System service")))
            val vm = opened()
            val names =
                vm.state.value.cards
                    .associate { it.step to it.names }
            assertEquals(listOf("System service"), names[RemovalStep.ADMIN])
            assertEquals("no name of its own", listOf("Example watcher"), names[RemovalStep.ACCESSIBILITY])
        }

    @Test
    fun the_first_sentence_is_the_one_of_the_details() =
        runTest {
            phone.row = scanRow(WATCHER, AppVerdict.KNOWN_MALWARE)
            assertEquals(listOf(R.string.apps_safety_first_malware), opened().state.value.first)
            phone.row = scanRow(WATCHER)
            phone.facts = phone.facts?.copy(monitoring = MonitoringMark.CHILD)
            assertEquals(listOf(R.string.apps_safety_first_parental), opened().state.value.first)
            phone.row = null
            assertEquals(listOf(R.string.apps_safety_first_other), opened().state.value.first)
        }

    @Test
    fun an_app_that_manages_the_phone_is_known() =
        runTest {
            phone.manages = true
            assertTrue(opened().state.value.manages)
            phone.failing += FakeRemovalPhone.Part.MANAGES
            assertFalse("not known", opened().state.value.manages)
        }
}
