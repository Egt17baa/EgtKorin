// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.lifecycle.Lifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckHeading
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckReportParser.LISTS_OLD
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.check.heading
import io.github.egt17baa.egtkorin.check.headingOf
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A result that stays on the screen ages with the lists that made it (Invariant 1): «Sin coincidencias» of lists that
 * were current is no longer one when they are old, even if nobody checks anything again.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckAgeingTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var now = (LISTS_AT + 6 * DAY) * 1000
    private var installed: ActiveLists? = null
    private val copied = mutableListOf<String>()

    private val clean = link(cleanStatus = "cleaned", cleanUrl = CLEAN_URL, removed = listOf("utm_source"))
    private val noMatch = outcome(CheckLevel.NO_MATCH, links = listOf(clean))
    private val nothing = outcome(CheckLevel.NOTHING_FOUND, links = emptyList())
    private val caution = level(CheckLevel.CAUTION, "shortener", Severity.CAUTION)
    private val danger = level(CheckLevel.DANGER, "list_phishing", Severity.DANGER)

    private fun level(
        level: CheckLevel,
        code: String,
        severity: Severity,
    ) = outcome(level, signals = listOf(CheckSignal(code, severity, "ejemplo.test")))

    /** A model with [outcome] on the screen, from lists of [LISTS_AT] and by the clock of the test. */
    private fun shown(
        outcome: CheckOutcome,
        dispatcher: CoroutineDispatcher = Dispatchers.Unconfined,
        lists: ActiveLists? = ActiveLists(LISTS_AT, emptyMap()),
    ): CheckViewModel =
        CheckViewModel(
            checkTextCall = { CheckResult.Done(outcome, lists) },
            checkQrCall = { CheckResult.Done(outcome, lists) },
            readQr = { error("no image") },
            installed = { installed },
            copy = { copied += it },
            dispatcher = dispatcher,
            io = dispatcher,
            clock = { now },
        ).also { it.checkText("x") }

    private fun result(vm: CheckViewModel) = (vm.state.value.shown as CheckView.Result).outcome

    /** [seconds] after the date of the lists. */
    private fun at(seconds: Long) {
        now = (LISTS_AT + seconds) * 1000
    }

    private fun TestScope.dispatcher() = UnconfinedTestDispatcher(testScheduler)

    private fun assertAged(
        expected: CheckHeading,
        outcome: CheckOutcome,
    ) {
        assertEquals(expected, outcome.heading())
        assertFalse(outcome.complete)
        assertEquals(1, outcome.issues.count { it == LISTS_OLD })
        for (link in outcome.links) assertEquals(expected, outcome.headingOf(link))
    }

    private val rows =
        listOf(
            noMatch to CheckHeading.UNCHECKED,
            nothing to CheckHeading.UNCHECKED,
            caution to CheckHeading.CAUTION_INCOMPLETE,
            danger to CheckHeading.DANGER,
        )

    @Test
    fun a_result_ages_when_the_screen_comes_back() {
        for ((before, after) in rows) {
            at(6 * DAY)
            val vm = shown(before)
            vm.visible(true)
            assertEquals(before, result(vm))
            vm.visible(false)
            vm.leave()
            at(7 * DAY + 1)
            assertEquals("hidden: nobody looks at the clock", before, result(vm))
            vm.visible(true)
            assertAged(after, result(vm))
            vm.visible(false)
        }
    }

    @Test
    fun a_result_ages_by_the_minute_while_the_screen_is_visible() =
        runTest {
            for ((before, after) in rows) {
                at(6 * DAY)
                val vm = shown(before, dispatcher())
                vm.visible(true)
                at(7 * DAY + 1)
                testScheduler.advanceTimeBy(MINUTE_MS - 1)
                assertEquals(before, result(vm))
                testScheduler.advanceTimeBy(2)
                assertAged(after, result(vm))
                testScheduler.advanceTimeBy(3 * MINUTE_MS)
                assertAged(after, result(vm))
                vm.visible(false)
            }
        }

    @Test
    fun hidden_the_clock_is_not_read() =
        runTest {
            val vm = shown(noMatch, dispatcher())
            vm.visible(true)
            vm.visible(false)
            at(8 * DAY)
            testScheduler.advanceTimeBy(5 * MINUTE_MS)
            assertEquals(noMatch, result(vm))
        }

    @Test
    fun exactly_7_days_and_exactly_48_hours_change_nothing() {
        for (seconds in listOf(7 * DAY, -2 * DAY)) {
            for ((before, _) in rows) {
                val vm = shown(before)
                at(seconds)
                vm.visible(true)
                assertEquals("$seconds", before, result(vm))
                vm.visible(false)
            }
        }
    }

    /** It only goes up: a clock that is right again takes no doubt away. */
    @Test
    fun a_doubt_of_the_clock_stays_when_the_clock_goes_forward_again() {
        for ((before, after) in rows) {
            at(DAY)
            val vm = shown(before)
            at(-2 * DAY - 1)
            vm.visible(true)
            assertAged(after, result(vm))
            vm.visible(false)
            at(DAY)
            vm.visible(true)
            assertAged(after, result(vm))
            vm.visible(false)
        }
    }

    @Test
    fun a_result_without_the_date_of_its_lists_is_a_doubt() {
        val vm = shown(noMatch, lists = null)
        vm.visible(true)
        assertAged(CheckHeading.UNCHECKED, result(vm))
        vm.visible(false)
    }

    /** The date is that of the lists of the check: newer ones installed since neither save it nor age it. */
    @Test
    fun the_lists_installed_since_change_nothing() {
        val vm = shown(noMatch)
        installed = ActiveLists(LISTS_AT + 7 * DAY, emptyMap())
        at(7 * DAY)
        vm.visible(true)
        assertEquals(noMatch, result(vm))
        vm.visible(false)
        at(7 * DAY + 1)
        vm.visible(true)
        assertAged(CheckHeading.UNCHECKED, result(vm))
        vm.visible(false)
    }

    /** «Copiar enlace limpio» looks at the clock itself: it does not wait for the minute. */
    @Test
    fun copy_clean_of_a_result_that_is_old_now_copies_nothing() {
        val vm = shown(noMatch)
        at(7 * DAY)
        vm.copyClean(clean)
        assertEquals(listOf(CLEAN_URL), copied)

        val late = shown(noMatch)
        at(7 * DAY + 1)
        late.copyClean(clean)
        assertEquals(1, copied.size)
        assertFalse(late.state.value.copied)
        assertAged(CheckHeading.UNCHECKED, result(late))
    }

    @Test
    fun what_is_not_a_result_does_not_age() {
        val vm = shown(noMatch)
        vm.onCameraPermission(granted = false, askAgainAllowed = true)
        val before = vm.state.value
        at(8 * DAY)
        vm.visible(true)
        vm.visible(false)
        assertEquals(before, vm.state.value)
    }

    // --- the route of the three screens: the app's own, «Compartir» and «Comprobar con EgtKorin» -----------------

    private fun onScreen(id: Int): Boolean {
        val text = rule.activity.getString(id)
        return rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }

    private fun assertOldOnScreen() {
        rule.waitForIdle()
        assertFalse(onScreen(R.string.check_level_no_match))
        assertTrue(onScreen(R.string.check_level_unchecked))
        assertTrue(onScreen(R.string.check_lists_old))
        assertFalse(onScreen(R.string.check_copy_clean_link))
    }

    @Composable
    private fun Route(
        vm: CheckViewModel,
        own: Boolean,
    ) = if (own) LeavableCheckRoute(vm, ZxingLiveQrScan(), {}) else CheckEntryRoute(vm, ZxingLiveQrScan(), {})

    /** The screen of the app left for another one and opened again: its model kept the result. */
    @Test
    fun the_screen_opened_again_shows_the_age() {
        var open by mutableStateOf(true)
        val vm = shown(noMatch)
        rule.setContent { AuroraTheme { if (open) Route(vm, own = true) } }
        rule.waitForIdle()
        assertTrue(onScreen(R.string.check_level_no_match))
        open = false
        rule.waitForIdle()
        at(7 * DAY + 1)
        open = true
        assertOldOnScreen()
    }

    @Test
    fun the_screen_of_the_app_that_comes_back_to_the_front_shows_the_age() = backToTheFront(own = true)

    @Test
    fun the_screen_of_the_entries_that_comes_back_to_the_front_shows_the_age() = backToTheFront(own = false)

    private fun backToTheFront(own: Boolean) {
        val vm = shown(noMatch)
        rule.setContent { AuroraTheme { Route(vm, own) } }
        rule.waitForIdle()
        assertTrue(onScreen(R.string.check_level_no_match))
        rule.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        at(7 * DAY + 1)
        rule.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        assertOldOnScreen()
    }

    private companion object {
        const val DAY = 24L * 60 * 60

        /** 2026-12-01T00:00:00Z. */
        const val LISTS_AT = 1_796_083_200L
        const val CLEAN_URL = "https://ejemplo.test/a"
        const val MINUTE_MS = 60_000L
    }
}
