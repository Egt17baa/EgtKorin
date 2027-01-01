// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** [warnsBefore]: every button × every verdict and state. A new step, verdict or status needs its row here. */
class SafetyWarningTest {
    private val pkg = "com.example.app"

    /** Whether the button may open its screen at once for an app with nothing to warn of. */
    private val stepMayPass =
        mapOf(
            NoticeableStep.ADMIN_SETTINGS to false,
            NoticeableStep.ACCESSIBILITY_SETTINGS to false,
            NoticeableStep.UNINSTALL to true,
            NoticeableStep.APP_SETTINGS to true,
            NoticeableStep.NOTIFICATION_SETTINGS to false,
            NoticeableStep.KEYBOARD_SETTINGS to false,
            NoticeableStep.AUTOFILL_SETTINGS to false,
        )
    private val verdictMayPass =
        mapOf(
            AppVerdict.KNOWN_MALWARE to false,
            AppVerdict.HIGH to false,
            AppVerdict.MEDIUM to false,
            AppVerdict.LOW to true,
            AppVerdict.NOT_RATED to false,
            AppVerdict.UNSCANNED to false,
        )
    private val statusMayPass =
        mapOf(
            ScanStatus.COMPLETE to true,
            ScanStatus.PARTIAL to false,
            ScanStatus.FAILED to false,
            ScanStatus.HASHED to false,
        )

    @Suppress("LongParameterList") // Named defaults: each test sets only what it is about.
    private fun state(
        verdict: AppVerdict = AppVerdict.LOW,
        status: ScanStatus = ScanStatus.COMPLETE,
        facts: AppFacts = liveFacts(pkg),
        whole: ListWhole = ListWhole.WHOLE,
        list: StalkerwareList = StalkerwareList(unpublished = true),
        change: (AppScanResultEntity) -> AppScanResultEntity = { it },
    ): AppDetailState {
        val read =
            AppDetailState(
                packageName = pkg,
                loaded = true,
                row = change(scanRow(pkg, verdict, status)),
                enabled = true,
                capabilities = ActiveCapabilities(emptySet(), emptySet(), emptySet()),
                facts = facts,
                nowMs = LIST_AT * 1000,
                hashListAt = LIST_AT,
                hashListRead = true,
                hashListWhole = whole,
                stalkerwareList = list,
            )
        return read.copy(knownLow = knownLow(read))
    }

    @Test
    fun every_step_verdict_and_status_has_its_row() {
        assertEquals(NoticeableStep.entries.toSet(), stepMayPass.keys)
        assertEquals(AppVerdict.entries.toSet(), verdictMayPass.keys)
        assertEquals(ScanStatus.entries.toSet(), statusMayPass.keys)
    }

    @Test
    fun only_a_complete_low_risk_skips_the_warning_and_never_on_the_accesses() {
        for ((step, stepPasses) in stepMayPass) {
            for ((verdict, verdictPasses) in verdictMayPass) {
                for ((status, statusPasses) in statusMayPass) {
                    val passes = stepPasses && verdictPasses && statusPasses
                    assertEquals("$step/$verdict/$status", !passes, warnsBefore(step, state(verdict, status)))
                }
            }
        }
    }

    /** A state that nobody has worked out yet warns, whatever else it holds. */
    @Test
    fun a_state_not_worked_out_warns_before_every_step() {
        for (state in listOf(AppDetailState(), state().copy(knownLow = false))) {
            for (step in NoticeableStep.entries) assertTrue("$step", warnsBefore(step, state))
        }
    }

    private val removals = listOf(NoticeableStep.UNINSTALL, NoticeableStep.APP_SETTINGS)

    private fun assertWarns(
        what: String,
        warns: Boolean,
        state: AppDetailState,
    ) {
        for (step in removals) assertEquals("$what/$step", warns, warnsBefore(step, state))
    }

    @Test
    fun any_level_or_a_level_not_known_warns_before_uninstalling() {
        assertWarns("known and none", false, state())
        for (level in WatchLevel.entries) {
            for (watched in WatchState.entries) {
                assertWarns("$level/$watched", true, state { it.copy(watchLevel = level, watchState = watched) })
            }
        }
        for (watched in listOf(WatchState.PENDING, WatchState.UNKNOWN)) {
            assertWarns("$watched", true, state { it.copy(watchState = watched) })
        }
    }

    @Test
    fun incomplete_hashes_always_warns() {
        assertWarns("whole", false, state())
        for (whole in listOf(ListWhole.INCOMPLETE, ListWhole.NOT_KNOWN)) {
            assertWarns("$whole", true, state(whole = whole))
        }
    }

    /** Only the app that is known not to be in the list of now; with none, only if there never was one. */
    @Test
    fun a_list_that_the_app_is_not_known_to_be_out_of_warns() {
        val installed = StalkerwareList(LIST_AT, whole = ListWhole.WHOLE)

        fun compared(
            match: StalkerwareMatch?,
            at: Long?,
            list: StalkerwareList = installed,
        ) = state(list = list) { it.copy(stalkerwareMatch = match, stalkerwareListAtUnix = at) }
        assertWarns("not in it", false, compared(StalkerwareMatch.NONE, LIST_AT))
        assertWarns("not compared", true, compared(null, null))
        assertWarns("compared with another", true, compared(StalkerwareMatch.NONE, LIST_AT - 1))
        val old = LIST_AT - 8 * 24 * 3600
        assertWarns("an old list", true, compared(StalkerwareMatch.NONE, old, installed.copy(listAt = old)))
        for (whole in listOf(ListWhole.INCOMPLETE, ListWhole.NOT_KNOWN)) {
            val list = installed.copy(whole = whole)
            assertWarns("$whole", true, compared(StalkerwareMatch.NONE, LIST_AT, list))
        }
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            for (list in listOf(installed, StalkerwareList(), StalkerwareList(unpublished = true))) {
                for (at in listOf(LIST_AT, null)) assertWarns("$match $at $list", true, compared(match, at, list))
            }
        }
        assertWarns("none, and why is not known", true, compared(null, null, StalkerwareList()))
        assertWarns("nor for one of before", true, compared(StalkerwareMatch.NONE, LIST_AT, StalkerwareList()))
        assertWarns("none ever published", false, compared(null, null, StalkerwareList(unpublished = true)))
    }

    /** The row says what the facts of now say, so only the level itself is left to warn. */
    @Test
    fun a_level_that_the_facts_of_now_repeat_warns_too() {
        val child = liveFacts(pkg).copy(monitoring = MonitoringMark.CHILD)
        val declared =
            state(facts = child) {
                it.copy(watchLevel = WatchLevel.DECLARED, monitoringMark = MonitoringMark.CHILD)
            }
        assertWarns("declared", true, declared)
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            assertWarns("$match", true, state { it.copy(stalkerwareMatch = match) })
        }
        assertWarns("no match", false, state { it.copy(stalkerwareMatch = StalkerwareMatch.NONE) })
    }

    /** What the app declares now is not what its row says: the row is of before. */
    @Test
    fun a_level_that_the_row_does_not_have_yet_warns() {
        assertWarns("declared now", true, state(facts = liveFacts(pkg).copy(monitoring = MonitoringMark.OTHER)))
        assertWarns("not read now", true, state(facts = liveFacts(pkg).copy(monitoring = null)))
    }

    @Test
    fun trust_does_not_skip_the_warning() {
        val trusted = state(AppVerdict.HIGH).copy(trustRow = trustOf(pkg))
        assertTrue(trusted.trusted)
        for (step in NoticeableStep.entries) assertTrue("$step", warnsBefore(step, trusted))
    }

    @Test
    fun a_match_goes_before_the_parental_sentence() {
        val child = scanRow(pkg).copy(monitoringMark = MonitoringMark.CHILD)
        val malware = child.copy(verdict = AppVerdict.KNOWN_MALWARE)
        assertEquals(listOf(R.string.apps_safety_first_parental), firstSentences(child, null))
        assertEquals(listOf(R.string.apps_safety_first_malware), firstSentences(malware, null))
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            val listed = listOf(R.string.apps_safety_first_listed)
            assertEquals(listed, firstSentences(child.copy(stalkerwareMatch = match), null))
            val both = listed + R.string.apps_safety_first_malware
            assertEquals(both, firstSentences(malware.copy(stalkerwareMatch = match), null))
        }
    }
}
