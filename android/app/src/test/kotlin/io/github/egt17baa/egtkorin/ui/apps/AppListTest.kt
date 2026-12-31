// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** Decisions C5 and D13: the order, the two sections and the label (plain JVM). */
@OptIn(ExperimentalCoroutinesApi::class)
class AppListTest {
    private fun row(
        name: String,
        verdict: AppVerdict,
        status: ScanStatus = ScanStatus.COMPLETE,
        system: Boolean = false,
        label: String = name,
    ) = AppRow(name, label, verdict, status, 0, trusted = false, system = system, watchState = WatchState.KNOWN)

    @Test
    fun rows_sorted_by_gravity_with_system_last() {
        val rows =
            listOf(
                row("b.low", AppVerdict.LOW),
                row("a.rated", AppVerdict.NOT_RATED),
                row("c.medium", AppVerdict.MEDIUM),
                row("d.unscanned", AppVerdict.UNSCANNED),
                row("e.high", AppVerdict.HIGH),
                row("f.known", AppVerdict.KNOWN_MALWARE),
                row("a.low", AppVerdict.LOW),
                row("s.system", AppVerdict.NOT_RATED, system = true),
                row("r.system", AppVerdict.LOW, system = true),
            )

        assertEquals(
            listOf("f.known", "e.high", "d.unscanned", "c.medium", "a.low", "b.low", "r.system", "a.rated", "s.system"),
            sortRows(rows).map { it.packageName },
        )
        val sections = appSections(rows)
        assertEquals(
            listOf("f.known", "e.high", "d.unscanned", "c.medium", "a.low", "b.low", "a.rated"),
            sections.main.map { it.packageName },
        )
        assertEquals("«Apps del sistema», last", listOf("r.system", "s.system"), sections.system.map { it.packageName })
    }

    @Test
    fun system_app_with_known_malware_or_high_is_in_the_main_section() {
        val rows =
            listOf(
                row("u.low", AppVerdict.LOW),
                row("s.known", AppVerdict.KNOWN_MALWARE, system = true),
                row("s.high", AppVerdict.HIGH, system = true),
                row("s.medium", AppVerdict.MEDIUM, system = true),
                row("s.failed", AppVerdict.HIGH, ScanStatus.FAILED, system = true),
            )

        val sections = appSections(rows)

        assertEquals(listOf("s.known", "s.high", "u.low"), sections.main.map { it.packageName })
        val system = sections.system.map { it.packageName }
        assertEquals("a failed row is not shown as high", listOf("s.failed", "s.medium"), system)
    }

    @Test
    fun failed_row_sorts_as_unscanned_whatever_its_verdict() {
        val rows =
            listOf(
                row("a.failed.low", AppVerdict.LOW, ScanStatus.FAILED),
                row("b.medium", AppVerdict.MEDIUM),
                row("c.high", AppVerdict.HIGH),
                row("d.failed.known", AppVerdict.KNOWN_MALWARE, ScanStatus.FAILED),
                row("e.unscanned", AppVerdict.UNSCANNED),
            )

        assertEquals(
            listOf("c.high", "a.failed.low", "d.failed.known", "e.unscanned", "b.medium"),
            sortRows(rows).map { it.packageName },
        )
    }

    /** Review andc M6: «Riesgo sin determinar» sorts with the unscanned rows, above MEDIUM and LOW, never among LOW. */
    @Test
    fun undetermined_low_sorts_with_the_unscanned() {
        val unknown = listOf("?ACCESSIBILITY_ACTIVE")
        val partial = scanRow("c.x", status = ScanStatus.PARTIAL, label = "c", reasons = unknown)
        val rows =
            listOf(
                row("a.low", AppVerdict.LOW),
                row("b.medium", AppVerdict.MEDIUM),
                appRow(partial, null),
                row("d.unscanned", AppVerdict.UNSCANNED),
                row("e.high", AppVerdict.HIGH),
            )

        assertEquals(
            listOf("e.high", "c.x", "d.unscanned", "b.medium", "a.low"),
            sortRows(rows).map { it.packageName },
        )
    }

    @Test
    fun label_is_one_clean_line() {
        val entity = scanRow("com.example.x", label = "Evil‮\nApp\tName that goes on and on and on for ever")

        val row = appRow(entity, trust = null)

        assertFalse(row.label.contains('\n'))
        assertFalse(row.label.contains('‮'))
        assertTrue(row.label.codePointCount(0, row.label.length) <= 40)
        assertTrue(row.label.startsWith("EvilApp Name") || row.label.startsWith("Evil App Name"))
        val blank = appRow(scanRow("com.example.y", label = " "), null)
        assertEquals("a blank label is the package", "com.example.y", blank.label)
    }

    @Test
    fun `app_row_marks_trust_and_counts_trackers`() {
        val entity = scanRow("com.example.t", verdict = AppVerdict.HIGH, trackers = listOf("admob", "sentry"))

        assertTrue(appRow(entity, trustOf("com.example.t")).trusted)
        assertFalse("another signer", appRow(entity, trustOf("com.example.t", digest = "bb22")).trusted)
        assertEquals(2, appRow(entity, null).trackers)
        val known = scanRow("com.example.k", verdict = AppVerdict.KNOWN_MALWARE)
        assertFalse("trust is ignored on a known match", appRow(known, trustOf("com.example.k")).trusted)
    }

    @Test
    fun `list_view_model_follows_rows_trust_and_the_setting`() =
        runTest {
            val apps = FakeAppsSources(Settings(appScanEnabled = false))
            apps.rows.value =
                listOf(scanRow("com.example.a", verdict = AppVerdict.HIGH), scanRow("com.example.s", system = true))
            val dispatcher = StandardTestDispatcher(testScheduler)
            val vm = AppListViewModel(apps.settings, apps.rows, apps.trust, dispatcher, RecordingLog())
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertTrue(state.loaded)
            assertFalse("module off: the stale line", state.enabled)
            assertEquals(listOf("com.example.a"), state.main.map { it.packageName })
            assertEquals(listOf("com.example.s"), state.system.map { it.packageName })

            apps.trust.value = listOf(trustOf("com.example.a"))
            apps.settings.value = Settings(appScanEnabled = true)
            testScheduler.advanceUntilIdle()
            assertTrue(
                vm.state.value.main
                    .single()
                    .trusted,
            )
            assertTrue(vm.state.value.enabled)
            vm.close()
        }

    @Test
    fun `list_view_model_contains_a_failed_read`() =
        runTest {
            val apps = FakeAppsSources()
            val log = RecordingLog()
            var reads = 0
            val rows =
                flow {
                    reads++
                    if (reads == 1) throw IOException("database")
                    emit(listOf(scanRow("com.example.a")))
                }
            val vm = AppListViewModel(apps.settings, rows, apps.trust, StandardTestDispatcher(testScheduler), log)
            testScheduler.runCurrent()

            assertTrue(vm.state.value.unreadable)
            assertEquals(1, log.entries.size)

            testScheduler.advanceUntilIdle()
            assertFalse("the next good read clears it", vm.state.value.unreadable)
            assertEquals(
                listOf("com.example.a"),
                vm.state.value.main
                    .map { it.packageName },
            )
            vm.close()
        }

    /** General audit A-I3: a LOW resting on an unread fact is titled «Riesgo sin determinar», never «Riesgo bajo». */
    @Test
    fun undetermined_low_is_not_titled_low() {
        val marked = scanRow("com.example.u", status = ScanStatus.PARTIAL, reasons = listOf("?ACCESSIBILITY_ACTIVE"))
        val row = appRow(marked, null)

        assertTrue(row.undetermined)
        assertEquals(R.string.apps_risk_undetermined, verdictTitle(row))
        assertFalse(appRow(marked.copy(verdict = AppVerdict.MEDIUM), null).undetermined)
        assertEquals(R.string.apps_risk_low, verdictTitle(appRow(scanRow("com.example.l"), null)))
    }

    @Test
    fun hashed_status_shown_as_incomplete() {
        val incompleteOnes = ScanStatus.entries.filter { incomplete(it) }
        assertEquals(
            "HASHED is never a complete analysis",
            setOf(ScanStatus.PARTIAL, ScanStatus.HASHED),
            incompleteOnes.toSet(),
        )
    }

    /**
     * An undetermined app (stored NOT_RATED after a full analysis, with its unknown marks) is titled
     * «Riesgo sin determinar», sorts with the unscanned rows, and is not the hash-only line of a system app.
     */
    @Test
    fun undetermined_not_rated_is_titled_undetermined_and_sorts_with_the_unscanned() {
        val stored =
            scanRow("c.u", AppVerdict.NOT_RATED, ScanStatus.PARTIAL, label = "c", reasons = listOf("?UNKNOWN_SOURCE"))
                .copy(fullAnalysis = true)
        val undetermined = appRow(stored, null)

        assertTrue(undetermined.undetermined)
        assertEquals(R.string.apps_risk_undetermined, verdictTitle(undetermined))
        val system = appRow(scanRow("s.x", AppVerdict.NOT_RATED, system = true), null)
        assertFalse(system.undetermined)
        assertEquals(R.string.apps_verdict_not_rated, verdictTitle(system))
        val rows =
            listOf(
                row("b.medium", AppVerdict.MEDIUM),
                undetermined,
                row("d.unscanned", AppVerdict.UNSCANNED),
                row("e.high", AppVerdict.HIGH),
            )
        assertEquals(listOf("e.high", "c.u", "d.unscanned", "b.medium"), sortRows(rows).map { it.packageName })
    }

    @Test
    fun order_is_both_lists_malware_listed_hidden_high_capable_medium_declared() {
        val levels =
            listOf(
                row("i.low", AppVerdict.LOW),
                row("h.declared", AppVerdict.LOW).copy(level = WatchLevel.DECLARED),
                row("g.medium", AppVerdict.MEDIUM),
                row("f.capable", AppVerdict.LOW).copy(level = WatchLevel.CAPABLE),
                row("e2.unscanned", AppVerdict.UNSCANNED),
                row("e.high", AppVerdict.HIGH),
                row("d.hidden", AppVerdict.HIGH).copy(level = WatchLevel.HIDDEN_ACCESS),
                row("c.listed", AppVerdict.LOW).copy(level = WatchLevel.LISTED),
                row("b.malware", AppVerdict.KNOWN_MALWARE),
                row("zz.both", AppVerdict.KNOWN_MALWARE).copy(level = WatchLevel.LISTED),
            )
        assertEquals(levels.map { it.packageName }.reversed(), sortRows(levels).map { it.packageName })
        // The higher of its level and its risk places an app.
        val declaredMedium = row("z.declared.medium", AppVerdict.MEDIUM).copy(level = WatchLevel.DECLARED)
        val capableHigh = row("z.capable.high", AppVerdict.HIGH).copy(level = WatchLevel.CAPABLE)
        val order = sortRows(levels + declaredMedium + capableHigh).map { it.packageName }
        assertEquals(order.indexOf("g.medium") + 1, order.indexOf("z.declared.medium"))
        assertEquals(order.indexOf("e.high") + 1, order.indexOf("z.capable.high"))
    }

    @Test
    fun system_app_with_level_3_goes_up_to_the_main_part() {
        val rows =
            (WatchLevel.entries + null).map { row("s.$it", AppVerdict.NOT_RATED, system = true).copy(level = it) }
        val sections = appSections(rows)
        assertEquals(listOf("s.LISTED", "s.HIDDEN_ACCESS"), sections.main.map { it.packageName })
        assertEquals(listOf("s.CAPABLE", "s.DECLARED", "s.null"), sections.system.map { it.packageName })
    }

    @Test
    fun a_row_keeps_what_is_known_of_its_level() {
        val stored = declaredRow().copy(watchState = WatchState.UNKNOWN)
        assertEquals(
            Triple(WatchLevel.DECLARED, WatchState.UNKNOWN, stored.monitoringMark),
            appRow(stored, null).run { Triple(level, watchState, mark) },
        )
        assertEquals(WatchLevel.LISTED, appRow(stored.listed(), null).level)
        assertEquals(
            "nothing is known until it is said",
            WatchState.PENDING,
            AppRow("a", "a", AppVerdict.LOW, ScanStatus.COMPLETE, 0, false, false).watchState,
        )
        // Trusted before it was in the list: the match is said, never the trust beside it.
        assertFalse(appRow(listedRow(), trustOf(WATCHED)).trusted)
        assertTrue(appRow(hiddenRow(), trustOf(WATCHED)).trusted)
    }
}
