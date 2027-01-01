// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException

private const val DAY = 24L * 60 * 60 * 1000

/** Every call the runner makes, in order, shared by the doubles. */
private typealias Calls = MutableList<String>

private class QueueDouble(
    private val calls: Calls,
    private val cursor: CursorDouble,
    private val clock: () -> Long,
) : AppScanQueue {
    /** Off: every call returns 0 and records nothing, like the real queue with the module off. */
    var moduleOn = true

    /** Runs inside [reconcile], before it records: a write by someone else during the pass. */
    var duringReconcile: () -> Unit = {}
    var failure: Exception? = null
    val scanned = mutableListOf<Pair<List<String>, Boolean>>()
    val rescored = mutableListOf<Set<String>?>()

    override suspend fun scanPackages(
        names: Collection<String>,
        force: Boolean,
    ): Int {
        calls += "scan"
        failure?.let { throw it }
        scanned += names.toList() to force
        return if (moduleOn) names.size else 0
    }

    override suspend fun reconcile(): Int {
        calls += "reconcile"
        failure?.let { throw it }
        if (!moduleOn) return 0
        duringReconcile()
        // What AppScanner.recordReconcile does; not through update(), so the cursor double sees only the runner's.
        cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = clock())
        return 1
    }

    override suspend fun rescore(names: Collection<String>?): Int {
        calls += "rescore"
        failure?.let { throw it }
        rescored += names?.toSet()
        return 0
    }
}

private class CursorDouble(
    private val calls: Calls,
) : ScanCursorStore {
    val state = MutableStateFlow(ScanCursor())
    var readFailure: Exception? = null
    var writeFailure: Exception? = null

    /** Before and after of each [update]: only the runner calls it. */
    val writes = mutableListOf<Pair<ScanCursor, ScanCursor>>()

    override val cursor: Flow<ScanCursor>
        get() = readFailure?.let { e -> flow { throw e } } ?: state

    override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
        calls += "write"
        writeFailure?.let { throw it }
        val before = state.value
        state.value = transform(before)
        writes += before to state.value
    }
}

private class AppsDouble(
    private val calls: Calls,
) : InstalledApps {
    var boot: Int? = 5
    var changed: (Int) -> ChangedPackages? = { null }
    var caps = ActiveCapabilities(emptySet(), emptySet(), emptySet())

    /** Only the paused window on another boot lists the apps. */
    var installed: (() -> List<AppSummary>)? = null

    override fun summaries(): List<AppSummary> {
        calls += "summaries"
        return checkNotNull(installed) { "the runner does not list the apps here" }()
    }

    override fun capabilities(): ActiveCapabilities = caps

    override fun facts(
        packageName: String,
        caps: ActiveCapabilities,
        knownMark: (AppSummary) -> MonitoringMark?,
    ): AppFacts? = error("the runner never reads facts")

    override fun pairValues(packageName: String): List<String>? = error("the runner never reads signers")

    override fun isKnown(packageName: String): Boolean? = error("the runner never asks for one app")

    override fun changedSince(sequence: Int): ChangedPackages? {
        calls += "changedSince($sequence)"
        return changed(sequence)
    }

    override fun bootCount(): Int? = boot
}

class ScanModeRunnerTest {
    private val calls = mutableListOf<String>()
    private var now = 100 * DAY
    private val cursor = CursorDouble(calls)
    private val queue = QueueDouble(calls, cursor) { now }
    private val apps = AppsDouble(calls)
    private val runner = ScanModeRunner(queue, cursor, apps) { now }

    /** A cursor of this boot (5) at [sequence], reconciled an hour ago, initial scan done. */
    private fun anchored(sequence: Int = 7) {
        cursor.state.value =
            ScanCursor(sequence = sequence, bootCount = 5, initialScanDoneMs = 1, lastFullReconcileMs = now - DAY / 24)
    }

    // ---- CHANGES ----

    @Test
    fun changes_mode_scans_changed_packages_and_stores_sequence() =
        runTest {
            anchored()
            apps.changed = { ChangedPackages(9, listOf("a", "b")) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf(listOf("a", "b") to false), queue.scanned)
            assertEquals(9, cursor.state.value.sequence)
            assertEquals(5, cursor.state.value.bootCount)
            assertFalse("reconcile" in calls)
        }

    @Test
    fun null_changes_same_boot_does_not_reconcile() =
        runTest {
            anchored()

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(7)"), calls)
            assertEquals(7, cursor.state.value.sequence)
        }

    @Test
    fun reboot_triggers_full_reconcile() =
        runTest {
            anchored()
            apps.boot = 6
            apps.changed = { ChangedPackages(3, listOf("x")) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            assertEquals(3 to 6, cursor.state.value.sequence to cursor.state.value.bootCount)
            assertTrue("a reconcile scans every app; no separate scan", queue.scanned.isEmpty())
        }

    @Test
    fun unreadable_boot_count_triggers_full_reconcile() =
        runTest {
            anchored()
            apps.boot = null

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            // Stored as unknown: the next run reconciles again (other concern 2).
            assertEquals(0 to null, cursor.state.value.sequence to cursor.state.value.bootCount)
        }

    @Test
    fun missing_sequence_triggers_full_reconcile() =
        runTest {
            cursor.state.value = ScanCursor(bootCount = 5, initialScanDoneMs = 1, lastFullReconcileMs = now)

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            assertEquals(0 to 5, cursor.state.value.sequence to cursor.state.value.bootCount)
        }

    @Test
    fun failed_changes_read_triggers_full_reconcile() =
        runTest {
            anchored()
            apps.changed = { throw SecurityException("no access") }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(7)", "reconcile"), calls)
            assertEquals("the sequence of this boot stays", 7, cursor.state.value.sequence)
        }

    @Test
    fun reconcile_anchor_is_read_before_the_reconcile() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 7, bootCount = 4, initialScanDoneMs = 1)
            val late = ChangedPackages(99, listOf("late"))
            apps.changed = { if ("reconcile" in calls) late else ChangedPackages(3, emptyList()) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            assertEquals("a change during the reconcile is seen by the next run", 3, cursor.state.value.sequence)
        }

    @Test
    fun failed_anchor_read_leaves_no_sequence() =
        runTest {
            cursor.state.value =
                ScanCursor(sequence = 7, bootCount = 4, initialScanDoneMs = 1, lastFullReconcileMs = now)
            apps.changed = { throw IllegalStateException("package manager died") }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertNull(cursor.state.value.sequence)
            assertEquals(5, cursor.state.value.bootCount)
        }

    @Test
    fun sequence_is_stored_only_after_the_scan_returned() =
        runTest {
            anchored()
            apps.changed = { ChangedPackages(9, listOf("a")) }

            runner.run(ScanMode.CHANGES)
            assertEquals(listOf("changedSince(7)", "scan", "write"), calls)

            calls.clear()
            queue.failure = IOException("disk full")
            apps.changed = { ChangedPackages(11, listOf("b")) }
            assertFalse(runner.run(ScanMode.CHANGES))
            assertEquals(9, cursor.state.value.sequence)
        }

    @Test
    fun daily_reconcile_when_older_than_24h() =
        runTest {
            anchored()
            cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = now - DAY + 1)
            runner.run(ScanMode.CHANGES)
            assertFalse("reconcile" in calls)

            calls.clear()
            cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = now - DAY)
            runner.run(ScanMode.CHANGES)
            assertEquals(listOf("changedSince(7)", "reconcile"), calls)
            assertEquals(now, cursor.state.value.lastFullReconcileMs)

            calls.clear()
            cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = null)
            runner.run(ScanMode.CHANGES)
            assertEquals(listOf("changedSince(7)", "reconcile"), calls)
        }

    @Test
    fun daily_reconcile_also_when_the_clock_went_back() =
        runTest {
            anchored()
            cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = now + 1)

            runner.run(ScanMode.CHANGES)

            assertEquals(listOf("changedSince(7)", "reconcile"), calls)
        }

    @Test
    fun changes_and_daily_reconcile_in_one_run_reconcile_once() =
        runTest {
            anchored()
            cursor.state.value = cursor.state.value.copy(lastFullReconcileMs = now - 2 * DAY)
            apps.changed = { ChangedPackages(9, listOf("a")) }

            runner.run(ScanMode.CHANGES)

            assertEquals(listOf("changedSince(7)", "scan", "write", "reconcile"), calls)
            assertEquals(9, cursor.state.value.sequence)
        }

    @Test
    fun cursor_read_failure_is_contained_and_reconciles() =
        runTest {
            anchored()
            cursor.readFailure = IOException("unreadable cursor")

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
        }

    @Test
    fun cursor_write_failure_is_contained() =
        runTest {
            anchored()
            cursor.writeFailure = IOException("disk full")
            apps.changed = { ChangedPackages(9, listOf("a")) }

            assertTrue(runner.run(ScanMode.CHANGES))
            assertEquals(7, cursor.state.value.sequence)

            apps.boot = 6
            assertTrue(runner.run(ScanMode.RECONCILE))
            cursor.state.value = cursor.state.value.copy(initialScanDoneMs = null)
            now += 1 // the FULL run's reconcile is seen, and its write fails
            assertTrue(runner.run(ScanMode.FULL))
            assertNull(cursor.state.value.initialScanDoneMs)
        }

    @Test
    fun runner_never_writes_last_full_reconcile() =
        runTest {
            anchored()
            apps.changed = { ChangedPackages(9, listOf("a")) }
            runner.run(ScanMode.CHANGES)
            apps.boot = 6
            runner.run(ScanMode.CHANGES)
            runner.run(ScanMode.RECONCILE)
            cursor.state.value = ScanCursor()
            runner.run(ScanMode.FULL)

            assertTrue(cursor.writes.size >= 3)
            cursor.writes.forEach { (before, after) ->
                assertEquals(before.lastFullReconcileMs, after.lastFullReconcileMs)
            }
        }

    @Test
    fun changes_run_rescores_packages_with_an_active_capability() =
        runTest {
            anchored()
            apps.caps = ActiveCapabilities(setOf("a11y"), setOf("admin", "a11y"), setOf("listener"))

            runner.run(ScanMode.CHANGES)

            assertEquals(listOf(setOf("a11y", "admin", "listener")), queue.rescored)
        }

    /** Another keyboard, autofill service or SMS app is no change of any package: only this tells of it. */
    @Test
    fun changes_run_rescores_the_chosen_keyboard_autofill_and_sms_app() =
        runTest {
            anchored()
            val nobody = ActiveCapabilities(emptySet(), emptySet(), emptySet())
            for (caps in listOf(
                nobody.copy(keyboard = Choice.named("chosen")),
                nobody.copy(autofill = Choice.named("chosen")),
                nobody.copy(smsApp = Choice.named("chosen")),
            )) {
                apps.caps = caps
                runner.run(ScanMode.CHANGES)
                assertEquals(listOf(setOf("chosen")), queue.rescored)
                queue.rescored.clear()
            }
        }

    @Test
    fun empty_capabilities_rescore_nothing() =
        runTest {
            anchored()

            runner.run(ScanMode.CHANGES)

            assertTrue(queue.rescored.isEmpty())
        }

    @Test
    fun run_that_reconciled_does_not_rescore_again() =
        runTest {
            anchored()
            apps.boot = 6
            apps.caps = ActiveCapabilities(setOf("a11y"), emptySet(), emptySet())

            runner.run(ScanMode.CHANGES)

            assertTrue("reconcile" in calls)
            assertTrue(queue.rescored.isEmpty())
        }

    @Test
    fun unknown_capability_set_is_left_out_of_the_rescore() =
        runTest {
            anchored()
            apps.caps = ActiveCapabilities(null, setOf("admin"), null)

            runner.run(ScanMode.CHANGES)

            assertEquals(listOf(setOf("admin")), queue.rescored)
        }

    // ---- CHANGES and RECONCILE before the first scan (Task 11 fix round 1) ----

    private fun app(
        name: String,
        updated: Long,
    ) = AppSummary(name, 1L, updated, listOf("/data/app/$name/base.apk"), system = false)

    /** The first scan not done yet, the cursor readable: "the window". */
    private fun firstScanPending(
        sequence: Int? = null,
        bootCount: Int? = null,
    ) {
        cursor.state.value = ScanCursor(sequence = sequence, bootCount = bootCount)
    }

    @Test
    fun changes_before_first_scan_never_reconciles() =
        runTest {
            firstScanPending()
            apps.changed = { ChangedPackages(4, listOf("x")) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(0)", "write"), calls)
            assertEquals(4 to 5, cursor.state.value.sequence to cursor.state.value.bootCount)
            assertTrue("what is not scanned yet belongs to the first pass", queue.scanned.isEmpty())
            assertNull(cursor.state.value.lastFullReconcileMs)
            assertEquals("one update", 1, cursor.writes.size)
        }

    @Test
    fun changes_before_first_scan_scans_changed_packages() =
        runTest {
            firstScanPending(sequence = 7, bootCount = 5)
            apps.changed = { ChangedPackages(9, listOf("a", "b")) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(7)", "scan", "write"), calls)
            assertEquals(listOf(listOf("a", "b") to false), queue.scanned)
            assertEquals(9, cursor.state.value.sequence)

            calls.clear()
            apps.changed = { null }
            assertTrue(runner.run(ScanMode.CHANGES))
            assertEquals("null: nothing changed", listOf("changedSince(9)"), calls)
        }

    /**
     * Paused by the person, a new app is still looked at: on this boot Android names it, and after a restart it is one
     * installed or updated since the pause. Never the apps that were there: those wait for «Reanudar».
     */
    @Test
    fun a_new_app_is_scanned_after_a_restart_while_the_first_scan_is_paused() =
        runTest {
            for (mode in listOf(ScanMode.CHANGES, ScanMode.RECONCILE)) {
                calls.clear()
                queue.scanned.clear()
                val paused = now - DAY
                cursor.state.value = ScanCursor(sequence = 7, bootCount = 4, firstScanPausedMs = paused)
                apps.changed = { ChangedPackages(3, listOf("named by Android at every start")) }
                apps.installed = { listOf(app("old", paused - 1), app("new", paused), app("later", now)) }

                assertTrue(runner.run(mode))

                assertEquals(listOf(listOf("new", "later") to false), queue.scanned)
                val order = listOf("changedSince(0)", "summaries", "scan", "write")
                assertEquals("the anchor read first and kept last", order, calls)
                assertEquals(ScanCursor(sequence = 3, bootCount = 5, firstScanPausedMs = paused), cursor.state.value)
            }
        }

    /**
     * An app that came during the first pass, before «Pausar», is not in that pass's list: after a restart it is
     * looked at too, whichever of its runs it came in. The apps that were there before the pass wait for «Reanudar».
     */
    @Test
    fun an_app_installed_during_the_first_pass_is_scanned_after_a_restart_in_the_pause() =
        runTest {
            val started = now
            queue.failure = CancellationException("cut")
            repeat(2) {
                try {
                    runner.run(ScanMode.FULL)
                    fail("cancellation must propagate")
                } catch (_: CancellationException) {
                    // expected
                }
                now += DAY
            }
            queue.failure = null
            cursor.state.value = cursor.state.value.copy(firstScanPausedMs = now)
            apps.boot = 6
            apps.changed = { ChangedPackages(3, emptyList()) }
            apps.installed = { listOf(app("old", started - 1), app("during", started), app("paused", now)) }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf(listOf("during", "paused") to false), queue.scanned)
        }

    @Test
    fun a_new_app_that_could_not_be_scanned_in_the_pause_is_tried_again() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 7, bootCount = 4, firstScanPausedMs = now - DAY)
            apps.changed = { ChangedPackages(3, emptyList()) }
            apps.installed = { listOf(app("new", now)) }
            queue.failure = IllegalStateException("room failed")
            val before = cursor.state.value

            assertFalse(runner.run(ScanMode.CHANGES))

            assertEquals(before, cursor.state.value)
        }

    @Test
    fun changes_before_first_scan_ignores_the_daily_rule() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 7, bootCount = 5, lastFullReconcileMs = now - 2 * DAY)

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(7)"), calls)
        }

    @Test
    fun failed_changes_read_before_first_scan_does_not_reconcile() =
        runTest {
            firstScanPending(sequence = 7, bootCount = 5)
            apps.changed = { throw SecurityException("no access") }

            assertTrue(runner.run(ScanMode.CHANGES))

            assertEquals(listOf("changedSince(7)"), calls)
            assertEquals("the sequence of this boot stays", 7, cursor.state.value.sequence)
            assertTrue(cursor.writes.isEmpty())
        }

    @Test
    fun reconcile_before_first_scan_acts_as_changes() =
        runTest {
            firstScanPending(sequence = 7, bootCount = 5)
            apps.changed = { ChangedPackages(9, listOf("a")) }

            assertTrue(runner.run(ScanMode.RECONCILE))
            assertEquals(listOf("changedSince(7)", "scan", "write"), calls)
            assertEquals(9, cursor.state.value.sequence)

            calls.clear()
            apps.boot = 6
            apps.changed = { ChangedPackages(2, listOf("z")) }
            assertTrue(runner.run(ScanMode.RECONCILE))
            assertEquals(listOf("changedSince(0)", "write"), calls)
            assertEquals(2 to 6, cursor.state.value.sequence to cursor.state.value.bootCount)
            assertEquals(listOf(listOf("a") to false), queue.scanned)
        }

    @Test
    fun changes_before_first_scan_still_rescores_active_capabilities() =
        runTest {
            apps.caps = ActiveCapabilities(setOf("a11y"), emptySet(), setOf("listener"))

            firstScanPending()
            assertTrue(runner.run(ScanMode.CHANGES))
            firstScanPending(sequence = 7, bootCount = 5)
            apps.changed = { throw SecurityException("no access") }
            assertTrue(runner.run(ScanMode.CHANGES))
            assertTrue(runner.run(ScanMode.RECONCILE))

            assertEquals(List(3) { setOf("a11y", "listener") }, queue.rescored)
            assertFalse("reconcile" in calls)
        }

    @Test
    fun unreadable_cursor_is_not_the_window() =
        runTest {
            firstScanPending(sequence = 7, bootCount = 5)
            cursor.readFailure = IOException("unreadable cursor")

            assertTrue(runner.run(ScanMode.RECONCILE))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
        }

    // ---- RECONCILE ----

    @Test
    fun reconcile_mode_anchors_only_on_another_boot() =
        runTest {
            anchored()
            assertTrue(runner.run(ScanMode.RECONCILE))
            assertEquals(listOf("reconcile"), calls)

            calls.clear()
            apps.boot = 6
            apps.changed = { ChangedPackages(2, listOf("z")) }
            assertTrue(runner.run(ScanMode.RECONCILE))
            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            assertEquals(2 to 6, cursor.state.value.sequence to cursor.state.value.bootCount)
        }

    // ---- FULL ----

    @Test
    fun full_mode_reconciles_without_force() =
        runTest {
            anchored()

            assertTrue(runner.run(ScanMode.FULL))

            assertEquals(listOf("changedSince(0)", "reconcile", "write"), calls)
            assertTrue(queue.scanned.isEmpty())
        }

    @Test
    fun full_scan_sets_initial_done() =
        runTest {
            assertTrue(runner.run(ScanMode.FULL))
            assertEquals(now, cursor.state.value.initialScanDoneMs)

            val first = now
            now += DAY
            assertTrue(runner.run(ScanMode.FULL))
            assertEquals("set once", first, cursor.state.value.initialScanDoneMs)
        }

    @Test
    fun module_off_full_run_does_not_set_initial_done() =
        runTest {
            queue.moduleOn = false

            assertTrue(runner.run(ScanMode.FULL))

            assertNull(cursor.state.value.initialScanDoneMs)
            assertEquals("only when it began", ScanCursor(firstScanStartedMs = now), cursor.state.value)
            assertNull("no anchor without the proof", cursor.state.value.sequence)
        }

    @Test
    fun full_run_does_nothing_while_paused() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 3, bootCount = 4, firstScanPausedMs = now - 1)
            val before = cursor.state.value

            assertTrue(runner.run(ScanMode.FULL))

            assertTrue("neither the queue nor Android is called", calls.isEmpty())
            assertEquals(before, cursor.state.value)
        }

    @Test
    fun full_run_anchors_before_the_reconcile_and_clears_the_pause_state() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 77, bootCount = 4)
            val late = ChangedPackages(99, listOf("late"))
            apps.changed = { if ("reconcile" in calls) late else ChangedPackages(3, emptyList()) }

            assertTrue(runner.run(ScanMode.FULL))

            assertEquals(listOf("write", "changedSince(0)", "reconcile", "write"), calls)
            val written = ScanCursor(sequence = 3, bootCount = 5, initialScanDoneMs = now, lastFullReconcileMs = now)
            assertEquals(written, cursor.state.value)
            val began = ScanCursor(sequence = 77, bootCount = 4, firstScanStartedMs = now)
            assertEquals("when it began, then one write", began, cursor.writes.first().second)
            assertEquals(2, cursor.writes.size)

            // After the first scan too: the anchor is the one read before the reconcile, and the done time stays.
            calls.clear()
            val first = now
            now += DAY
            apps.boot = 6
            apps.changed = { ChangedPackages(if ("reconcile" in calls) 120 else 110, emptyList()) }
            assertTrue(runner.run(ScanMode.FULL))
            assertEquals(ScanCursor(110, 6, first, now), cursor.state.value)
        }

    @Test
    fun full_run_clears_a_pause_written_during_the_pass() =
        runTest {
            // «Pausar» after FULL passed its check, its cancel not landed yet: the pass finishes, so it is done.
            queue.duringReconcile = { cursor.state.value = cursor.state.value.copy(firstScanPausedMs = now - 1) }

            assertTrue(runner.run(ScanMode.FULL))

            assertNull("paused implies not done", cursor.state.value.firstScanPausedMs)
            assertEquals(now, cursor.state.value.initialScanDoneMs)
            assertEquals("when it began, then one write", 2, cursor.writes.size)
            val (before, _) = cursor.writes.last()
            assertEquals(now - 1, before.firstScanPausedMs)
        }

    @Test
    fun full_run_that_fails_writes_only_when_it_began() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 3, bootCount = 4)
            val began = cursor.state.value.copy(firstScanStartedMs = now)
            queue.failure = IllegalStateException("room failed")

            assertFalse(runner.run(ScanMode.FULL))
            now += DAY
            queue.failure = CancellationException("paused")
            try {
                runner.run(ScanMode.FULL)
                fail("cancellation must propagate")
            } catch (_: CancellationException) {
                // expected
            }

            assertEquals("once, and the first of its runs", 1, cursor.writes.size)
            assertEquals(began, cursor.state.value)
        }

    // ---- failures ----

    @Test
    fun scanner_failure_returns_false_and_keeps_the_cursor() =
        runTest {
            anchored()
            val before = cursor.state.value
            queue.failure = IllegalStateException("room failed")
            apps.boot = 6

            assertFalse(runner.run(ScanMode.CHANGES))
            assertFalse(runner.run(ScanMode.RECONCILE))
            assertFalse(runner.run(ScanMode.FULL))

            assertEquals(before, cursor.state.value)
        }

    @Test
    fun cancellation_is_rethrown() =
        runTest {
            anchored()
            queue.failure = CancellationException("stopped")
            apps.boot = 6

            for (mode in ScanMode.entries) {
                try {
                    runner.run(mode)
                    fail("$mode: cancellation must propagate")
                } catch (_: CancellationException) {
                    // expected
                }
            }
        }
}
