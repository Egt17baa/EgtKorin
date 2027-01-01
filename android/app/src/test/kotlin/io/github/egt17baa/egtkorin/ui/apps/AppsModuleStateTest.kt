// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RootSignal
import io.github.egt17baa.egtkorin.apps.ScanCursor
import io.github.egt17baa.egtkorin.apps.ScanProgress
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.isTrusted
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.home.AppsGap
import io.github.egt17baa.egtkorin.ui.home.EngineStatus
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.Shield
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

@OptIn(ExperimentalCoroutinesApi::class)
class AppsModuleStateTest {
    private val fake = FakeAppsSources()
    private val refresh = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    private val log = RecordingLog()

    /** Collects [appsModule] in the background; the latest state is in the returned list's last element. */
    private fun TestScope.follow(sources: AppsSources = fake.sources()): MutableList<AppsModuleState> {
        val seen = mutableListOf<AppsModuleState>()
        backgroundScope.launch { appsModule(sources, refresh, log).collect { seen += it } }
        runCurrent()
        return seen
    }

    @Test
    fun phase_follows_cursor_setting_and_full_work() =
        runTest {
            val seen = follow()

            fun phase() = seen.last().phase

            assertEquals(AppScanPhase.DONE, phase())

            fake.progress.value = ScanProgress(running = true, done = 1, total = 3, current = "x")
            runCurrent()
            assertEquals("a queue call is not the FULL run", AppScanPhase.DONE, phase())

            fake.fullRunning.value = true
            runCurrent()
            assertEquals(AppScanPhase.RUNNING, phase())

            fake.cursor.value = ScanCursor(firstScanPausedMs = 5)
            runCurrent()
            assertEquals("the pause is written: a run still listed is ending", AppScanPhase.PAUSED, phase())

            fake.fullRunning.value = false
            fake.cursor.value = ScanCursor()
            runCurrent()
            assertEquals(AppScanPhase.PENDING, phase())

            fake.settings.value = Settings(appScanEnabled = false)
            fake.fullRunning.value = true
            runCurrent()
            assertEquals(AppScanPhase.OFF, phase())
            assertEquals(ScanProgress(running = true, done = 1, total = 3, current = "x"), seen.last().progress)
        }

    /**
     * Before the notification state is read it is not «allowed»; with alerts off an app that
     * matches known malware reaches no one, so the module backs no claim (as for files, review m1).
     */
    @Test
    fun unread_notification_state_is_a_gap() {
        val unread = PROTECTING.copy(notificationsAllowed = AppsModuleState().notificationsAllowed)
        assertEquals(null, AppsModuleState().notificationsAllowed)
        assertFalse(unread.protects)
        assertFalse(PROTECTING.copy(notificationsAllowed = false).protects)
        assertTrue(PROTECTING.protects)
    }

    @Test
    fun protects_only_when_on_first_scan_done_and_readable() {
        assertTrue(PROTECTING.protects)
        assertFalse(PROTECTING.copy(enabled = false).protects)
        assertFalse(PROTECTING.copy(initialDone = false).protects)
        assertFalse(PROTECTING.copy(unreadable = true).protects)
        assertFalse("the default is the fail-safe state", AppsModuleState().protects)
    }

    @Test
    fun cursor_read_failure_is_contained_and_never_protected() =
        runTest {
            var reads = 0
            val flaky: Flow<ScanCursor> =
                flow {
                    reads++
                    if (reads == 1) throw IOException("datastore")
                    emit(ScanCursor(initialScanDoneMs = 1))
                }
            val seen = follow(fake.sources(cursorFlow = flaky))

            val failing = seen.last()
            assertTrue(failing.unreadable)
            assertFalse(failing.protects)
            assertFalse("never read as first scan done", failing.initialDone)
            assertTrue(log.entries.any { it.second is IOException })

            advanceTimeBy(1_001)
            runCurrent()

            assertEquals(2, reads)
            assertFalse(seen.last().unreadable)
            assertTrue(seen.last().protects)
        }

    @Test
    fun incomplete_goes_after_no_list_and_not_compared_and_before_notifications() {
        val gaps =
            mapOf(
                ListWhole.INCOMPLETE to (AppsListGap.LIST_INCOMPLETE to AppsGap.LIST_INCOMPLETE),
                ListWhole.NOT_KNOWN to (AppsListGap.LIST_NOT_KNOWN to AppsGap.LIST_NOT_KNOWN),
            )
        for ((whole, said) in gaps) {
            val apps = PROTECTING.copy(hashListWhole = whole, notificationsAllowed = false)
            assertEquals(said.first, apps.listGap)
            assertFalse(apps.copy(notificationsAllowed = true).protects)
            assertEquals(said.second, partial(apps))
            assertEquals(AppsGap.NO_HASH_LIST, partial(apps.copy(hashListAt = null)))
            assertEquals(AppsGap.NOT_REMATCHED, partial(apps.copy(rowListTimes = setOf(LIST_AT - 1))))
            assertEquals(AppsGap.SOME_UNSCANNED, partial(apps.copy(failed = 1)))
        }
    }

    private fun partial(apps: AppsModuleState): AppsGap? =
        (
            HomeState(
                engine = EngineStatus.Ready("1"),
                checking = false,
                filter = FilterState.Active(emptySet()),
                apps = apps,
            ).shield as Shield.Partial
        ).apps

    /** The mark is read with the date, and neither says anything before both are. */
    @Test
    fun the_mark_follows_the_installed_list() =
        runTest {
            val seen = follow()
            assertTrue(seen.last().protects)
            for (whole in listOf(ListWhole.INCOMPLETE, ListWhole.NOT_KNOWN)) {
                fake.hashListWhole.value = whole
                runCurrent()
                assertEquals(whole, seen.last().hashListWhole)
                assertFalse(seen.last().protects)
            }
            assertTrue("never a gap for a moment", seen.none { it.hashListRead && it.hashListAt == null })
        }

    /** The match with the list has a count of its own, and takes the app out of no other. */
    @Test
    fun an_app_in_the_list_still_counts_for_its_risk() =
        runTest {
            val rows =
                listOf(
                    scanRow("com.example.a", AppVerdict.HIGH).copy(stalkerwareMatch = StalkerwareMatch.FILE),
                    scanRow("com.example.b", AppVerdict.KNOWN_MALWARE).copy(stalkerwareMatch = StalkerwareMatch.PAIR),
                    scanRow("com.example.c", AppVerdict.LOW).copy(stalkerwareMatch = StalkerwareMatch.PAIR),
                )
            fake.rows.value = rows
            val seen = follow().last()
            assertEquals(1 to 1, seen.knownMalware to seen.high)
        }

    @Test
    fun rows_and_trust_failures_are_contained_too() =
        runTest {
            var reads = 0
            val sources =
                fake.sources().let {
                    AppsSources(
                        settings = it.settings,
                        cursor = it.cursor,
                        rows =
                            flow {
                                reads++
                                check(reads > 1) { "room" }
                                emit(emptyList())
                            },
                        trust = it.trust,
                        progress = it.progress,
                        fullRunning = it.fullRunning,
                        root = it.root,
                        hashListAt = it.hashListAt,
                        hashListWhole = it.hashListWhole,
                        canPost = it.canPost,
                    )
                }
            val seen = follow(sources)
            assertTrue(seen.last().unreadable)

            advanceTimeBy(1_001)
            runCurrent()
            assertFalse(seen.last().unreadable)
        }

    @Test
    fun full_running_and_root_failures_read_as_false_and_empty() =
        runTest {
            val seen =
                follow(
                    fake.sources(
                        fullRunningFlow = flow { throw IllegalStateException("work") },
                        rootFlow = flow { throw IllegalStateException("root") },
                    ),
                )

            val state = seen.last()
            assertFalse(state.fullRunning)
            assertEquals(emptySet<RootSignal>(), state.root)
            assertFalse(state.unreadable)
            assertEquals(2, log.entries.size)
        }

    @Test
    fun trusted_high_app_is_not_counted() =
        runTest {
            fake.rows.value = listOf(scanRow("com.a", AppVerdict.HIGH), scanRow("com.b", AppVerdict.HIGH))
            fake.trust.value = listOf(trustOf("com.a"), trustOf("com.b", digest = "other"))
            val seen = follow()

            assertEquals("a trust row with another signer is no trust", 1, seen.last().high)
            assertEquals(2, seen.last().scanned)
        }

    @Test
    fun known_malware_counts_even_if_trusted() =
        runTest {
            fake.rows.value = listOf(scanRow("com.a", AppVerdict.KNOWN_MALWARE), scanRow("com.b", AppVerdict.MEDIUM))
            fake.trust.value = listOf(trustOf("com.a"))
            val seen = follow()

            assertEquals(1, seen.last().knownMalware)
            assertEquals(0, seen.last().high)
        }

    @Test
    fun failed_rows_are_counted_apart() =
        runTest {
            fake.rows.value =
                listOf(
                    scanRow("com.a", AppVerdict.UNSCANNED, ScanStatus.FAILED),
                    scanRow("com.b", AppVerdict.LOW),
                    scanRow("com.c", AppVerdict.NOT_RATED, system = true),
                )
            val seen = follow()

            assertEquals(1, seen.last().failed)
            assertEquals(2, seen.last().scanned)
        }

    /**
     * An app whose level is undetermined counts exactly as an app that could not be
     * analysed: not among the scanned, among the failed, and the module does not back «Estás protegido». The rows
     * stored before this rule as a LOW with an unknown mark count the same way.
     */
    @Test
    fun undetermined_rows_count_as_not_analysed() =
        runTest {
            val marks = listOf("?ACCESSIBILITY_ACTIVE")
            fake.rows.value =
                listOf(
                    scanRow("com.a", AppVerdict.NOT_RATED, ScanStatus.PARTIAL, reasons = marks)
                        .copy(fullAnalysis = true),
                    scanRow("com.b", AppVerdict.LOW, ScanStatus.PARTIAL, reasons = marks),
                    scanRow("com.c", AppVerdict.LOW),
                    scanRow("com.d", AppVerdict.HIGH, ScanStatus.PARTIAL, reasons = listOf("SMS") + marks),
                )
            val seen = follow()

            assertEquals(2, seen.last().failed)
            assertEquals(2, seen.last().scanned)
            assertFalse(seen.last().protects)
        }

    /**
     * Review I1: a rated row below HIGH that keeps an unknown mark (a MEDIUM held over an undetermined result) counts
     * as not analysed and never backs «Estás protegido»; a held HIGH is the most a fact could make it, so it counts as
     * analysed, and as high.
     */
    @Test
    fun a_held_medium_with_unknown_marks_counts_as_not_analysed() =
        runTest {
            val marks = listOf("?ACCESSIBILITY_ACTIVE", "?NOTIFICATION_ACCESS_ACTIVE")
            fake.rows.value =
                listOf(
                    scanRow("com.m", AppVerdict.MEDIUM, ScanStatus.PARTIAL, reasons = listOf("SMS") + marks),
                    scanRow("com.c", AppVerdict.LOW),
                )
            val seen = follow()

            assertEquals(1, seen.last().failed)
            assertEquals(1, seen.last().scanned)
            assertFalse(seen.last().protects)

            fake.rows.value =
                listOf(
                    scanRow("com.h", AppVerdict.HIGH, ScanStatus.PARTIAL, reasons = listOf("SMS") + marks),
                    scanRow("com.c", AppVerdict.LOW),
                )
            runCurrent()
            assertEquals(0, seen.last().failed)
            assertEquals(2, seen.last().scanned)
            assertEquals(1, seen.last().high)
        }

    /**
     * Review S-m2: until the hash list is read, nothing is claimed and no «no hash list» is said: the list is pending.
     * A failed read is read as no list (fail-safe), not as pending.
     */
    @Test
    fun the_hash_list_not_read_yet_is_pending_not_missing() =
        runTest {
            val later = MutableSharedFlow<Long?>()
            val seen = follow(fake.sources(hashListFlow = later))
            assertTrue(seen.last().listPending)
            assertFalse(seen.last().protects)

            later.emit(null)
            runCurrent()
            assertFalse(seen.last().listPending)
            assertEquals(AppsListGap.NO_HASH_LIST, seen.last().listGap)
        }

    /** Review S-I2: the list installed now and the lists the rows were matched with are followed. */
    @Test
    fun the_hash_list_and_the_rows_list_times_are_followed() =
        runTest {
            fake.rows.value = listOf(scanRow("com.a", AppVerdict.LOW), scanRow("com.b", AppVerdict.LOW))
            val seen = follow()
            assertTrue(seen.last().protects)

            fake.hashListAt.value = LIST_AT + 1
            runCurrent()
            assertFalse("rows matched with the earlier list", seen.last().protects)

            fake.rows.value = fake.rows.value.map { it.copy(hashesListAtUnix = LIST_AT + 1) }
            runCurrent()
            assertTrue(seen.last().protects)

            fake.hashListAt.value = null
            runCurrent()
            assertFalse("no hash list", seen.last().protects)
        }

    @Test
    fun can_post_is_read_at_start_and_on_refresh() =
        runTest {
            fake.canPost = false
            val seen = follow()
            assertEquals(false, seen.last().notificationsAllowed)

            fake.canPost = true
            refresh.tryEmit(Unit)
            runCurrent()
            assertEquals(true, seen.last().notificationsAllowed)
            assertEquals(2, fake.canPostCalls)
        }

    /** Review m1: a notification state whose read failed is not known (null), never «off». */
    @Test
    fun a_failed_notification_read_is_not_known() =
        runTest {
            fake.canPostError = IllegalStateException("binder")
            val seen = follow()
            assertEquals(null, seen.last().notificationsAllowed)
            assertFalse(seen.last().protects)
        }

    @Test
    fun is_trusted_needs_the_same_known_signer() {
        val row = scanRow("com.a")
        assertTrue(isTrusted(row, trustOf("com.a")))
        assertFalse(isTrusted(row, null))
        assertFalse(isTrusted(row, trustOf("com.a", digest = "other")))
        assertFalse(isTrusted(row.copy(signingDigest = null), trustOf("com.a")))
    }

    /** Trust is of the install that there was; the tab, the list and the sheet ask the same. */
    @Test
    fun is_trusted_needs_a_trust_given_to_this_install() =
        runTest {
            val row = hiddenRow().copy(firstInstallTime = 100)

            fun given(at: Long) = trustOf(row.packageName).copy(addedMs = at)
            val cases =
                listOf(
                    Triple(row, 99L, false),
                    Triple(row, 100L, true),
                    Triple(row, 101L, true),
                    Triple(row, 0L, true),
                    Triple(row.copy(firstInstallTime = null), 99L, true),
                )
            for ((of, at, expected) in cases) {
                val what = "${of.firstInstallTime} $at"
                assertEquals(what, expected, isTrusted(of, given(at)))
                assertEquals(what, expected, appRow(of, given(at)).trusted)
                fake.rows.value = listOf(of)
                fake.trust.value = listOf(given(at))
                assertEquals(what, !expected, follow().last().reviewNeeded)
            }
        }

    @Test
    fun full_running_is_read_again_after_a_failure() =
        runTest {
            var reads = 0
            val running =
                flow {
                    reads++
                    if (reads == 1) {
                        emit(true)
                        delay(FAIL_AFTER)
                        error("work")
                    }
                    emit(true)
                }
            val seen = follow(fake.sources(fullRunningFlow = running))
            assertEquals(AppScanPhase.RUNNING, seen.last().phase)

            advanceTimeBy(FAIL_AFTER + 1)
            runCurrent()
            assertFalse("a failure reads as not running", seen.last().fullRunning)
            assertFalse("and never as unreadable", seen.last().unreadable)

            advanceTimeBy(RETRY_FIRST)
            runCurrent()
            assertEquals(AppScanPhase.RUNNING, seen.last().phase)
            assertFalse(seen.last().unreadable)
        }

    @Test
    fun root_signals_are_read_again_after_a_failure() =
        runTest {
            var reads = 0
            val root =
                flow {
                    reads++
                    if (reads == 1) {
                        emit(setOf(RootSignal.TEST_KEYS))
                        delay(FAIL_AFTER)
                        error("root")
                    }
                    emit(setOf(RootSignal.SU_BINARY))
                }
            val seen = follow(fake.sources(rootFlow = root))
            assertEquals(setOf(RootSignal.TEST_KEYS), seen.last().root)

            advanceTimeBy(FAIL_AFTER + 1)
            runCurrent()
            assertEquals("a failure reads as no signal", emptySet<RootSignal>(), seen.last().root)
            assertFalse("and never as unreadable", seen.last().unreadable)

            advanceTimeBy(RETRY_FIRST)
            runCurrent()
            assertEquals(setOf(RootSignal.SU_BINARY), seen.last().root)
            assertFalse(seen.last().unreadable)
        }

    private companion object {
        /** Just past the first wait of the 1 s → 60 s backoff. */
        const val RETRY_FIRST = 1_001L

        /** When the doubles of the retry tests fail: after the stored sources were read. */
        const val FAIL_AFTER = 10L
    }

    @Test
    fun apps_tab_shows_tracker_step_stopped() =
        runTest {
            val seen = follow()
            assertFalse(seen.last().trackerStepStopped)

            // Any time at all, older than every other one in the cursor: no comparison is made.
            fake.cursor.value =
                ScanCursor(initialScanDoneMs = 9_000, lastFullReconcileMs = 9_000, trackerStepStoppedMs = 1)
            runCurrent()
            assertTrue(seen.last().trackerStepStopped)

            fake.cursor.value = ScanCursor(trackerStepStoppedMs = 0)
            runCurrent()
            assertTrue("zero is a time too", seen.last().trackerStepStopped)
        }

    @Test
    fun apps_tab_tracker_step_stopped_gone_after_a_healthy_pass() =
        runTest {
            fake.cursor.value = ScanCursor(initialScanDoneMs = 1, trackerStepStoppedMs = 5)
            val seen = follow()
            assertTrue(seen.last().trackerStepStopped)

            fake.cursor.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 2, trackerStepStoppedMs = null)
            runCurrent()
            assertFalse(seen.last().trackerStepStopped)
        }

    @Test
    fun count_of_listed_apps_counts_only_the_list() =
        runTest {
            fake.rows.value =
                listOf(
                    listedRow(),
                    listedRow(StalkerwareMatch.PAIR).copy(packageName = "com.example.b", system = true),
                    malwareRow().listed().copy(packageName = "com.example.c"),
                    malwareRow().copy(packageName = "com.example.d"),
                    hiddenRow().copy(packageName = "com.example.e", stalkerwareMatch = StalkerwareMatch.NONE),
                    declaredRow().copy(packageName = "com.example.f"),
                )
            // Trust hides no match.
            fake.trust.value = listOf(trustOf(WATCHED))
            val seen = follow().last()
            assertEquals(3, seen.listed)
            assertEquals("in both lists, in both counts", 2, seen.knownMalware)
        }

    @Test
    fun declared_apps_are_counted_whatever_else_they_are() =
        runTest {
            val rows =
                listOf(
                    declaredRow(MonitoringMark.CHILD),
                    declaredRow(MonitoringMark.ENTERPRISE).copy(packageName = "com.example.b", system = true),
                    listedRow().copy(packageName = "com.example.c", monitoringMark = MonitoringMark.OTHER),
                    malwareRow().copy(packageName = "com.example.d", monitoringMark = MonitoringMark.CHILD),
                    hiddenRow().copy(packageName = "com.example.e", monitoringMark = MonitoringMark.NONE),
                    capableRow().copy(packageName = "com.example.f", monitoringMark = null),
                )
            fake.rows.value = rows
            assertEquals(4, follow().last().declared)
        }

    /** It counts as any other. */
    @Test
    fun a_match_without_date_is_one_to_review() =
        runTest {
            fake.rows.value = listOf(listedRow().copy(stalkerwareListAtUnix = null))
            val list = flowOf(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE))
            val seen = follow(fake.sources(stalkerwareListFlow = list)).last()
            assertEquals(1, seen.listed)
            assertTrue(seen.reviewNeeded)
            assertEquals(null, seen.spyListGap(LIST_AT * 1000))
        }

    /** Nothing is said of the list before it is read, and a failed read is not a comparison. */
    @Test
    fun the_module_knows_whether_its_apps_were_compared_with_the_list() =
        runTest {
            val none = scanRow(WATCHED).copy(stalkerwareMatch = StalkerwareMatch.NONE, stalkerwareListAtUnix = LIST_AT)
            fake.rows.value = listOf(none)
            val now = LIST_AT * 1000
            val lists = MutableSharedFlow<StalkerwareList>()
            var fails = true
            val flaky =
                flow {
                    lists.collect {
                        if (fails) throw IOException("lists")
                        emit(it)
                    }
                }
            val seen = follow(fake.sources(stalkerwareListFlow = flaky))
            assertEquals(null, seen.last().spyListGap(now))
            lists.emit(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE))
            runCurrent()
            assertEquals(SpyListGap.NOT_COMPARED, seen.last().spyListGap(now))
            assertTrue("nothing else changes", seen.last().protects)

            fails = false
            advanceTimeBy(1_001)
            runCurrent()
            lists.emit(StalkerwareList(LIST_AT, whole = ListWhole.WHOLE))
            runCurrent()
            assertEquals(null, seen.last().spyListGap(now))
            assertEquals("aged", SpyListGap.NOT_COMPARED, seen.last().spyListGap(now + 8 * 24 * 3_600_000L))
            lists.emit(StalkerwareList(LIST_AT, whole = ListWhole.INCOMPLETE))
            runCurrent()
            assertEquals(SpyListGap.LIST_INCOMPLETE, seen.last().spyListGap(now))
            assertTrue("home has its own rules", seen.last().protects)
        }

    @Test
    fun an_app_worth_a_look_needs_review() =
        runTest {
            val trusted = listOf(trustOf(WATCHED))
            val none = emptyList<TrustedAppEntity>()
            val cases =
                listOf(
                    Triple(listedRow(), none, true),
                    Triple(listedRow(StalkerwareMatch.PAIR), trusted, true),
                    Triple(malwareRow().listed(), none, true),
                    Triple(hiddenRow(), none, true),
                    Triple(hiddenRow(), listOf(trustOf(WATCHED).copy(signingDigest = "bb22")), true),
                    Triple(hiddenRow(), trusted, false),
                    Triple(capableRow(), none, false),
                    Triple(declaredRow(), none, false),
                    Triple(scanRow(WATCHED, AppVerdict.HIGH), none, false),
                    Triple(scanRow(WATCHED).copy(stalkerwareMatch = null), none, false),
                )
            val seen = follow()
            for ((row, trust, needed) in cases) {
                fake.trust.value = trust
                fake.rows.value = listOf(scanRow("com.example.other"), row)
                runCurrent()
                assertEquals("$row", needed, seen.last().reviewNeeded)
                assertFalse("module off", seen.last().copy(enabled = false).reviewNeeded)
            }
        }
}
