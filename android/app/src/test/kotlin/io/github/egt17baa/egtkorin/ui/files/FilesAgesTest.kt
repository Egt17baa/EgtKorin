// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.files.CheckStamp
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.FileScanProgress
import io.github.egt17baa.egtkorin.files.WatchCoverage
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The ages on the Files card. A stamp is always judged against a clock read at or after it;
 * a stamp truly ahead of a clock read after it stays overdue (audit K-3).
 */
class FilesAgesTest {
    private val cursor = MutableStateFlow(FILES_CURSOR)

    private fun sources(
        periodicFlow: Flow<CheckStamp?> = MutableStateFlow(FILES_CHECKED),
        clockFlow: Flow<ClockNow?> = readsOnCollect,
    ) = FilesSources(
        settings = MutableStateFlow(Settings(filesEnabled = true)),
        access = MutableStateFlow(true),
        cursor = cursor,
        watch = MutableStateFlow(WatchMode.REALTIME),
        coverage = MutableStateFlow(WatchCoverage(listOf(File("/storage/emulated/0/Download")), emptyList())),
        progress = MutableStateFlow(FileScanProgress.IDLE),
        hashListAt = MutableStateFlow(1_700_000_000),
        hashListWhole = MutableStateFlow(ListWhole.WHOLE),
        periodicLast = periodicFlow,
        clock = clockFlow,
        analyzerVersion = MutableStateFlow(1),
    )

    private fun TestScope.follow(s: FilesSources): MutableList<FilesModuleState> {
        val seen = mutableListOf<FilesModuleState>()
        backgroundScope.launch { filesModule(s, MutableSharedFlow(), RecordingLog()).collect { seen += it } }
        runCurrent()
        return seen
    }

    /** The real clock source's shape: cold, each collection reads the clocks at once, then (here) no tick comes. */
    private var deviceNow = FILES_NOW
    private val readsOnCollect: Flow<ClockNow?> =
        flow {
            emit(deviceNow)
            awaitCancellation()
        }

    /**
     * A 15-minute check's stamp that arrives between two clock ticks is judged against a
     * clock read at or after it, so a check that just ran never reads overdue (the run 50353233727 on API 34 showed
     * «atrasada» for up to a minute after each check).
     */
    @Test
    fun a_periodic_stamp_between_two_ticks_is_not_overdue() =
        runTest {
            val stamps = MutableStateFlow(FILES_CHECKED)
            val seen = follow(sources(periodicFlow = stamps))
            assertFalse(seen.last().periodicOverdue)
            // 30 s after the last tick the check ends and stamps; no tick has come since.
            deviceNow = FILES_NOW.copy(wallMs = FILES_NOW.wallMs + 30_000, elapsedMs = FILES_NOW.elapsedMs + 30_000)
            stamps.value = CheckStamp(deviceNow.wallMs, deviceNow.elapsedMs, deviceNow.boot)
            runCurrent()
            assertFalse("a check that just ran read overdue: ${seen.last()}", seen.last().periodicOverdue)
        }

    /** Audit K-3 kept: a stamp truly ahead of a clock read after it is still overdue (no tolerance added). */
    @Test
    fun a_periodic_stamp_ahead_of_a_later_clock_read_is_still_overdue() =
        runTest {
            val stamps = MutableStateFlow(FILES_CHECKED)
            val seen = follow(sources(periodicFlow = stamps))
            stamps.value = CheckStamp(FILES_NOW.wallMs, FILES_NOW.elapsedMs + 1, FILES_NOW.boot)
            runCurrent()
            assertTrue(seen.last().periodicOverdue)
        }

    /**
     * The same question for the weekly stamp: a complete pass whose cursor is written between two ticks (its
     * start-time fallback is the end, `FullScanRunner`) is judged against a clock read at or after it.
     */
    @Test
    fun a_weekly_stamp_between_two_ticks_is_not_overdue() =
        runTest {
            val seen = follow(sources())
            assertFalse(seen.last().weeklyOverdue)
            // More than the wall clock's 60 s tolerance after the last tick, the pass ends.
            deviceNow = FILES_NOW.copy(wallMs = FILES_NOW.wallMs + 61_000, elapsedMs = FILES_NOW.elapsedMs + 61_000)
            cursor.value = FILES_CURSOR.copy(lastDoneMs = deviceNow.wallMs, lastCompleteMs = deviceNow.wallMs)
            runCurrent()
            assertFalse("a pass that just ended read overdue: ${seen.last()}", seen.last().weeklyOverdue)
        }

    /** Audit K-3 kept for the weekly stamp: ahead of a clock read after it by more than the tolerance. */
    @Test
    fun a_weekly_stamp_ahead_of_a_later_clock_read_is_still_overdue() =
        runTest {
            val seen = follow(sources())
            cursor.value = FILES_CURSOR.copy(lastCompleteMs = FILES_NOW.wallMs + 61_000)
            runCurrent()
            assertTrue(seen.last().weeklyOverdue)
        }
}
