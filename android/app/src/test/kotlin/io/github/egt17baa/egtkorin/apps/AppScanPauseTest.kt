// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** «Pausar», «Reanudar» and «Analizar ahora» without WorkManager (director decisions 4, Task 11 fix round 1, C). */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScanPauseTest {
    private val calls = mutableListOf<String>()
    private val cursor = PauseCursor(calls)
    private val now = 5_000L

    @Test
    fun pause_persists_then_cancels() =
        runTest {
            assertTrue(pauseAppScan(cursor, { now }) { calls += "cancel" })

            assertEquals(listOf("write", "cancel"), calls)
            assertEquals(now, cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun pause_releases_the_analyzer_even_when_the_cancel_throws() =
        runTest {
            val paused =
                pauseAppScan(cursor, { now }, release = { calls += "release" }) {
                    calls += "cancel"
                    error("WorkManager not initialised")
                }

            assertFalse(paused)
            assertEquals(listOf("write", "cancel", "release"), calls)
        }

    @Test
    fun pause_after_the_first_scan_persists_nothing() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 3, initialScanDoneMs = 1)
            val before = cursor.state.value

            assertTrue(pauseAppScan(cursor, { now }) { calls += "cancel" })

            assertEquals(before, cursor.state.value)
            assertTrue("the running FULL work is cancelled all the same", "cancel" in calls)
        }

    @Test
    fun pause_cancels_even_when_the_cursor_cannot_be_written() =
        runTest {
            cursor.writeFailure = IOException("disk full")

            assertFalse(pauseAppScan(cursor, { now }) { calls += "cancel" })

            assertEquals(listOf("write", "cancel"), calls)
            assertNull(cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun resume_clears_the_pause_then_enqueues() =
        runTest {
            cursor.state.value = ScanCursor(sequence = 3, firstScanPausedMs = 1)
            var pausedAtEnqueue: Long? = -1

            assertTrue(
                resumeAppScan(cursor) {
                    calls += "start"
                    pausedAtEnqueue = cursor.state.value.firstScanPausedMs
                },
            )

            assertEquals(listOf("write", "start"), calls)
            assertNull("cleared before the enqueue", pausedAtEnqueue)
            assertEquals(ScanCursor(sequence = 3), cursor.state.value)
        }

    @Test
    fun resume_does_not_enqueue_when_the_pause_cannot_be_cleared() =
        runTest {
            cursor.state.value = ScanCursor(firstScanPausedMs = 1)
            cursor.writeFailure = IOException("disk full")

            assertFalse(resumeAppScan(cursor) { calls += "start" })

            assertEquals(listOf("write"), calls)
            assertEquals(1L, cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun resume_that_cannot_enqueue_is_false() =
        runTest {
            cursor.state.value = ScanCursor(firstScanPausedMs = 1)

            assertFalse(resumeAppScan(cursor) { error("WorkManager not initialised") })

            assertNull(cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun a_pause_cancelled_after_its_write_still_cancels_the_run() =
        runTest {
            val gate = CompletableDeferred<Unit>()
            cursor.afterWrite = { gate.await() }
            val job = launch { pauseAppScan(cursor, { now }) { calls += "cancel" } }
            runCurrent()
            job.cancel()
            gate.complete(Unit)
            runCurrent()

            assertEquals(listOf("write", "cancel"), calls)
            assertEquals(now, cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun a_resume_cancelled_after_its_write_still_starts_the_run() =
        runTest {
            cursor.state.value = ScanCursor(firstScanPausedMs = 1)
            val gate = CompletableDeferred<Unit>()
            cursor.afterWrite = { gate.await() }
            val job = launch { resumeAppScan(cursor) { calls += "start" } }
            runCurrent()
            job.cancel()
            gate.complete(Unit)
            runCurrent()

            assertEquals(listOf("write", "start"), calls)
            assertNull(cursor.state.value.firstScanPausedMs)
        }

    private class PauseCursor(
        private val calls: MutableList<String>,
    ) : ScanCursorStore {
        val state = MutableStateFlow(ScanCursor())
        var writeFailure: Exception? = null

        /** Held after the cursor is written: like DataStore, a cancellation here finds the write done. */
        var afterWrite: suspend () -> Unit = {}

        override val cursor: Flow<ScanCursor> = state

        override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
            calls += "write"
            writeFailure?.let { throw it }
            state.value = transform(state.value)
            afterWrite()
        }
    }
}
