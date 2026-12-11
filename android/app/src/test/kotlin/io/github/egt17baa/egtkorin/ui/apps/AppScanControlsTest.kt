// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScanControlsTest {
    private val calls = mutableListOf<String>()
    private val log = RecordingLog()
    private var answer = true
    private var gate: CompletableDeferred<Unit>? = null

    private fun TestScope.controls() =
        AppScanControls(
            scope = backgroundScope,
            setEnabled = { on ->
                gate?.await()
                calls += "setting:$on"
            },
            pause = {
                gate?.await()
                calls += "pause"
                answer
            },
            resume = {
                gate?.await()
                calls += "resume"
                answer
            },
            log = log,
        )

    @Test
    fun buttons_are_busy_while_a_call_is_in_flight() =
        runTest {
            gate = CompletableDeferred()
            val c = controls()

            c.scanNow()
            runCurrent()
            assertTrue(c.busy.value)
            c.scanNow()
            c.pause()
            c.setEnabled(false)
            gate?.complete(Unit)
            runCurrent()

            assertEquals("a second tap makes no second call", listOf("resume"), calls)
            assertFalse(c.busy.value)
            c.pause()
            runCurrent()
            assertEquals(listOf("resume", "pause"), calls)
        }

    @Test
    fun a_false_answer_is_shown_and_cleared_by_dismiss() =
        runTest {
            answer = false
            val c = controls()

            c.pause()
            runCurrent()
            assertEquals(ScanAction.PAUSE, c.failed.value)
            assertFalse("the button comes back", c.busy.value)

            c.dismiss()
            assertNull(c.failed.value)

            c.scanNow()
            runCurrent()
            assertEquals(ScanAction.START, c.failed.value)
        }

    @Test
    fun a_throwing_call_is_contained() =
        runTest {
            val c =
                AppScanControls(
                    scope = backgroundScope,
                    setEnabled = { error("datastore") },
                    pause = { error("x") },
                    resume = { throw IllegalStateException("work") },
                    log = log,
                )

            c.setEnabled(true)
            runCurrent()
            assertEquals(ScanAction.SWITCH, c.failed.value)
            assertFalse(c.busy.value)

            c.scanNow()
            runCurrent()
            assertEquals(ScanAction.START, c.failed.value)
            assertEquals(2, log.entries.size)
        }

    @Test
    fun toggle_module_writes_setting_only() =
        runTest {
            val c = controls()
            var after = 0

            c.setEnabled(true) { after++ }
            runCurrent()
            c.setEnabled(false) { after++ }
            runCurrent()

            assertEquals("no pause, no resume, nothing but the setting", listOf("setting:true", "setting:false"), calls)
            assertEquals(2, after)
            assertNull(c.failed.value)
        }

    @Test
    fun scan_now_goes_through_resume_only() =
        runTest {
            val c = controls()

            c.scanNow()
            runCurrent()

            assertEquals("«Analizar ahora» and «Reanudar» are one unforced call", listOf("resume"), calls)
        }

    @Test
    fun after_write_runs_after_the_write_and_never_after_a_failed_one() =
        runTest {
            val order = mutableListOf<String>()
            val ok =
                AppScanControls(backgroundScope, { order += "write:$it" }, { true }, { true }, log)
            ok.setEnabled(true) { order += "after" }
            runCurrent()
            assertEquals(listOf("write:true", "after"), order)

            var asked = false
            val broken = AppScanControls(backgroundScope, { error("x") }, { true }, { true }, log)
            broken.setEnabled(true) { asked = true }
            runCurrent()
            assertFalse(asked)
        }
}
