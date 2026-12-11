// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A receiver's `goAsync()` result is finished from the job [SerialCommands] returns, exactly once, however
 * the command ended; a start the queue did not carry out is reported.
 */
@OptIn(ExperimentalCoroutinesApi::class) // the test scheduler's virtual clock
class CommandOutcomeTest {
    private val dispatcher = StandardTestDispatcher()
    private val scope = CoroutineScope(Job() + dispatcher)
    private val queue = SerialCommands(scope, LIMIT_MS)
    private val gate = CompletableDeferred<Unit>()
    private var finished = 0

    private fun advance(ms: Long) {
        dispatcher.scheduler.advanceTimeBy(ms)
        dispatcher.scheduler.runCurrent()
    }

    @Test
    fun `finish is called once when the command runs to its end`() {
        finishWhenEnded(queue.submit { }) { finished++ }
        dispatcher.scheduler.runCurrent()

        assertEquals(1, finished)
    }

    @Test
    fun `finish is called once when the command is abandoned, and not again when its body ends later`() {
        val job = queue.submit { withContext(NonCancellable) { gate.await() } }
        finishWhenEnded(job) { finished++ }

        advance(LIMIT_MS - 1)
        assertEquals("not while it may still end", 0, finished)
        advance(1)
        assertEquals("at the limit", 1, finished)

        gate.complete(Unit) // the body ends late
        dispatcher.scheduler.advanceUntilIdle()
        assertEquals("never twice", 1, finished)
    }

    @Test
    fun `finish is called once when the command is dropped`() {
        val job = queue.submit { }
        finishWhenEnded(job) { finished++ }
        scope.cancel()
        dispatcher.scheduler.runCurrent()

        assertEquals(1, finished)
    }

    @Test
    fun `finish is called once when the queue had already rejected the command`() {
        scope.cancel()
        dispatcher.scheduler.runCurrent()

        finishWhenEnded(queue.submit { }) { finished++ }

        assertEquals(1, finished)
    }

    @Test
    fun `a finish that throws is contained`() {
        val job = Job()
        finishWhenEnded(job) { throw IllegalStateException("finished twice") }
        job.complete() // would throw if the handler's exception got out

        finishWhenEnded(job) { throw IllegalStateException("finished twice") } // already ended: runs at once
    }

    @Test
    fun `a start that ran to its end is not reported`() {
        var reported = 0
        reportWhenDropped(queue.submit { }) { reported++ }
        dispatcher.scheduler.runCurrent()

        assertEquals(0, reported)
    }

    @Test
    fun `a start that was abandoned or dropped is reported once`() {
        var reported = 0
        reportWhenDropped(queue.submit { withContext(NonCancellable) { gate.await() } }) { reported++ }
        reportWhenDropped(queue.submit { }) { reported++ }

        advance(LIMIT_MS) // the first is abandoned, the second runs
        assertEquals(1, reported)

        val dropped = queue.submit { withContext(NonCancellable) { gate.await() } }
        reportWhenDropped(dropped) { reported++ }
        dispatcher.scheduler.runCurrent()
        scope.cancel()
        dispatcher.scheduler.runCurrent()
        assertTrue(dropped.isCancelled)
        assertEquals(2, reported)
        gate.complete(Unit)
        dispatcher.scheduler.runCurrent()
    }

    @Test
    fun `a report that throws is contained`() {
        val job = Job()
        reportWhenDropped(job) { throw IllegalStateException("no status") }
        job.cancel()
    }

    private companion object {
        const val LIMIT_MS = 1_000L
    }
}
