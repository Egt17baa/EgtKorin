// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Final review I1: the filter's commands run one at a time, in the order they were asked for. */
@OptIn(ExperimentalCoroutinesApi::class) // the test scheduler's virtual clock
class SerialCommandsTest {
    @Test
    fun `a slow write first and a fast one second - they land in the order asked, the last one wins`() =
        runTest {
            val settings = FakeSettings(Settings(filterEnabled = true))
            val queue = SerialCommands(backgroundScope)

            // On a parallel dispatcher the fast "on" would land first and the slow "off" would win.
            queue.submit {
                delay(100) // a DataStore write that takes a while
                settings.update { it.copy(filterEnabled = false) }
            }
            val last = queue.submit { settings.update { it.copy(filterEnabled = true) } }
            last.join()

            assertTrue(settings.state.value.filterEnabled)
        }

    @Test
    fun `each command runs to its end before the next starts`() =
        runTest {
            val log = mutableListOf<String>()
            val queue = SerialCommands(backgroundScope)

            queue.submit {
                log += "a1"
                delay(50)
                log += "a2"
            }
            queue.submit { log += "b" }.join()

            assertEquals(listOf("a1", "a2", "b"), log)
        }

    @Test
    fun `a failing command is contained - the queue goes on and its job completes`() =
        runTest {
            val queue = SerialCommands(backgroundScope)
            var ran = false

            val failed = queue.submit { error("disk full") }
            queue.submit { ran = true }.join()

            assertTrue(failed.isCompleted)
            assertFalse("it ran to its end: not cancelled", failed.isCancelled)
            assertTrue(ran)
        }

    @Test
    fun `a command that throws an Error does not stop the queue`() =
        runTest {
            val queue = SerialCommands(backgroundScope)
            var ran = false

            val failed = queue.submit { throw AssertionError("a bug in one command") }
            queue.submit { ran = true }.join()

            assertTrue(failed.isCompleted)
            assertFalse("it ran to its end: not cancelled", failed.isCancelled)
            assertTrue("the next command ran", ran)
        }

    @Test
    fun `a stray CancellationException from a command does not stop the queue`() =
        runTest {
            val queue = SerialCommands(backgroundScope)
            var ran = false

            // e.g. a withTimeout of its own that leaked, or a cancelled child job's exception rethrown
            val stray = queue.submit { throw CancellationException("not the queue's") }
            queue.submit { ran = true }.join()

            assertTrue("the next command ran", ran)
            assertFalse("it ran to its end: not cancelled", stray.isCancelled)
        }

    @Test
    fun `a scope cancelled before the queue's consumer ever ran still completes every job`() {
        // CI saw this race on Dispatchers.Default: a coroutine cancelled before it is first dispatched
        // completes without running its body, so a cleanup in the consumer's own finally never happens.
        val dispatcher = StandardTestDispatcher()
        val scope = CoroutineScope(Job() + dispatcher)
        val queue = SerialCommands(scope)
        val before = queue.submit { }
        scope.cancel()
        dispatcher.scheduler.runCurrent() // the consumer is dispatched only now, already cancelled

        val after = queue.submit { }

        assertTrue("a job queued before the cancellation completes", before.isCompleted)
        assertTrue("a job queued after the cancellation completes", after.isCompleted)
        assertTrue("dropped, not run: cancelled", before.isCancelled)
        assertTrue("rejected, not run: cancelled", after.isCancelled)
    }

    @Test
    fun `a command handed to the waiting consumer just before the scope ends still completes its job`() {
        // CI timed out on Dispatchers.Default: the channel gives the command straight to the suspended
        // consumer and only queues its resumption; the scope is cancelled before that runs, so the consumer
        // ends with a CancellationException and the command, already out of the channel, is dropped. The
        // drain finds nothing and the job never completes. The same steps, one at a time:
        val dispatcher = StandardTestDispatcher()
        val scope = CoroutineScope(Job() + dispatcher)
        val queue = SerialCommands(scope)
        dispatcher.scheduler.runCurrent() // the consumer waits for a command
        var ran = false

        val job = queue.submit { ran = true } // taken off the channel by the consumer, not yet run
        scope.cancel()
        dispatcher.scheduler.runCurrent() // the consumer resumes already cancelled

        assertTrue("the dropped command's job completes", job.isCompleted)
        assertTrue("dropped, not run: cancelled", job.isCancelled)
        assertFalse("nothing runs once the scope ended", ran)
    }

    @Test
    fun `a command queued behind the one that ended the scope does not run, and its job completes`() {
        // The consumer takes a command that is already in the channel without suspending, so without a check
        // of its own it would run it in a scope that has ended (seen in the stress runs on Dispatchers.Default).
        val dispatcher = StandardTestDispatcher()
        val scope = CoroutineScope(Job() + dispatcher)
        val queue = SerialCommands(scope)
        var ran = false

        queue.submit { scope.cancel() } // e.g. a command that stops the service
        val next = queue.submit { ran = true }
        dispatcher.scheduler.runCurrent()

        assertFalse("nothing runs once the scope ended", ran)
        assertTrue("its job completes", next.isCompleted)
        assertTrue("dropped, not run: cancelled", next.isCancelled)
    }

    @Test
    fun `a queue whose scope ended completes every job - nobody waits forever`() =
        runBlocking {
            val scope = CoroutineScope(Job() + Dispatchers.Default)
            val queue = SerialCommands(scope)
            scope.cancel()
            var ran = false

            val job = queue.submit { ran = true }
            withTimeout(5_000) { job.join() }

            assertFalse(ran)
            assertTrue("dropped, not run: cancelled", job.isCancelled)
        }

    @Test
    fun `a submit after the scope ended returns a cancelled job`() {
        val q = VirtualQueue()
        q.scope.cancel()
        q.runCurrent() // the consumer ends and the queue closes

        val job = q.queue.submit { }

        assertTrue("rejected at once", job.isCompleted)
        assertTrue("rejected, not run: cancelled", job.isCancelled)
    }

    @Test
    fun `a command that never returns and ignores cancellation is abandoned at the limit - the next one runs`() {
        // An inline withTimeout around the command cannot return before its block does: this one never does.
        val q = VirtualQueue()
        var ran = false
        val stuck = q.queue.submit { q.blockIgnoringCancellation() }
        val next = q.queue.submit { ran = true }

        q.advance(LIMIT_MS - 1)
        assertFalse("not before the limit", stuck.isCompleted)
        assertFalse(ran)

        q.advance(1)
        assertEquals(LIMIT_MS, q.now)
        assertTrue("abandoned exactly at the limit", stuck.isCompleted)
        assertTrue("abandoned: cancelled", stuck.isCancelled)
        assertTrue("the next command ran", ran)
        assertTrue(next.isCompleted)
        assertFalse("the next command ran to its end", next.isCancelled)
        q.release()
    }

    @Test
    fun `a suspended command is cancelled at the limit`() {
        val q = VirtualQueue()
        var cleanedUp = false
        var ran = false
        val slow =
            q.queue.submit {
                try {
                    awaitCancellation() // e.g. a DataStore write waiting on slow flash
                } finally {
                    cleanedUp = true
                }
            }
        val next = q.queue.submit { ran = true }

        q.advance(LIMIT_MS)

        assertTrue("cancelled at the limit", slow.isCancelled)
        assertTrue("its finally ran", cleanedUp)
        assertTrue("the next command ran", ran)
        assertFalse(next.isCancelled)
    }

    @Test
    fun `the limit counts from the start of each command, not from submit`() {
        val q = VirtualQueue()
        val each = LIMIT_MS * 8 / 10
        val jobs = List(3) { q.queue.submit { delay(each) } }

        q.dispatcher.scheduler.advanceUntilIdle()

        assertEquals("one after the other", 3 * each, q.now)
        jobs.forEach {
            assertTrue(it.isCompleted)
            assertFalse("ran to its end", it.isCancelled)
        }
    }

    @Test
    fun `an abandoned command that ends late changes nothing`() {
        val q = VirtualQueue()
        val log = mutableListOf<String>()
        val stuck =
            q.queue.submit {
                q.blockIgnoringCancellation()
                log += "late" // not reached here: the stuck call fails late
            }
        val later = q.queue.submit { log += "later" }
        q.advance(LIMIT_MS)
        assertEquals(listOf("later"), log)

        q.gate.completeExceptionally(IllegalStateException("the stuck call fails late"))
        q.dispatcher.scheduler.advanceUntilIdle()

        assertTrue(stuck.isCancelled)
        assertFalse(later.isCancelled)
        assertTrue("nothing escaped into the scope", q.scope.isActive)
        val after = q.queue.submit { log += "after" }
        q.runCurrent()
        assertFalse(after.isCancelled)
        assertEquals(listOf("later", "after"), log)
    }

    @Test
    fun `an_abandoned_command_released_normally_runs_its_tail - after the later command, both jobs unchanged`() {
        val q = VirtualQueue()
        val log = mutableListOf<String>()
        val stuck =
            q.queue.submit {
                q.blockIgnoringCancellation()
                log += "late" // nothing suspends between the stuck call and this line: it runs
            }
        val later = q.queue.submit { log += "later" }
        q.advance(LIMIT_MS)
        assertEquals(listOf("later"), log)
        assertTrue(stuck.isCancelled)

        q.release()
        q.dispatcher.scheduler.advanceUntilIdle()

        assertEquals("the settings write of a late command lands after the later one", listOf("later", "late"), log)
        assertTrue("still abandoned", stuck.isCancelled)
        assertTrue(later.isCompleted)
        assertFalse("still ran to its end", later.isCancelled)
        assertTrue("nothing escaped into the scope", q.scope.isActive)
    }

    @Test
    fun `a_non_positive_limit_is_refused - it would drop every command silently`() {
        val scope = CoroutineScope(Job() + StandardTestDispatcher())

        assertThrows(IllegalArgumentException::class.java) { SerialCommands(scope, 0) }
        assertThrows(IllegalArgumentException::class.java) { SerialCommands(scope, -1) }
        scope.cancel()
    }

    @Test
    fun `a command that waits for its own queue is released at the limit and the inner command runs`() {
        val q = VirtualQueue()
        var inner: Job? = null
        var innerRan = false
        val outer =
            q.queue.submit {
                val job = q.queue.submit { innerRan = true }
                inner = job
                job.join() // forbidden by the KDoc; bounded by the limit all the same
            }

        q.advance(LIMIT_MS)
        var laterRan = false
        val later = q.queue.submit { laterRan = true }
        q.runCurrent()

        assertTrue("outer released: cancelled", outer.isCancelled)
        assertTrue("the inner command ran", innerRan)
        val innerJob = checkNotNull(inner)
        assertTrue(innerJob.isCompleted)
        assertFalse(innerJob.isCancelled)
        assertTrue("a later command runs", laterRan)
        assertFalse(later.isCancelled)
    }

    @Test
    fun `the scope ends while an abandoned command is still blocked - every job completes`() {
        // A command that ran as a child of the consumer would keep the consumer from completing, and the
        // drain would never run.
        val q = VirtualQueue()
        val abandoned = q.queue.submit { q.blockIgnoringCancellation() }
        q.advance(LIMIT_MS)
        val secondGate = CompletableDeferred<Unit>()
        val running = q.queue.submit { withContext(NonCancellable) { secondGate.await() } }
        val queued = q.queue.submit { }
        q.runCurrent()

        q.scope.cancel()
        q.runCurrent()
        val after = q.queue.submit { }

        listOf(abandoned, running, queued, after).forEach {
            assertTrue("every job completes", it.isCompleted)
            assertTrue("none ran to its end", it.isCancelled)
        }
        q.release()
        secondGate.complete(Unit)
        q.runCurrent()
    }

    @Test
    fun `the scope ends while a non-cancellable command is still inside its limit - every job completes`() {
        val q = VirtualQueue()
        val running = q.queue.submit { q.blockIgnoringCancellation() }
        val queued = q.queue.submit { }
        q.advance(LIMIT_MS / 2)

        q.scope.cancel()
        q.runCurrent()
        val after = q.queue.submit { }

        assertEquals("nobody waited for the limit", LIMIT_MS / 2, q.now)
        listOf(running, queued, after).forEach {
            assertTrue("every job completes", it.isCompleted)
            assertTrue("none ran to its end", it.isCancelled)
        }
        q.release()
        q.runCurrent()
    }

    @Test
    fun `a completion handler that throws, on a normal, an abandoned and a dropped job - the queue goes on`() {
        val q = VirtualQueue()
        val normal = q.queue.submit { }
        val abandoned = q.queue.submit { q.blockIgnoringCancellation() }
        var ran = false
        val next = q.queue.submit { ran = true }
        listOf(normal, abandoned, next).forEach { it.invokeOnCompletion { throw IllegalStateException("handler") } }

        q.advance(LIMIT_MS)

        assertFalse(normal.isCancelled)
        assertTrue(abandoned.isCancelled)
        assertTrue("the queue went on", ran)
        assertFalse(next.isCancelled)
        assertTrue("nothing escaped into the scope", q.scope.isActive)

        // Dropped: one handed to the consumer and cancelled before it ran (onUndeliveredElement), the rest
        // still queued when the scope ends (the drain).
        q.release()
        q.runCurrent()
        val handed = q.queue.submit { }
        val queued = List(3) { q.queue.submit { } }
        (queued + handed).forEach { it.invokeOnCompletion { throw IllegalStateException("handler") } }
        q.scope.cancel()
        q.runCurrent()

        (queued + handed).forEach {
            assertTrue("every dropped job completes", it.isCompleted)
            assertTrue(it.isCancelled)
        }
        assertTrue("a submit after the end is rejected", q.queue.submit { }.isCancelled)
    }

    /** A queue on virtual time with its own scope, and a call that ignores cancellation until [release]. */
    private class VirtualQueue {
        val dispatcher = StandardTestDispatcher()
        val scope = CoroutineScope(Job() + dispatcher)
        val queue = SerialCommands(scope, LIMIT_MS)
        val gate = CompletableDeferred<Unit>()
        val now: Long get() = dispatcher.scheduler.currentTime

        /** A binder call or blocking I/O: cancellation does not reach it. */
        suspend fun blockIgnoringCancellation() = withContext(NonCancellable) { gate.await() }

        fun release() = gate.complete(Unit)

        fun runCurrent() = dispatcher.scheduler.runCurrent()

        fun advance(ms: Long) {
            dispatcher.scheduler.advanceTimeBy(ms)
            dispatcher.scheduler.runCurrent()
        }
    }

    private companion object {
        const val LIMIT_MS = 1_000L
    }
}
