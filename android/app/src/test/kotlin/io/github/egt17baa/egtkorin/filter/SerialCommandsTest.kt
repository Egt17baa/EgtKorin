// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Final review I1: the filter's commands run one at a time, in the order they were asked for. */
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
            assertTrue("the next command ran", ran)
        }

    @Test
    fun `a stray CancellationException from a command does not stop the queue`() =
        runTest {
            val queue = SerialCommands(backgroundScope)
            var ran = false

            // e.g. a withTimeout of its own that leaked, or a cancelled child job's exception rethrown
            queue.submit { throw CancellationException("not the queue's") }
            queue.submit { ran = true }.join()

            assertTrue("the next command ran", ran)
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
        }
}
